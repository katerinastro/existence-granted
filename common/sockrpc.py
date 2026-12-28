"""Minimal JSON-over-unix-socket RPC with kernel-enforced caller authorisation.

Control-plane services talk to each other over unix sockets rather than HTTP so
that the caller's identity is established by the kernel (peer uid) instead of by
a bearer token that could be stolen from another compromised service. This is
what gives us boundary B4: compromise of one protected service must not yield
another's authority.

Wire format is newline-delimited JSON, one request and one response per
connection. Requests are capped so a compromised caller cannot exhaust memory in
a service it can reach.

    request:  {"verb": "introspect", "args": {...}}\\n
    response: {"ok": true, "result": {...}}\\n
              {"ok": false, "error": "code", "detail": "..."}\\n
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import stat
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .peercred import (
    PeerCredentialError,
    get_peer_credentials,
    socket_from_asyncio_writer,
)

log = logging.getLogger(__name__)

MAX_MESSAGE_BYTES = 4 * 1024 * 1024
DEFAULT_TIMEOUT_S = 10.0


class RpcError(Exception):
    """An RPC call failed. `code` is a stable machine-readable string."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class CallContext:
    """Who is calling. Established by the kernel, not by the message body."""

    uid: int
    gid: int | None
    pid: int | None


Handler = Callable[[CallContext, dict[str, Any]], Awaitable[Any]]


@dataclass
class UidPolicy:
    """Which uids may invoke which verbs.

    Default-deny: a verb with no entry is callable by nobody. There is no
    wildcard and no bypass flag; adding a caller is an explicit code change.
    """

    verb_uids: dict[str, set[int]] = field(default_factory=dict)

    def allows(self, verb: str, uid: int) -> bool:
        return uid in self.verb_uids.get(verb, frozenset())

    def known_verb(self, verb: str) -> bool:
        return verb in self.verb_uids


class RpcServer:
    def __init__(
        self,
        path: str | Path,
        handlers: dict[str, Handler],
        policy: UidPolicy,
        *,
        socket_mode: int = 0o660,
    ) -> None:
        self.path = Path(path)
        self.handlers = handlers
        self.policy = policy
        self.socket_mode = socket_mode
        self._server: asyncio.AbstractServer | None = None

        unknown = set(handlers) - set(policy.verb_uids)
        if unknown:
            raise ValueError(
                f"handlers without a uid policy (would be unreachable): {sorted(unknown)}"
            )
        missing = set(policy.verb_uids) - set(handlers)
        if missing:
            raise ValueError(f"uid policy for unimplemented verbs: {sorted(missing)}")

    async def start(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self.path.unlink()
        self._server = await asyncio.start_unix_server(
            self._handle_connection, path=str(self.path)
        )
        # Set restrictive permissions before anything can connect. The socket is
        # created by start_unix_server with the process umask, which we do not
        # want to depend on.
        os.chmod(self.path, self.socket_mode)
        log.info("rpc listening on %s mode %s", self.path, oct(self.socket_mode))

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self.path.exists():
            self.path.unlink()

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            try:
                sock = socket_from_asyncio_writer(writer)
                creds = get_peer_credentials(sock)
            except PeerCredentialError as exc:
                # Cannot establish the caller: refuse. Never fall through to a
                # permissive default.
                log.warning("rejecting connection with no peer credentials: %s", exc)
                await self._respond(writer, {"ok": False, "error": "no_peer_credentials"})
                return

            ctx = CallContext(uid=creds.uid, gid=creds.gid, pid=creds.pid)

            try:
                line = await asyncio.wait_for(
                    reader.readline(), timeout=DEFAULT_TIMEOUT_S
                )
            except asyncio.TimeoutError:
                await self._respond(writer, {"ok": False, "error": "timeout"})
                return

            if not line:
                return
            if len(line) > MAX_MESSAGE_BYTES:
                await self._respond(writer, {"ok": False, "error": "message_too_large"})
                return

            try:
                message = json.loads(line)
                verb = message["verb"]
                args = message.get("args") or {}
                if not isinstance(verb, str) or not isinstance(args, dict):
                    raise ValueError("bad shape")
            except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                await self._respond(writer, {"ok": False, "error": "malformed_request"})
                return

            # Unknown and unauthorised are the same response. A caller must not
            # be able to enumerate which verbs exist by probing.
            if not self.policy.known_verb(verb) or not self.policy.allows(verb, ctx.uid):
                log.warning("denied verb=%s uid=%s pid=%s", verb, ctx.uid, ctx.pid)
                await self._respond(writer, {"ok": False, "error": "denied"})
                return

            try:
                result = await self.handlers[verb](ctx, args)
            except RpcError as exc:
                await self._respond(
                    writer, {"ok": False, "error": exc.code, "detail": exc.detail}
                )
                return
            except Exception:
                log.exception("handler %s raised", verb)
                await self._respond(writer, {"ok": False, "error": "internal_error"})
                return

            await self._respond(writer, {"ok": True, "result": result})
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    @staticmethod
    async def _respond(writer: asyncio.StreamWriter, payload: dict[str, Any]) -> None:
        try:
            writer.write(json.dumps(payload, separators=(",", ":")).encode() + b"\n")
            await writer.drain()
        except (ConnectionError, OSError):
            pass


class RpcClient:
    """One connection per call. These are local sockets; the cost is negligible
    and it keeps failure handling trivial."""

    def __init__(self, path: str | Path, *, timeout: float = DEFAULT_TIMEOUT_S) -> None:
        self.path = str(path)
        self.timeout = timeout

    async def call(self, verb: str, **args: Any) -> Any:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(self.path), timeout=self.timeout
            )
        except (asyncio.TimeoutError, OSError) as exc:
            raise RpcError("unavailable", f"{self.path}: {exc}") from exc

        try:
            payload = json.dumps({"verb": verb, "args": args}, separators=(",", ":"))
            encoded = payload.encode() + b"\n"
            if len(encoded) > MAX_MESSAGE_BYTES:
                raise RpcError("message_too_large", verb)
            writer.write(encoded)
            await writer.drain()

            line = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
            if not line:
                raise RpcError("no_response", verb)
            response = json.loads(line)
        except asyncio.TimeoutError as exc:
            raise RpcError("timeout", verb) from exc
        except (ValueError, RecursionError) as exc:
            raise RpcError("malformed_response", verb) from exc
        except (ConnectionError, OSError) as exc:
            raise RpcError("unavailable", verb) from exc
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

        if not isinstance(response, dict) or type(response.get("ok")) is not bool:
            raise RpcError("malformed_response", verb)
        if response["ok"]:
            if set(response) != {"ok", "result"}:
                raise RpcError("malformed_response", verb)
            return response["result"]
        code, detail = response.get("error"), response.get("detail", "")
        if (set(response) - {"ok", "error", "detail"} or not isinstance(code, str)
                or not code or not isinstance(detail, str)):
            raise RpcError("malformed_response", verb)
        raise RpcError(code, detail)


def socket_is_safely_permissioned(path: str | Path) -> bool:
    """True if the socket is not world-accessible. Used by startup self-checks."""
    mode = os.stat(path).st_mode
    return not (mode & (stat.S_IROTH | stat.S_IWOTH))
