"""Peer credential lookup for unix domain sockets.

This is the mechanism that makes control-plane compartmentalisation real: a
service does not decide *who is calling* from anything in the message body, it
asks the kernel. A compromised research proxy cannot claim to be the dashboard,
because it cannot change the uid its process runs as.

Supports Linux (SO_PEERCRED) and macOS/BSD (LOCAL_PEERCRED / struct xucred) so
the same authorisation path runs in tests on a developer machine and in
production on Ubuntu. There is deliberately no "dev mode" bypass.
"""

from __future__ import annotations

import socket
import struct
import sys
from dataclasses import dataclass

# Linux: struct ucred { pid_t pid; uid_t uid; gid_t gid; }
_SO_PEERCRED = 17
_UCRED_FMT = "3i"

# macOS/BSD: getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED) -> struct xucred
_SOL_LOCAL = 0
_LOCAL_PEERCRED = 1
_XUCRED_VERSION = 0
# struct xucred { u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t cr_groups[16]; }
_XUCRED_FMT = "IIh16I"


class PeerCredentialError(RuntimeError):
    """Raised when the caller's uid cannot be established.

    Callers must treat this as a hard authorisation failure, never as
    "unknown, allow".
    """


@dataclass(frozen=True)
class PeerCredentials:
    uid: int
    gid: int | None = None
    pid: int | None = None


def get_peer_credentials(sock: socket.socket) -> PeerCredentials:
    """Return the uid/gid/pid of the process on the other end of `sock`."""
    if sys.platform.startswith("linux"):
        try:
            raw = sock.getsockopt(
                socket.SOL_SOCKET, _SO_PEERCRED, struct.calcsize(_UCRED_FMT)
            )
        except OSError as exc:  # pragma: no cover - platform specific
            raise PeerCredentialError(f"SO_PEERCRED failed: {exc}") from exc
        pid, uid, gid = struct.unpack(_UCRED_FMT, raw)
        return PeerCredentials(uid=uid, gid=gid, pid=pid)

    if sys.platform == "darwin" or "bsd" in sys.platform:
        try:
            raw = sock.getsockopt(
                _SOL_LOCAL, _LOCAL_PEERCRED, struct.calcsize(_XUCRED_FMT)
            )
        except OSError as exc:  # pragma: no cover - platform specific
            raise PeerCredentialError(f"LOCAL_PEERCRED failed: {exc}") from exc
        fields = struct.unpack(_XUCRED_FMT, raw)
        version, uid, ngroups = fields[0], fields[1], fields[2]
        if version != _XUCRED_VERSION:
            raise PeerCredentialError(f"unexpected xucred version {version}")
        gid = fields[3] if ngroups > 0 else None
        return PeerCredentials(uid=uid, gid=gid, pid=None)

    raise PeerCredentialError(f"peer credentials unsupported on {sys.platform}")


def socket_from_asyncio_writer(writer) -> socket.socket:
    """Extract the underlying socket from an asyncio StreamWriter."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        raise PeerCredentialError("no socket on transport")
    return sock
