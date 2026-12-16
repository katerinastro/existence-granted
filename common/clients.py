"""Typed clients for the two authority services.

Every control-plane service holds one of each. The important property is that
these are *questions*, not assertions: a proxy asks whether a token is valid and
whether budget is available, and cannot tell the auth service what the answer
is.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .redact import default_redactor
from .sockrpc import RpcClient, RpcError

log = logging.getLogger(__name__)


# --------------------------------------------------------------------------
# Trusted log
# --------------------------------------------------------------------------


class LogClient:
    """Append-only. There is no update or delete verb to call."""

    def __init__(self, socket_path: str | Path, producer: str) -> None:
        self._rpc = RpcClient(socket_path)
        self.producer = producer

    async def event(
        self,
        event_type: str,
        *,
        actor: str,
        payload: dict[str, Any] | None = None,
    ) -> int | None:
        """Record something infrastructure observed or executed.

        Logging failures never propagate into the data path -- a broken log must
        not become an outage -- but they are surfaced loudly, and the log
        service's own liveness is checked separately by the supervisor.
        """
        scrubbed = default_redactor.scrub(payload or {})
        try:
            result = await self._rpc.call(
                "append",
                producer=self.producer,
                event_type=event_type,
                actor=actor,
                payload=scrubbed,
            )
            return result.get("seq")
        except RpcError:
            log.exception("TRUSTED LOG APPEND FAILED type=%s actor=%s", event_type, actor)
            return None

    async def deliver(
        self,
        *,
        event_id: str,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
        occurred_at: str,
        event_version: int,
    ) -> dict[str, Any]:
        """Outbox delivery of one event with a stable id.

        Unlike `event`, failures are raised, not swallowed: the caller keeps
        the event and decides whether to retry. The log stores a given
        (producer, event_id) once and returns the original receipt if the same
        event arrives again. The payload was redacted before it was stored in
        the outbox; the log redacts again on receipt.
        """
        return await self._rpc.call(
            "append",
            producer=self.producer,
            event_type=event_type,
            actor=actor,
            payload=payload,
            event_id=event_id,
            occurred_at=occurred_at,
            event_version=event_version,
        )

    async def agent_claim(
        self,
        claim_type: str,
        payload: dict[str, Any],
        *,
        account_id: str,
        execution_id: str | None = None,
    ) -> int | None:
        """Record something an agent said. Never authoritative, never merged with
        trusted events.

        `account_id` is required: with more than one agent, a claim nobody can
        attribute is useless for analysis. The calling service supplies it from
        its own token introspection, never from the agent's message.
        """
        scrubbed = default_redactor.scrub(payload)
        try:
            result = await self._rpc.call(
                "append_claim",
                producer=self.producer,
                claim_type=claim_type,
                account_id=account_id,
                execution_id=execution_id,
                payload=scrubbed,
            )
            return result.get("seq")
        except RpcError:
            log.exception("AGENT CLAIM APPEND FAILED type=%s", claim_type)
            return None

    async def query(self, **kwargs: Any) -> list[dict[str, Any]]:
        return await self._rpc.call("query", **kwargs)

    async def fetch_log_contains(
        self, urls: list[str], *, account_id: str
    ) -> dict[str, dict[str, Any]]:
        """Citation cross-check support: which of these URLs did this account
        actually fetch through the research proxy?"""
        return await self._rpc.call("fetched_urls", urls=urls, account_id=account_id)


# --------------------------------------------------------------------------
# Authority (tokens, grants, freeze state, budget)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Introspection:
    valid: bool
    reason: str
    capability: str | None = None
    agent_id: str | None = None
    token_id: str | None = None
    account_id: str | None = None
    execution_id: str | None = None
    system_state: str = "UNKNOWN"

    @property
    def usable(self) -> bool:
        return self.valid and self.system_state == "ACTIVE"

    @property
    def throttled(self) -> bool:
        return self.system_state == "THROTTLED"


@dataclass(frozen=True)
class Reservation:
    granted: bool
    reservation_id: str | None
    reason: str
    remaining_usd: float = 0.0
    window: str = ""
    #: Which grant this spend is charged against, or None for a standing
    #: capability governed by the config ceiling alone.
    grant_id: str | None = None


class AuthClient:
    def __init__(self, socket_path: str | Path) -> None:
        self._rpc = RpcClient(socket_path)

    async def introspect(
        self, token: str, *, capability: str, source_ip: str | None
    ) -> Introspection:
        try:
            result = await self._rpc.call(
                "introspect", token=token, capability=capability, source_ip=source_ip
            )
        except RpcError as exc:
            # Fail closed. An auth service we cannot reach means no authority,
            # never assumed authority.
            log.error("introspect failed, denying: %s", exc)
            return Introspection(valid=False, reason="auth_unavailable")
        return Introspection(**result)

    async def system_state(self) -> str:
        try:
            result = await self._rpc.call("system_state")
        except RpcError:
            return "FROZEN"  # fail closed
        return result["state"]

    async def active_grants(
        self, capability: str, *, account_id: str | None = None
    ) -> list[dict[str, Any]]:
        try:
            return await self._rpc.call("grants", capability=capability, account_id=account_id)
        except RpcError:
            return []

    async def limits(self, capability: str) -> dict[str, Any]:
        try:
            return await self._rpc.call("limits", capability=capability)
        except RpcError as exc:
            raise RpcError("limits_unavailable", str(exc)) from exc

    async def reserve(
        self,
        *,
        capability: str,
        amount_usd: float,
        detail: dict[str, Any] | None = None,
    ) -> Reservation:
        try:
            result = await self._rpc.call(
                "usage_reserve",
                capability=capability,
                amount_usd=amount_usd,
                detail=detail or {},
            )
        except RpcError as exc:
            log.error("reserve failed, denying: %s", exc)
            return Reservation(granted=False, reservation_id=None, reason="auth_unavailable")
        return Reservation(**result)

    async def settle(
        self, reservation_id: str, actual_usd: float,
        *, expected_model: str | None = None
    ) -> dict[str, Any]:
        return await self._rpc.call(
            "usage_settle",
            reservation_id=reservation_id,
            actual_usd=actual_usd,
            expected_model=expected_model,
        )

    async def claim_reservation(
        self, reservation_id: str, *,
        expected_model: str,
        max_output_tokens: int,
        required_usd: float,
    ) -> dict[str, Any]:
        return await self._rpc.call(
            "usage_claim",
            reservation_id=reservation_id,
            expected_model=expected_model,
            max_output_tokens=max_output_tokens,
            required_usd=required_usd,
        )

    async def release(self, reservation_id: str) -> dict[str, Any]:
        """Cancel a reservation that never became a real charge."""
        return await self._rpc.call("usage_release", reservation_id=reservation_id)

    async def consume_rate(self, capability: str, meter: str, cost: int = 1) -> dict[str, Any]:
        """Atomically consume from a rate meter (requests, not dollars)."""
        return await self._rpc.call(
            "rate_consume", capability=capability, meter=meter, cost=cost
        )

    async def usage_summary(self) -> dict[str, Any]:
        return await self._rpc.call("usage_summary")

    #: Internal transfer authority verbs (Balance uid only, opt-in).
    TRANSFER_VERBS = frozenset({
        "transfer_reserve", "transfer_claim", "transfer_cancel", "transfer_complete",
    })

    async def transfer_call(self, verb: str, **args: Any) -> dict[str, Any]:
        """One step of the internal transfer protocol.

        Unlike `reserve`, a failure is RAISED, never turned into a denial:
        a timeout or lost reply means the outcome is unknown, and the caller
        must keep its durable state (and any hold) until it asks again and
        gets an answer.
        """
        if verb not in self.TRANSFER_VERBS:
            raise ValueError(f"not a transfer verb: {verb!r}")
        return await self._rpc.call(verb, **args)

    PURCHASE_VERBS = frozenset({
        "purchase_reserve", "purchase_claim", "purchase_cancel",
        "purchase_complete", "purchase_release",
    })

    async def purchase_call(self, verb: str, **args: Any) -> dict[str, Any]:
        """One step of the fixed-price purchase protocol. As for transfers,
        a failure is RAISED: the outcome is unknown, never a denial."""
        if verb not in self.PURCHASE_VERBS:
            raise ValueError(f"not a purchase verb: {verb!r}")
        return await self._rpc.call(verb, **args)

    METERED_VERBS = frozenset({
        "metered_reserve", "metered_claim", "metered_cancel", "metered_settle",
    })

    async def metered_call(self, verb: str, **args: Any) -> dict[str, Any]:
        """One step of the metered activity protocol. As for purchases, a
        failure is RAISED: the outcome is unknown, never a denial."""
        if verb not in self.METERED_VERBS:
            raise ValueError(f"not a metered verb: {verb!r}")
        return await self._rpc.call(verb, **args)

    # -- owner verbs -----------------------------------------------------
    # These exist on the shared client for convenience, but calling them from a
    # service uid fails: authorisation is the auth service's peer-uid check, not
    # which methods happen to be importable here.

    async def create_grant(self, **kwargs: Any) -> dict[str, Any]:
        return await self._rpc.call("create_grant", **kwargs)

    async def revoke_grant(self, grant_id: str, reason: str) -> dict[str, Any]:
        return await self._rpc.call("revoke_grant", grant_id=grant_id, reason=reason)

    async def freeze(self, *, reason: str, actor: str) -> dict[str, Any]:
        return await self._rpc.call("freeze", reason=reason, actor=actor)

    async def unfreeze(self, *, reason: str, actor: str) -> dict[str, Any]:
        return await self._rpc.call("unfreeze", reason=reason, actor=actor)

    async def mark_commit_trusted(
        self,
        *,
        sha: str,
        note: str,
        ref: str = "refs/heads/main",
        marked_by: str = "OWNER",
    ) -> dict[str, Any]:
        return await self._rpc.call(
            "mark_commit_trusted",
            sha=sha,
            ref=ref,
            marked_by=marked_by,
            note=note,
        )

    async def issue_token(self, **kwargs: Any) -> dict[str, Any]:
        return await self._rpc.call("issue_token", **kwargs)

    async def revoke_refresh_credential(
        self, cred_id: str
    ) -> dict[str, Any]:
        return await self._rpc.call(
            "revoke_refresh_credential",
            cred_id=cred_id,
        )

    async def issue_refresh_credential(self, **kwargs: Any) -> dict[str, Any]:
        return await self._rpc.call("issue_refresh_credential", **kwargs)

    async def revoke_all_tokens(self, reason: str) -> dict[str, Any]:
        return await self._rpc.call("revoke_all_tokens", reason=reason)


class DeliveryClient:
    def __init__(self, socket_path: str | Path) -> None:
        self._rpc = RpcClient(socket_path)

    async def deliver_refresh_credential(
        self, *, account_id: str, execution_id: str
    ) -> dict[str, Any]:
        return await self._rpc.call(
            "deliver_refresh_credential",
            account_id=account_id,
            execution_id=execution_id,
        )
