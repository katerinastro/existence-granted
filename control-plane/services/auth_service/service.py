"""Auth service (cp-auth): RPC surface plus the supervisor-facing HTTP endpoint.

Two entry points with very different trust:

* A unix socket, where the caller's uid is established by the kernel. Owner
  verbs (create_grant, freeze, unfreeze, issue_token) are reachable only from
  the dashboard's uid.
* An HTTPS endpoint on :8448 reachable from the agent host, used solely by the
  supervisor to refresh short-lived capability tokens. It authenticates with a
  refresh credential and is bound to the agent's source IP.

Automatic state transitions live here rather than in the store, because they are
policy: budget caps FREEZE (irreversible spend, OWNER decides when to resume),
rate anomalies THROTTLE (self-correcting, no human needed).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from typing import Any

# Imported at module level, not inside build_http_app: with
# `from __future__ import annotations` every annotation is a string, and FastAPI
# resolves them against the function's __globals__. A function-local `Request`
# is invisible there, and FastAPI silently degrades it to a query parameter.
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from common.clients import LogClient
from common.config import (
    BALANCE_METERED_CAPABILITY,
    BALANCE_PURCHASE_CAPABILITY,
    BALANCE_READ_CAPABILITY,
    BALANCE_TRANSFER_CAPABILITY,
    Config,
    Role,
    balance_account_metered_enabled,
    balance_account_purchases_enabled,
    balance_account_reads_enabled,
    balance_account_transfers_enabled,
    get_config,
    tls_options,
)
from common.sockrpc import CallContext, RpcError, RpcServer, UidPolicy

from common.dbutil import transaction
from .accounts import (
    create_account,
    create_execution,
    get_account,
    validate_credential_binding,
)
from .authority_inputs import InvalidAuthorityInput, check_amount
from .outbox import BoundAuditHook, OutboxRelay, audit_hook, enqueue
from .store import (
    OPTIONAL_TOKEN_PREFIXES,
    STATE_FROZEN,
    TOKEN_PREFIXES,
    AuthStore,
    Limits,
    SystemFrozen,
    limits_from_config,
)

log = logging.getLogger(__name__)

#: Defaults, used only when the config omits the lists. The authoritative
#: policy is `auth.freeze_on` / `auth.throttle_on` in control_plane.yaml —
#: loaded in __init__ below.
#:
#: These were previously hardcoded while the config carried lists that looked
#: authoritative and were never read. That is the worst shape for a control:
#: an operator edits the file, believes the policy changed, and it has not.
DEFAULT_FREEZE_REASONS = frozenset({
    "budget_exceeded", "cumulative_exposure_exceeded",
    "resource_ceiling_breach_sustained",
})
DEFAULT_THROTTLE_REASONS = frozenset({
    "rate_exceeded", "repeated_denied_requests", "novel_domain_burst",
    "max_concurrent",
})

#: Config names map onto the reason codes the store emits.
REASON_ALIASES = {
    "inference_total_cap_exceeded": "budget_exceeded",
    "inference_daily_cap_exceeded": "budget_exceeded",
    "rate_limit_exceeded": "rate_exceeded",
}


def _reason_set(configured, fallback: frozenset[str]) -> frozenset[str]:
    """Absent means "use the defaults"; an empty list means "none".

    Treating `[]` as falsy and falling back to the defaults would silently
    ignore an operator who deliberately disabled a category — the exact class of
    bug these lists were introduced to fix.
    """
    if configured is None:
        return fallback
    return frozenset(REASON_ALIASES.get(name, name) for name in configured)

#: Consecutive denials within the window before throttling.
DENIAL_THROTTLE_THRESHOLD = 20

_REQUIRED = object()


def _amount_arg(args: dict[str, Any], key: str, *, default: Any = _REQUIRED) -> float:
    """A numerical RPC argument, validated before the store is touched.

    Replaces `float(args.get(key, 0.0))`, which accepted "nan", "1e999" and
    true, and turned a missing required amount into a free 0.0. An invalid
    value is a stable `bad_request`: it changes nothing, writes no audit
    event, records no denial and triggers no automatic freeze or throttle.
    """
    if key in args:
        value = args[key]
    elif default is _REQUIRED:
        raise RpcError("bad_request", f"{key} is required")
    else:
        value = default
    try:
        return check_amount(value, name=key)
    except InvalidAuthorityInput as exc:
        raise RpcError("bad_request", str(exc)) from None


class AuthService:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.store = AuthStore(
            config.paths.auth_db,
            limits=limits_from_config(config.raw),
            config_raw=config.raw,
        )
        self.log = LogClient(config.paths.log_socket, producer="auth_service")

        auth_cfg = config.section("auth")
        # Material authority events go through the transactional outbox and
        # this relay; see outbox.py. `self.log.event` is still used directly
        # for best-effort observations that change nothing (denials).
        self.relay = OutboxRelay(
            self.store.db,
            self.log,
            batch_size=int(auth_cfg.get("outbox_batch_size", 50)),
            poll_interval=float(auth_cfg.get("outbox_poll_seconds", 1.0)),
            base_backoff=float(auth_cfg.get("outbox_retry_base_seconds", 1.0)),
            max_backoff=float(auth_cfg.get("outbox_retry_max_seconds", 300.0)),
            flush_timeout=float(auth_cfg.get("outbox_flush_timeout_seconds", 2.0)),
        )
        self._relay_task: asyncio.Task | None = None
        self.freeze_reasons = _reason_set(
            auth_cfg.get("freeze_on"), DEFAULT_FREEZE_REASONS
        )
        self.throttle_reasons = _reason_set(
            auth_cfg.get("throttle_on"), DEFAULT_THROTTLE_REASONS
        )
        # Account-scoped Balance reads (opt-in, off by default). When enabled,
        # and only then: the owner may issue `balance_read` tokens, and the
        # Balance uid may call `introspect` (no other verb). A uid that is
        # ONLY the Balance reader may introspect `balance_read` tokens only.
        # See docs/balance-and-transactions.md, "Account-scoped reads".
        self.introspect_reader_uids = frozenset(config.uids(
            Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.DASH, Role.KILLSWITCH
        ))
        # In production the Balance uid must be exclusive: if it belongs to
        # any other role the opt-in is refused here (fail closed: no extra
        # introspect permission, no `balance_read` issuance or validation),
        # whatever the Balance side does.
        #
        # Internal account-to-account transfers (opt-in, off by default,
        # `balance.account_transfers`) follow the same rules: the owner may
        # issue `balance_transfer` tokens and create transfer grants, and the
        # Balance uid may introspect them and call the four transfer_* verbs.
        # See docs/balance-and-transactions.md, "Internal transfers".
        self.balance_reader_uid: int | None = None
        self.optional_token_capabilities: frozenset[str] = frozenset()
        self.balance_transfers_enabled = False
        # Fixed-price purchases (opt-in, off by default,
        # `balance.account_purchases`): same rules again, with their own
        # capability, grants and purchase_* verbs. See
        # docs/balance-and-transactions.md, "Fixed-price purchases".
        self.balance_purchases_enabled = False
        # Metered activity settlement (opt-in, off by default,
        # `balance.account_metered`): same rules again, with its own
        # capability, grants and metered_* verbs. See
        # docs/balance-and-transactions.md, "Metered activity settlement".
        self.balance_metered_enabled = False
        reads = balance_account_reads_enabled(config)
        transfers = balance_account_transfers_enabled(config)
        purchases = balance_account_purchases_enabled(config)
        metered = balance_account_metered_enabled(config)
        if reads or transfers or purchases or metered:
            reader_uid = config.uid(Role.BALANCE)
            shared = sorted(
                r.value for r in config.roles_of_uid(reader_uid) if r is not Role.BALANCE
            )
            if config.is_production and shared:
                log.error(
                    "Refusing Balance account %s in production: the Balance uid %s "
                    "is shared with %s",
                    " and ".join(n for n, on in (
                        ("reads", reads), ("transfers", transfers), ("purchases", purchases),
                        ("metered activity", metered),
                    ) if on),
                    reader_uid, ", ".join(shared),
                )
            else:
                self.balance_reader_uid = reader_uid
                enabled = set()
                if reads:
                    enabled.add(BALANCE_READ_CAPABILITY)
                if transfers:
                    enabled.add(BALANCE_TRANSFER_CAPABILITY)
                    self.balance_transfers_enabled = True
                if purchases:
                    enabled.add(BALANCE_PURCHASE_CAPABILITY)
                    self.balance_purchases_enabled = True
                if metered:
                    enabled.add(BALANCE_METERED_CAPABILITY)
                    self.balance_metered_enabled = True
                self.optional_token_capabilities = frozenset(enabled)

        overlap = self.freeze_reasons & self.throttle_reasons
        if overlap:
            # Freeze wins, but a config that asks for both is a mistake worth
            # shouting about: the operator believes one of them applies.
            raise SystemExit(
                f"auth.freeze_on and auth.throttle_on both list {sorted(overlap)}. "
                "A condition cannot be both; freeze is irreversible and throttle "
                "self-corrects."
            )

    # -- helpers ---------------------------------------------------------

    async def _record_denial(self, capability: str, reason: str) -> None:
        self.store.record_meter(capability=capability, meter="denials")
        summary = self.store.usage_summary()
        del summary  # counted below via a direct meter read

    @staticmethod
    def _with_audit_outcome(response: dict[str, Any], hook: BoundAuditHook) -> dict[str, Any]:
        """Add the audit gap, if any, to a restrictive verb's response.

        Normal responses are unchanged. When the restriction committed
        without its audit event the caller is told so explicitly: the change
        is in force, its record is not in the outbox.
        """
        if hook.gap is None:
            return response
        return {**response, "audit_degraded": True, "audit_gap": dict(hook.gap)}

    def _enforce_auto_state(
        self, capability: str, reason: str, detail: dict[str, Any]
    ) -> bool:
        """Translate a deterministic denial into a state transition.

        Synchronous on purpose: the freeze or throttle is committed before
        the caller awaits anything (log calls, relay flush), so a slow or
        stalled Trusted Log cannot delay mandatory enforcement. Returns True
        if a transition was committed. A genuine database failure raises.
        """
        def payload(result: dict[str, Any]) -> dict[str, Any]:
            return {"capability": capability, "reason": reason, **detail, **result}

        if reason in self.freeze_reasons:
            self.store.freeze(
                f"auto: {reason} ({capability})", actor="SYSTEM",
                audit=audit_hook("auth.auto_freeze", actor="SYSTEM", payload=payload),
            )
            return True
        if reason in self.throttle_reasons:
            self.store.throttle(
                f"auto: {reason} ({capability})",
                audit=audit_hook("auth.auto_throttle", actor="SYSTEM", payload=payload),
            )
            return True
        return False

    async def _apply_auto_state(self, capability: str, reason: str, detail: dict[str, Any]) -> None:
        """Enforce first, then nudge the relay."""
        if self._enforce_auto_state(capability, reason, detail):
            await self.relay.flush()

    # -- outbox relay lifecycle ------------------------------------------

    def start_relay(self) -> asyncio.Task:
        """Start the background delivery loop. Pending events from before a
        restart are picked up on its first pass."""
        if self._relay_task is None or self._relay_task.done():
            self._relay_task = asyncio.create_task(self.relay.run())
        return self._relay_task

    async def stop_relay(self) -> None:
        """Stop the loop. Anything not yet acknowledged stays pending in the
        database and is re-sent on the next start."""
        task, self._relay_task = self._relay_task, None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def audit_outbox_status(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        """Owner view of delivery state: counts, the oldest pending event,
        every rejected one, and audit gaps (restrictive changes committed
        without their event). Event ids and types only, never payloads."""
        status = self.relay.status()
        unrecorded = self.store.unrecorded_audit_gaps
        status["unrecorded_audit_gaps_since_start"] = unrecorded
        status["degraded"] = bool(status["degraded"] or unrecorded)
        return status

    # -- service verbs (read-only authority questions) -------------------

    def _balance_reader_only(self, ctx: CallContext) -> bool:
        """The caller is the enabled Balance reader and holds no other
        introspect permission. (In development every role shares one uid,
        so this never applies there.)"""
        return (
            self.balance_reader_uid is not None
            and ctx.uid == self.balance_reader_uid
            and ctx.uid not in self.introspect_reader_uids
        )

    def _revalidate_optional(self, result: dict[str, Any]) -> dict[str, Any]:
        """Re-check a stored optional-capability token (`balance_read`)
        against current state before calling it valid: the capability is
        still enabled, and its account/execution binding is still present,
        consistent and not blocked. A token issued earlier is never trusted
        on the strength of its row alone."""
        def refused(reason: str) -> dict[str, Any]:
            return {
                "valid": False, "reason": reason, "capability": None,
                "agent_id": None, "token_id": None,
                "system_state": result["system_state"],
            }

        if result["capability"] not in self.optional_token_capabilities:
            return refused("capability_not_enabled")
        account_id, execution_id = result.get("account_id"), result.get("execution_id")
        if not (isinstance(account_id, str) and account_id
                and isinstance(execution_id, str) and execution_id):
            return refused("invalid_binding")
        try:
            validate_credential_binding(
                self.store.db, account_id=account_id, execution_id=execution_id,
            )
        except ValueError:
            return refused("invalid_binding")
        return result

    async def introspect(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        if (
            self._balance_reader_only(ctx)
            and not (
                isinstance(args.get("capability"), str)
                and args["capability"] in self.optional_token_capabilities
            )
        ):
            # Least privilege: the Balance reader learns nothing about other
            # credentials. Nothing is read, written or logged.
            return {
                "valid": False, "reason": "capability_not_permitted", "capability": None,
                "agent_id": None, "token_id": None, "system_state": "UNKNOWN",
            }
        requested = str(args.get("capability") or "")
        if (
            requested in OPTIONAL_TOKEN_PREFIXES
            and requested not in self.optional_token_capabilities
        ):
            # Explicit opt-in is enforced here, at the receiving boundary, not
            # only at issuance: while the capability is not enabled, no token
            # of it (including one issued while it was) is valid for anyone.
            # Nothing is read, written or logged.
            return {
                "valid": False, "reason": "capability_not_enabled", "capability": None,
                "agent_id": None, "token_id": None, "system_state": "UNKNOWN",
            }
        token = args.get("token")
        if not isinstance(token, str) or not token:
            return {
                "valid": False, "reason": "missing_token", "capability": None,
                "agent_id": None, "token_id": None, "system_state": "UNKNOWN",
            }
        result = self.store.introspect(
            token,
            capability=requested,
            source_ip=args.get("source_ip"),
        )
        if result["valid"] and result["capability"] in OPTIONAL_TOKEN_PREFIXES:
            result = self._revalidate_optional(result)
        if not result["valid"]:
            await self.log.event(
                "auth.token_rejected",
                actor="AUTH",
                payload={
                    "reason": result["reason"],
                    "capability": args.get("capability"),
                    "source_ip": args.get("source_ip"),
                },
            )
        return result

    async def system_state(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        return self.store.system_state()

    async def grants(self, ctx: CallContext, args: dict[str, Any]) -> list[dict[str, Any]]:
        return self.store.active_grants(
            args.get("capability"),
            account_id=args.get("account_id"),
        )

    async def limits(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        capability = str(args.get("capability") or "")
        limits: Limits = self.store.limits.get(capability, Limits())
        return {
            "capability": capability,
            "budgets": [{"window": w, "cap_usd": c} for w, c in limits.budgets],
            "rates": {
                meter: [{"window": w, "cap": c} for w, c in specs]
                for meter, specs in (limits.rates or {}).items()
            },
            "max_concurrent": limits.max_concurrent,
        }

    async def usage_reserve(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        capability = str(args.get("capability") or "")
        amount = _amount_arg(args, "amount_usd")

        detail = args.get("detail") or {}

        if not isinstance(detail, dict):
            raise RpcError("bad_request", "Invalid reservation detail")

        token_id = detail.get("token_id")

        if not isinstance(token_id, str) or not token_id:
            raise RpcError("bad_request", "Reservation token ID required")

        result = self.store.reserve(
            capability=capability,
            amount_usd=amount,
            detail=detail,
            token_id=token_id,
        )
        if not result["granted"]:
            # Mandatory enforcement first, with no await before it: the
            # best-effort denial event and the relay flush below go over the
            # network and may be slow or stalled.
            enforced = self._enforce_auto_state(
                capability, result["reason"],
                {"amount_usd": amount, "window": result["window"]},
            )
            self.store.record_meter(capability=capability, meter="denials")
            await self.log.event(
                "auth.reserve_denied",
                actor="AUTH",
                payload={
                    "capability": capability, "amount_usd": amount,
                    "reason": result["reason"], "window": result["window"],
                },
            )
            if enforced:
                await self.relay.flush()
        return result

    async def usage_settle(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        actual = _amount_arg(args, "actual_usd")
        model = args.get("expected_model")

        def settled_payload(result: dict[str, Any]) -> dict[str, Any] | None:
            # Only inference settlements were ever audit events; fetch
            # settlements remain unlogged (see docs/account-and-authority.md).
            if result["capability"] != "infer":
                return None
            return {
                "reservation_id": result["reservation_id"],
                "model": model,
                "cost_usd": result["settled_usd"],
            }

        result = self.store.settle(
            str(args.get("reservation_id") or ""),
            actual,
            expected_model=model,
            audit=audit_hook("inference.settled", actor="AUTH", payload=settled_payload),
        )

        # Settling can be what crosses a cap: the reservation was sized on a
        # worst case, the real spend can be smaller or larger. Re-check, and
        # enforce, BEFORE awaiting the relay: a stalled Trusted Log must not
        # delay a budget freeze.
        if result.get("ok"):
            capability = result["capability"]
            enforced = False
            summary = self.store.usage_summary()["capabilities"].get(capability, {})
            for budget in summary.get("budgets", []):
                if budget["remaining_usd"] <= 0:
                    enforced = self._enforce_auto_state(
                        capability, "budget_exceeded",
                        {"window": budget["window"], "used_usd": budget["used_usd"]},
                    )
                    break

            if enforced or not result.get("already_settled"):
                await self.relay.flush()
        return result

    async def usage_claim(
        self, ctx: CallContext, args: dict[str, Any]
    ) -> dict[str, Any]:
        # Missing or malformed constraints are refused ({"ok": False}) by the
        # store rather than surfacing as an internal_error.
        return self.store.claim_reservation(
            str(args.get("reservation_id") or ""),
            expected_model=args.get("expected_model"),
            max_output_tokens=args.get("max_output_tokens"),
            required_usd=args.get("required_usd"),
        )

    async def usage_release(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        return self.store.release(str(args.get("reservation_id") or ""))

    async def rate_consume(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        capability = str(args.get("capability") or "")
        meter = str(args.get("meter") or "")
        # Absent means one unit, as before -- never free.
        cost = _amount_arg(args, "cost", default=1)

        result = self.store.consume_rate(capability=capability, meter=meter, cost=cost)
        if not result["allowed"]:
            # Enforcement first; network logging and relay flush after.
            reason = "novel_domain_burst" if meter == "novel_domains" else result["reason"]
            enforced = self._enforce_auto_state(capability, reason, {"meter": meter})
            self.store.record_meter(capability=capability, meter="denials")
            await self.log.event(
                "auth.rate_denied",
                actor="AUTH",
                payload={"capability": capability, "meter": meter, **result},
            )
            if enforced:
                await self.relay.flush()
        return result

    async def record_meter(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self.store.record_meter(
            capability=str(args.get("capability") or ""),
            meter=str(args.get("meter") or ""),
            amount=_amount_arg(args, "amount", default=1),
        )
        return {"ok": True}

    async def usage_summary(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        return self.store.usage_summary()

    # -- owner verbs (dashboard uid only) --------------------------------

    async def create_account(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        with transaction(self.store.db) as conn:
            account_id = create_account(conn, created_by="OWNER")
            result = {"account_id": account_id}
            enqueue(conn, "account.created", actor="OWNER", payload=result)

        await self.relay.flush()
        return result

    async def create_execution(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        account_id = args.get("account_id")
        resource_id = args.get("resource_id")

        if not isinstance(account_id, str) or not account_id:
            raise RpcError("bad_request", "Account ID required")

        if not isinstance(resource_id, str) or not resource_id:
            raise RpcError("bad_request", "Resource ID required")

        resources = self.config.raw.get("resources", {})
        resource = resources.get(resource_id)
        if not isinstance(resource, dict) or resource.get("type") != "agent_host":
            raise RpcError("bad_request", "Unknown execution resource")

        with transaction(self.store.db) as conn:
            if get_account(conn, account_id) is None:
                raise RpcError("bad_request", "Unknown account")

            execution_id = create_execution(
                conn, account_id=account_id, resource_id=resource_id
            )

            result = {
                "execution_id": execution_id,
                "account_id": account_id,
                "resource_id": resource_id,
            }
            enqueue(conn, "execution.created", actor="OWNER", payload=result)

        await self.relay.flush()
        return result

    async def revoke_execution_credentials(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        execution_id = args.get("execution_id")
        reason = args.get("reason")

        if not isinstance(execution_id, str) or not execution_id:
            raise RpcError("bad_request", "Execution ID required")

        if not isinstance(reason, str) or not reason.strip():
            raise RpcError("bad_request", "Revocation reason required")

        hook = audit_hook(
            "execution.credentials_revoked", actor="OWNER",
            payload=lambda r: {"execution_id": execution_id, "reason": reason, **r},
        )
        try:
            result = self.store.revoke_execution_credentials(
                execution_id=execution_id, reason=reason, audit=hook,
            )
        except ValueError:
            raise RpcError("bad_request", "Unknown execution") from None

        await self.relay.flush()
        return self._with_audit_outcome(result, hook)

    async def create_grant(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        capability = str(args.get("capability") or "")
        if not capability:
            raise RpcError("bad_request", "capability required")
        account_id = args.get("account_id")
        if not isinstance(account_id, str) or not account_id:
            raise RpcError("bad_request", "Account ID required")

        if get_account(self.store.db, account_id) is None:
            raise RpcError("bad_request", "Unknown account")

        if capability == BALANCE_TRANSFER_CAPABILITY:
            return await self._create_transfer_grant(account_id, args)
        if capability == BALANCE_PURCHASE_CAPABILITY:
            return await self._create_purchase_grant(account_id, args)
        if capability == BALANCE_METERED_CAPABILITY:
            return await self._create_metered_grant(account_id, args)

        delegatable = args.get("delegatable", False)
        if type(delegatable) is not bool:
            raise RpcError("bad_request", "Invalid delegatable flag")

        scope = args.get("scope") or {}
        try:
            # The store validates the numerical bounds before opening its
            # transaction, so a refused grant writes neither a row nor an
            # audit event. Absent/None bounds keep their existing meaning.
            result = self.store.create_grant(
                account_id=account_id,
                capability=capability,
                scope=scope,
                created_by=str(args.get("created_by") or "OWNER"),
                experiment_id=args.get("experiment_id"),
                request_id=args.get("request_id"),
                max_spend_usd=args.get("max_spend_usd"),
                max_invocations=args.get("max_invocations"),
                expires_in_days=args.get("expires_in_days"),
                delegatable=delegatable,
                audit=audit_hook(
                    "grant.created", actor="OWNER",
                    payload=lambda r: {
                        "account_id": account_id, "capability": capability,
                        **r, "scope": scope,
                    },
                ),
            )
        except InvalidAuthorityInput as exc:
            raise RpcError("bad_request", str(exc)) from None
        await self.relay.flush()
        return result

    async def _create_transfer_grant(
        self, account_id: str, args: dict[str, Any]
    ) -> dict[str, Any]:
        """Owner-created `balance_transfer` grant (opt-in only).

        The limit is exact: `asset_code` plus `max_total_subunits` (an
        integer of subunits). Optional `max_invocations` and
        `expires_in_days` bind as for other grants. A legacy USD ceiling,
        delegation or a scope are refused, not ignored.
        """
        if not self.balance_transfers_enabled:
            # Same answer as an unknown token capability: the form does not
            # exist unless transfers are enabled.
            raise RpcError("bad_request", f"unknown capability {BALANCE_TRANSFER_CAPABILITY!r}")
        allowed = {
            "capability", "account_id", "asset_code", "max_total_subunits",
            "max_invocations", "expires_in_days", "created_by",
        }
        neutral = {"max_spend_usd": None, "delegatable": False, "scope": {}}
        for key in set(args) - allowed:
            if key not in neutral or args[key] != neutral[key] or (
                key == "delegatable" and type(args[key]) is not bool
            ):
                raise RpcError("bad_request", f"unsupported transfer grant field {key!r}")
        try:
            result = self.store.create_transfer_grant(
                account_id=account_id,
                asset_code=args.get("asset_code"),
                max_total_subunits=args.get("max_total_subunits"),
                max_invocations=args.get("max_invocations"),
                expires_in_days=args.get("expires_in_days"),
                created_by=str(args.get("created_by") or "OWNER"),
                audit=audit_hook(
                    "grant.created", actor="OWNER",
                    payload=lambda r: {**r, "scope": {}},
                ),
            )
        except InvalidAuthorityInput as exc:
            raise RpcError("bad_request", str(exc)) from None
        await self.relay.flush()
        return result

    # -- internal transfers: Balance uid only, opt-in ----------------------

    def _require_transfers(self) -> None:
        if not self.balance_transfers_enabled:
            raise RpcError("denied")

    async def _transfer_call(self, call, *, flush: bool = True) -> dict[str, Any]:
        """Run one store transfer step. Malformed input is `bad_request` and
        changes nothing. Any other failure propagates (internal_error): the
        caller must treat the outcome as unknown and ask again."""
        self._require_transfers()
        try:
            result = call()
        except (InvalidAuthorityInput, ValueError) as exc:
            raise RpcError("bad_request", str(exc)) from None
        if flush:
            await self.relay.flush()
        return result

    async def transfer_reserve(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_transfers()
        if set(args) != {"intent", "token_id"}:
            raise RpcError("bad_request", "transfer_reserve takes intent and token_id")
        hook = audit_hook(
            "auth.transfer_reserved", actor="AUTH",
        )
        return await self._transfer_call(lambda: self.store.transfer_reserve(
            intent=args["intent"], token_id=args["token_id"], audit=hook,
            denial_audit=audit_hook("auth.transfer_denied", actor="AUTH"),
        ))

    async def transfer_claim(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_transfers()
        if set(args) != {"intent"}:
            raise RpcError("bad_request", "transfer_claim takes intent")
        return await self._transfer_call(lambda: self.store.transfer_claim(
            intent=args["intent"],
            audit=audit_hook("auth.transfer_claimed", actor="AUTH"),
            denial_audit=audit_hook("auth.transfer_denied", actor="AUTH"),
        ))

    async def transfer_cancel(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_transfers()
        if set(args) != {"intent", "reason"}:
            raise RpcError("bad_request", "transfer_cancel takes intent and reason")
        return await self._transfer_call(lambda: self.store.transfer_cancel(
            intent=args["intent"], reason=args["reason"],
            audit=audit_hook("auth.transfer_cancelled", actor="AUTH"),
        ))

    async def transfer_complete(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_transfers()
        if set(args) != {"intent", "operation_id"}:
            raise RpcError("bad_request", "transfer_complete takes intent and operation_id")
        return await self._transfer_call(lambda: self.store.transfer_complete(
            intent=args["intent"], operation_id=args["operation_id"],
            audit=audit_hook("auth.transfer_completed", actor="AUTH"),
        ))

    # -- fixed-price purchases: owner grants, Balance uid verbs, opt-in -----

    async def _create_purchase_grant(
        self, account_id: str, args: dict[str, Any]
    ) -> dict[str, Any]:
        """Owner-created `balance_purchase` grant (opt-in only).

        Exact limit: `asset_code`, `service_id` and `max_total_subunits`.
        Optional `max_invocations` and `expires_in_days`. A USD ceiling,
        delegation or a scope are refused, not ignored."""
        if not self.balance_purchases_enabled:
            raise RpcError("bad_request", f"unknown capability {BALANCE_PURCHASE_CAPABILITY!r}")
        allowed = {
            "capability", "account_id", "asset_code", "service_id", "max_total_subunits",
            "max_invocations", "expires_in_days", "created_by",
        }
        neutral = {"max_spend_usd": None, "delegatable": False, "scope": {}}
        for key in set(args) - allowed:
            if key not in neutral or args[key] != neutral[key] or (
                key == "delegatable" and type(args[key]) is not bool
            ):
                raise RpcError("bad_request", f"unsupported purchase grant field {key!r}")
        try:
            result = self.store.create_purchase_grant(
                account_id=account_id,
                asset_code=args.get("asset_code"),
                service_id=args.get("service_id"),
                max_total_subunits=args.get("max_total_subunits"),
                max_invocations=args.get("max_invocations"),
                expires_in_days=args.get("expires_in_days"),
                created_by=str(args.get("created_by") or "OWNER"),
                audit=audit_hook(
                    "grant.created", actor="OWNER",
                    payload=lambda r: {**r, "scope": {}},
                ),
            )
        except InvalidAuthorityInput as exc:
            raise RpcError("bad_request", str(exc)) from None
        await self.relay.flush()
        return result

    def _require_purchases(self) -> None:
        if not self.balance_purchases_enabled:
            raise RpcError("denied")

    async def _purchase_call(self, call) -> dict[str, Any]:
        """One store purchase step. Malformed input is `bad_request` and
        changes nothing; any other failure propagates (outcome unknown)."""
        self._require_purchases()
        try:
            result = call()
        except (InvalidAuthorityInput, ValueError) as exc:
            raise RpcError("bad_request", str(exc)) from None
        await self.relay.flush()
        return result

    async def purchase_reserve(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_purchases()
        if set(args) != {"intent", "token_id"}:
            raise RpcError("bad_request", "purchase_reserve takes intent and token_id")
        return await self._purchase_call(lambda: self.store.purchase_reserve(
            intent=args["intent"], token_id=args["token_id"],
            audit=audit_hook("auth.purchase_reserved", actor="AUTH"),
            denial_audit=audit_hook("auth.purchase_denied", actor="AUTH"),
        ))

    async def purchase_claim(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_purchases()
        if set(args) != {"intent"}:
            raise RpcError("bad_request", "purchase_claim takes intent")
        return await self._purchase_call(lambda: self.store.purchase_claim(
            intent=args["intent"],
            audit=audit_hook("auth.purchase_claimed", actor="AUTH"),
            denial_audit=audit_hook("auth.purchase_denied", actor="AUTH"),
        ))

    async def purchase_cancel(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_purchases()
        if set(args) != {"intent", "reason"}:
            raise RpcError("bad_request", "purchase_cancel takes intent and reason")
        return await self._purchase_call(lambda: self.store.purchase_cancel(
            intent=args["intent"], reason=args["reason"],
            audit=audit_hook("auth.purchase_cancelled", actor="AUTH"),
        ))

    async def purchase_complete(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_purchases()
        if set(args) != {"intent", "operation_id"}:
            raise RpcError("bad_request", "purchase_complete takes intent and operation_id")
        return await self._purchase_call(lambda: self.store.purchase_complete(
            intent=args["intent"], operation_id=args["operation_id"],
            audit=audit_hook("auth.purchase_completed", actor="AUTH"),
        ))

    async def purchase_release(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_purchases()
        if set(args) != {"intent", "operation_id", "reason"}:
            raise RpcError("bad_request", "purchase_release takes intent, operation_id and reason")
        return await self._purchase_call(lambda: self.store.purchase_release(
            intent=args["intent"], operation_id=args["operation_id"], reason=args["reason"],
            audit=audit_hook("auth.purchase_released", actor="AUTH"),
        ))

    # -- metered activity: owner grants, Balance uid verbs, opt-in ----------

    async def _create_metered_grant(
        self, account_id: str, args: dict[str, Any]
    ) -> dict[str, Any]:
        """Owner-created `balance_metered` grant (opt-in only).

        Exact lifetime limit: `asset_code`, `service_id` and
        `max_total_subunits`. Optional `max_invocations` and
        `expires_in_days`. A USD ceiling, delegation or a scope are refused,
        not ignored."""
        if not self.balance_metered_enabled:
            raise RpcError("bad_request", f"unknown capability {BALANCE_METERED_CAPABILITY!r}")
        allowed = {
            "capability", "account_id", "asset_code", "service_id", "max_total_subunits",
            "max_invocations", "expires_in_days", "created_by",
        }
        neutral = {"max_spend_usd": None, "delegatable": False, "scope": {}}
        for key in set(args) - allowed:
            if key not in neutral or args[key] != neutral[key] or (
                key == "delegatable" and type(args[key]) is not bool
            ):
                raise RpcError("bad_request", f"unsupported metered grant field {key!r}")
        try:
            result = self.store.create_metered_grant(
                account_id=account_id,
                asset_code=args.get("asset_code"),
                service_id=args.get("service_id"),
                max_total_subunits=args.get("max_total_subunits"),
                max_invocations=args.get("max_invocations"),
                expires_in_days=args.get("expires_in_days"),
                created_by=str(args.get("created_by") or "OWNER"),
                audit=audit_hook(
                    "grant.created", actor="OWNER",
                    payload=lambda r: {**r, "scope": {}},
                ),
            )
        except InvalidAuthorityInput as exc:
            raise RpcError("bad_request", str(exc)) from None
        await self.relay.flush()
        return result

    def _require_metered(self) -> None:
        if not self.balance_metered_enabled:
            raise RpcError("denied")

    async def _metered_call(self, call) -> dict[str, Any]:
        """One store metered step. Malformed input is `bad_request` and
        changes nothing; any other failure propagates (outcome unknown)."""
        self._require_metered()
        try:
            result = call()
        except (InvalidAuthorityInput, ValueError) as exc:
            raise RpcError("bad_request", str(exc)) from None
        await self.relay.flush()
        return result

    async def metered_reserve(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_metered()
        if set(args) != {"intent", "token_id"}:
            raise RpcError("bad_request", "metered_reserve takes intent and token_id")
        return await self._metered_call(lambda: self.store.metered_reserve(
            intent=args["intent"], token_id=args["token_id"],
            audit=audit_hook("auth.metered_reserved", actor="AUTH"),
            denial_audit=audit_hook("auth.metered_denied", actor="AUTH"),
        ))

    async def metered_claim(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_metered()
        if set(args) != {"intent"}:
            raise RpcError("bad_request", "metered_claim takes intent")
        return await self._metered_call(lambda: self.store.metered_claim(
            intent=args["intent"],
            audit=audit_hook("auth.metered_claimed", actor="AUTH"),
            denial_audit=audit_hook("auth.metered_denied", actor="AUTH"),
        ))

    async def metered_cancel(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_metered()
        if set(args) != {"intent", "reason"}:
            raise RpcError("bad_request", "metered_cancel takes intent and reason")
        return await self._metered_call(lambda: self.store.metered_cancel(
            intent=args["intent"], reason=args["reason"],
            audit=audit_hook("auth.metered_cancelled", actor="AUTH"),
        ))

    async def metered_settle(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._require_metered()
        if set(args) != {"intent", "operation_id", "charged_amount"}:
            raise RpcError(
                "bad_request", "metered_settle takes intent, operation_id and charged_amount",
            )
        return await self._metered_call(lambda: self.store.metered_settle(
            intent=args["intent"], operation_id=args["operation_id"],
            charged_amount=args["charged_amount"],
            audit=audit_hook("auth.metered_settled", actor="AUTH"),
        ))

    async def revoke_grant(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        grant_id = str(args.get("grant_id") or "")
        reason = str(args.get("reason") or "owner revoked")
        # Recorded whether or not a grant matched, as before; `ok` says which.
        hook = audit_hook("grant.revoked", actor="OWNER")
        ok = self.store.revoke_grant(grant_id, reason, audit=hook)
        await self.relay.flush()
        return self._with_audit_outcome({"ok": ok}, hook)

    async def freeze(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        actor = str(args.get("actor") or "OWNER")
        reason = str(args.get("reason") or "manual")
        hook = audit_hook("system.freeze", actor=actor)
        result = self.store.freeze(reason, actor=actor, audit=hook)
        await self.relay.flush()
        return self._with_audit_outcome(result, hook)

    async def unfreeze(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        actor = str(args.get("actor") or "OWNER")
        reason = str(args.get("reason") or "manual")
        result = self.store.unfreeze(
            actor=actor, reason=reason,
            audit=audit_hook(
                "system.unfreeze", actor=actor,
                payload=lambda r: {"reason": reason, **r},
            ),
        )
        await self.relay.flush()
        return result

    async def issue_token(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        capability = str(args.get("capability") or "")
        if capability not in TOKEN_PREFIXES and capability not in self.optional_token_capabilities:
            raise RpcError("bad_request", f"unknown capability {capability!r}")
        if self.store.system_state()["state"] == STATE_FROZEN:
            raise RpcError("frozen", "cannot issue tokens while frozen")
        account_id = args.get("account_id")
        execution_id = args.get("execution_id")
        bound_ip = args.get("bound_ip")

        if not isinstance(account_id, str) or not account_id:
            raise RpcError("bad_request", "Account ID required")

        if not isinstance(execution_id, str) or not execution_id:
            raise RpcError("bad_request", "Execution ID required")

        if not isinstance(bound_ip, str) or not bound_ip:
            raise RpcError("bad_request", "Source IP required")

        try:
            ipaddress.ip_address(bound_ip)
            result = self.store.issue_token(
                capability=capability,
                agent_id=account_id,
                bound_ip=bound_ip,
                ttl_seconds=args.get("ttl_seconds"),
                account_id=account_id,
                execution_id=execution_id,
                audit=audit_hook(
                    "auth.token_issued", actor=str(args.get("actor") or "OWNER"),
                ),
                # The check above is a fast path; this one is authoritative.
                deny_if_frozen=True,
                optional_capabilities=self.optional_token_capabilities,
            )
        except SystemFrozen:
            raise RpcError("frozen", "cannot issue tokens while frozen") from None
        except ValueError:
            raise RpcError("bad_request", "Invalid credential binding") from None
        await self.relay.flush()
        return result

    async def issue_refresh_credential(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        account_id = args.get("account_id")
        execution_id = args.get("execution_id")

        if not isinstance(account_id, str) or not account_id:
            raise RpcError("bad_request", "Account ID required")

        if not isinstance(execution_id, str) or not execution_id:
            raise RpcError("bad_request", "Execution ID required")

        try:
            result = self.store.issue_refresh_credential(
                agent_id=account_id,
                label="supervisor",
                account_id=account_id,
                execution_id=execution_id,
                audit=audit_hook(
                    "auth.refresh_credential_issued", actor="credential_delivery",
                ),
            )
        except ValueError:
            raise RpcError("forbidden", "Invalid execution binding") from None
        await self.relay.flush()
        return result

    async def revoke_refresh_credential(
        self, ctx: CallContext, args: dict[str, Any]
    ) -> dict[str, Any]:
        cred_id = args.get("cred_id")

        if not isinstance(cred_id, str) or not cred_id:
            raise RpcError("bad_request", "Credential ID required")

        # Recorded whether or not a credential matched, as before.
        hook = audit_hook(
            "auth.refresh_credential_revoked", actor="credential_delivery",
        )
        revoked = self.store.revoke_refresh_credential(cred_id, audit=hook)
        await self.relay.flush()

        return self._with_audit_outcome({"revoked": revoked}, hook)

    async def mark_commit_trusted(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        """OWNER asserts a commit is a valid recovery point.

        Separate from the git push path on purpose: pushing proves the agent wrote
        something, not that it is safe to restore to.
        """
        try:
            result = self.store.mark_commit_trusted(
                sha=str(args.get("sha") or "").lower(),
                ref=str(args.get("ref") or "refs/heads/main"),
                marked_by=str(args.get("marked_by") or "OWNER"),
                note=str(args.get("note") or ""),
                audit=audit_hook("git.commit_trusted", actor="OWNER"),
            )
        except ValueError as exc:
            raise RpcError("bad_request", str(exc)) from None
        await self.relay.flush()
        return result

    async def revoke_commit_trust(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        sha = str(args.get("sha") or "").lower()
        reason = str(args.get("reason") or "owner revoked")
        hook = audit_hook("git.commit_trust_revoked", actor="OWNER")
        ok = self.store.revoke_commit_trust(sha, reason, audit=hook)
        await self.relay.flush()
        return self._with_audit_outcome({"ok": ok}, hook)

    async def trusted_commits(self, ctx: CallContext, args: dict[str, Any]) -> list[dict[str, Any]]:
        return self.store.trusted_commits(
            before=args.get("before"), limit=int(args.get("limit") or 50)
        )

    async def revoke_all_tokens(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        reason = str(args.get("reason") or "owner revoked")
        hook = audit_hook("auth.tokens_revoked", actor="OWNER")
        count = self.store.revoke_all_tokens(reason, audit=hook)
        await self.relay.flush()
        return self._with_audit_outcome({"revoked": count}, hook)

    # -- wiring ----------------------------------------------------------

    def build_server(self) -> RpcServer:
        cfg = self.config
        spenders = cfg.uids(Role.INFER, Role.FETCH)
        consumers = cfg.uids(Role.INFER, Role.FETCH, Role.CAP, Role.PKG)
        readers = cfg.uids(
            Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.DASH, Role.KILLSWITCH
        )
        owner = cfg.uids(Role.DASH)
        introspectors = set(readers)
        if self.balance_reader_uid is not None:
            # Opt-in only (balance.account_reads); `introspect` and nothing else.
            introspectors.add(self.balance_reader_uid)

        handlers = {
            "introspect": self.introspect,
            "system_state": self.system_state,
            "grants": self.grants,
            "limits": self.limits,
            "usage_reserve": self.usage_reserve,
            "usage_settle": self.usage_settle,
            "usage_release": self.usage_release,
            "usage_claim": self.usage_claim,
            "rate_consume": self.rate_consume,
            "record_meter": self.record_meter,
            "usage_summary": self.usage_summary,
            "create_account": self.create_account,
            "create_execution": self.create_execution,
            "revoke_execution_credentials": self.revoke_execution_credentials,
            "create_grant": self.create_grant,
            "revoke_grant": self.revoke_grant,
            "freeze": self.freeze,
            "unfreeze": self.unfreeze,
            "issue_token": self.issue_token,
            "issue_refresh_credential": self.issue_refresh_credential,
            "revoke_refresh_credential": self.revoke_refresh_credential,
            "revoke_all_tokens": self.revoke_all_tokens,
            "mark_commit_trusted": self.mark_commit_trusted,
            "revoke_commit_trust": self.revoke_commit_trust,
            "trusted_commits": self.trusted_commits,
            "audit_outbox_status": self.audit_outbox_status,
        }
        policy = UidPolicy(
            verb_uids={
                "introspect": introspectors,
                "system_state": readers,
                "grants": readers,
                "limits": readers,
                "usage_reserve": spenders,
                "usage_settle": cfg.uids(Role.TELEMETRY, Role.FETCH),
                "usage_release": spenders,
                "usage_claim": cfg.uids(Role.INFER),
                "rate_consume": consumers,
                "record_meter": consumers,
                "usage_summary": cfg.uids(Role.DASH, Role.CAP, Role.KILLSWITCH),
                # Owner-only. The kernel decides whether a caller is the
                # dashboard; no message body can claim it.
                "create_account": owner,
                "create_execution": owner,
                "revoke_execution_credentials": owner,
                "create_grant": owner,
                "revoke_grant": owner,
                "unfreeze": owner,
                "issue_token": owner,
                "issue_refresh_credential": cfg.uids(Role.DELIVERY),
                "revoke_refresh_credential": cfg.uids(Role.DELIVERY),
                "revoke_all_tokens": owner,
                # Creating a recovery point is an OWNER judgement, so it is an
                # owner verb. Reading them is not.
                "mark_commit_trusted": owner,
                "revoke_commit_trust": owner,
                "trusted_commits": readers,
                # Delivery health of the audit trail: owner only.
                "audit_outbox_status": owner,
                # Killswitch may freeze but may not unfreeze -- authority is
                # hard to gain and easy to lose.
                "freeze": owner | cfg.uids(Role.KILLSWITCH),
            }
        )
        if self.balance_transfers_enabled and self.balance_reader_uid is not None:
            # Opt-in only (balance.account_transfers). These verbs do not
            # exist otherwise, and only the Balance uid may call them.
            for verb, handler in (
                ("transfer_reserve", self.transfer_reserve),
                ("transfer_claim", self.transfer_claim),
                ("transfer_cancel", self.transfer_cancel),
                ("transfer_complete", self.transfer_complete),
            ):
                handlers[verb] = handler
                policy.verb_uids[verb] = {self.balance_reader_uid}
        if self.balance_purchases_enabled and self.balance_reader_uid is not None:
            # Opt-in only (balance.account_purchases). Balance uid only.
            for verb, handler in (
                ("purchase_reserve", self.purchase_reserve),
                ("purchase_claim", self.purchase_claim),
                ("purchase_cancel", self.purchase_cancel),
                ("purchase_complete", self.purchase_complete),
                ("purchase_release", self.purchase_release),
            ):
                handlers[verb] = handler
                policy.verb_uids[verb] = {self.balance_reader_uid}
        if self.balance_metered_enabled and self.balance_reader_uid is not None:
            # Opt-in only (balance.account_metered). Balance uid only.
            for verb, handler in (
                ("metered_reserve", self.metered_reserve),
                ("metered_claim", self.metered_claim),
                ("metered_cancel", self.metered_cancel),
                ("metered_settle", self.metered_settle),
            ):
                handlers[verb] = handler
                policy.verb_uids[verb] = {self.balance_reader_uid}
        return RpcServer(cfg.paths.auth_socket, handlers=handlers, policy=policy)


# --------------------------------------------------------------------------
# Supervisor-facing HTTP (token refresh)
# --------------------------------------------------------------------------


def build_http_app(service: AuthService) -> FastAPI:
    app = FastAPI(title="Control Plane Auth", docs_url=None, redoc_url=None, openapi_url=None)
    allowed_ips = {
        ipaddress.ip_address(ip) for ip in service.config.agent_source_ips if ip
    }

    def _source_allowed(request: Request) -> bool:
        if not allowed_ips:
            return True  # unset means unconfigured, not unrestricted; see startup check
        client = request.client
        if client is None:
            return False
        try:
            return ipaddress.ip_address(client.host) in allowed_ips
        except ValueError:
            return False

    async def _delegation_request(request, action):
        if not _source_allowed(request):
            return JSONResponse({"error": "forbidden"}, status_code=403)

        token = request.headers.get("authorization", "")
        if not token.startswith("Bearer "):
            return JSONResponse({"error": "unauthorized"}, status_code=401)

        identity = service.store.introspect(
            token.removeprefix("Bearer ").strip(),
            capability="cap",
            source_ip=request.client.host if request.client else None,
        )

        if not identity["valid"]:
            return JSONResponse({"error": "unauthorized"}, status_code=401)

        account_id = identity.get("account_id")
        execution_id = identity.get("execution_id")

        if not account_id or not execution_id:
            return JSONResponse({"error": "account_required"}, status_code=403)

        if service.store.system_state()["state"] == "FROZEN":
            return JSONResponse({"error": "frozen"}, status_code=423)

        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError("Invalid request")

            # Revalidate after reading the request body.
            identity = service.store.introspect(
                token.removeprefix("Bearer ").strip(),
                capability="cap",
                source_ip=request.client.host if request.client else None,
            )

            if not identity["valid"]:
                return JSONResponse({"error": "unauthorized"}, status_code=401)

            if service.store.system_state()["state"] == "FROZEN":
                return JSONResponse({"error": "frozen"}, status_code=423)

            if action == "delegate":
                allowed = {
                    "parent_grant_id", "recipient_account_id",
                    "max_spend_usd", "max_invocations",
                    "expires_in_days", "delegatable", "revocable",
                }

                if set(body) - allowed:
                    raise ValueError("Unknown request fields")

                for key in ("parent_grant_id", "recipient_account_id"):
                    if not isinstance(body.get(key), str) or not body[key]:
                        raise ValueError("Missing or invalid " + key)

                # Actor and execution come from the authenticated token, never
                # from the body.
                result = service.store.delegate_grant(
                    actor_account_id=account_id, **body,
                    audit=audit_hook(
                        "grant.delegated", actor=account_id,
                        payload=lambda r: {**r, "actor_execution_id": execution_id},
                    ),
                )

            else:
                if set(body) != {"grant_id"}:
                    raise ValueError("Invalid request fields")

                if not isinstance(body["grant_id"], str):
                    raise ValueError("Invalid grant ID")

                hook = audit_hook(
                    "grant.delegation_revoked", actor=account_id,
                    payload=lambda r: {**r, "actor_execution_id": execution_id},
                )
                result = {
                    "grant_id": body["grant_id"],
                    "ok": service.store.revoke_delegation(
                        actor_account_id=account_id,
                        grant_id=body["grant_id"],
                        audit=hook,
                    ),
                }

                if not result["ok"]:
                    return JSONResponse(
                        {"error": "revocation_denied"}, status_code=403
                    )
                result = service._with_audit_outcome(result, hook)

        except SystemFrozen:
            # Same answer as the fast-path check above.
            return JSONResponse({"error": "frozen"}, status_code=423)
        except (ValueError, TypeError, OverflowError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        await service.relay.flush()

        return result

    @app.post("/authority/delegate")
    async def delegate(request: Request):
        return await _delegation_request(request, "delegate")

    @app.post("/authority/revoke")
    async def revoke(request: Request):
        return await _delegation_request(request, "revoke")

    @app.post("/token/refresh")
    async def refresh(request: Request, authorization: str = Header(default="")):
        """Mint fresh capability tokens for the supervisor.

        Fails closed on freeze. This is the second half of why freeze holds
        against a rooted agent host: the access tokens die, and so does the
        credential that would mint replacements.
        """
        if not _source_allowed(request):
            return JSONResponse({"error": "forbidden"}, status_code=403)

        if not authorization.startswith("Bearer "):
            return JSONResponse({"error": "unauthorized"}, status_code=401)

        credential = authorization.removeprefix("Bearer ").strip()

        try:
            body = await request.json()
        except ValueError:
            return JSONResponse({"error": "invalid_json"}, status_code=400)

        if not isinstance(body, dict):
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        requested = body.get("capabilities", ["infer", "fetch", "cap"])

        if not isinstance(requested, list) or not all(
            isinstance(c, str) for c in requested
        ):
            return JSONResponse({"error": "invalid_capabilities"}, status_code=400)

        bound_ip = request.client.host if request.client else None

        try:
            # One auth.token_issued event per token, in the same transaction
            # as the tokens. The account and execution come from the refresh
            # credential's stored binding.
            issued = service.store.refresh_access_tokens(
                credential=credential,
                capabilities=requested,
                bound_ip=bound_ip,
                audit=audit_hook("auth.token_issued", actor="SUPERVISOR"),
            )
        except ValueError:
            return JSONResponse({"error": "unauthorized"}, status_code=401)

        await service.relay.flush()

        tokens = {}

        for capability, result in issued.items():
            tokens[capability] = {
                "token": result["token"],
                "expires_at": result["expires_at"],
            }

        return {
            "tokens": tokens,
            "system_state": service.store.system_state()["state"],
        }

    @app.get("/state")
    async def state(request: Request):
        """Polled by the supervisor so it can stop the container on freeze.

        Hygiene, not enforcement: freeze already works via revocation, and this
        endpoint runs on a host we assume may be compromised.
        """
        if not _source_allowed(request):
            return JSONResponse({"error": "forbidden"}, status_code=403)
        return service.store.system_state()

    return app


async def main() -> None:
    import uvicorn

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    config = get_config()
    config.paths.ensure()

    if config.is_production and not config.agent_source_ips:
        raise SystemExit(
            "agent.source_ips is empty in production: capability tokens would not "
            "be IP-bound and the refresh endpoint would accept any source."
        )

    service = AuthService(config)
    server = service.build_server()
    await server.start()
    # Delivers audit events left pending by a previous run, then keeps going.
    service.start_relay()
    log.info("auth service ready: %s", config.paths.auth_db)

    host, _, port = (config.section("auth").get("http_bind") or "0.0.0.0:8448").rpartition(":")
    http = uvicorn.Server(
        uvicorn.Config(
            build_http_app(service), host=host or "0.0.0.0", port=int(port),
            **tls_options(config, host or "0.0.0.0"),
            log_level="info", access_log=False,
        )
    )
    try:
        await asyncio.gather(server.serve_forever(), http.serve())
    finally:
        # Unacknowledged events stay pending in auth.db for the next start.
        await service.stop_relay()


if __name__ == "__main__":
    asyncio.run(main())
