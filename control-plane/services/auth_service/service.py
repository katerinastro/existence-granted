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
from common.config import Config, Role, get_config, tls_options
from common.sockrpc import CallContext, RpcError, RpcServer, UidPolicy

from common.dbutil import transaction
from .accounts import create_account, create_execution, get_account
from .store import STATE_FROZEN, TOKEN_PREFIXES, AuthStore, Limits, limits_from_config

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
        self.freeze_reasons = _reason_set(
            auth_cfg.get("freeze_on"), DEFAULT_FREEZE_REASONS
        )
        self.throttle_reasons = _reason_set(
            auth_cfg.get("throttle_on"), DEFAULT_THROTTLE_REASONS
        )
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

    async def _apply_auto_state(self, capability: str, reason: str, detail: dict[str, Any]) -> None:
        """Translate a deterministic denial into a state transition."""
        if reason in self.freeze_reasons:
            result = self.store.freeze(f"auto: {reason} ({capability})", actor="SYSTEM")
            await self.log.event(
                "auth.auto_freeze",
                actor="SYSTEM",
                payload={"capability": capability, "reason": reason, **detail, **result},
            )
        elif reason in self.throttle_reasons:
            result = self.store.throttle(f"auto: {reason} ({capability})")
            await self.log.event(
                "auth.auto_throttle",
                actor="SYSTEM",
                payload={"capability": capability, "reason": reason, **detail, **result},
            )

    # -- service verbs (read-only authority questions) -------------------

    async def introspect(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        token = args.get("token")
        if not isinstance(token, str) or not token:
            return {
                "valid": False, "reason": "missing_token", "capability": None,
                "agent_id": None, "token_id": None, "system_state": "UNKNOWN",
            }
        result = self.store.introspect(
            token,
            capability=str(args.get("capability") or ""),
            source_ip=args.get("source_ip"),
        )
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
        try:
            amount = float(args.get("amount_usd", 0.0))
        except (TypeError, ValueError):
            raise RpcError("bad_request", "amount_usd must be a number") from None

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
            self.store.record_meter(capability=capability, meter="denials")
            await self.log.event(
                "auth.reserve_denied",
                actor="AUTH",
                payload={
                    "capability": capability, "amount_usd": amount,
                    "reason": result["reason"], "window": result["window"],
                },
            )
            await self._apply_auto_state(
                capability, result["reason"],
                {"amount_usd": amount, "window": result["window"]},
            )
        return result

    async def usage_settle(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        try:
            actual = float(args.get("actual_usd", 0.0))
        except (TypeError, ValueError):
            raise RpcError("bad_request", "actual_usd must be a number") from None
        result = self.store.settle(
            str(args.get("reservation_id") or ""),
            actual,
            expected_model=args.get("expected_model"),
        )

        # Settling can be what crosses a cap: the reservation was sized on a
        # worst case, the real spend can be smaller or larger. Re-check.
        if result.get("ok"):
            capability = result["capability"]
            if capability == "infer" and not result.get("already_settled"):
                await self.log.event(
                    "inference.settled",
                    actor="AUTH",
                    payload={
                        "reservation_id": args["reservation_id"],
                        "model": args.get("expected_model"),
                        "cost_usd": result["settled_usd"],
                    },
                )

            summary = self.store.usage_summary()["capabilities"].get(capability, {})
            for budget in summary.get("budgets", []):
                if budget["remaining_usd"] <= 0:
                    await self._apply_auto_state(
                        capability, "budget_exceeded",
                        {"window": budget["window"], "used_usd": budget["used_usd"]},
                    )
                    break
        return result

    async def usage_claim(
        self, ctx: CallContext, args: dict[str, Any]
    ) -> dict[str, Any]:
        return self.store.claim_reservation(
            str(args.get("reservation_id") or ""),
            expected_model=args["expected_model"],
            max_output_tokens=args["max_output_tokens"],
            required_usd=args["required_usd"],
        )

    async def usage_release(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        return self.store.release(str(args.get("reservation_id") or ""))

    async def rate_consume(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        capability = str(args.get("capability") or "")
        meter = str(args.get("meter") or "")
        try:
            cost = float(args.get("cost", 1))
        except (TypeError, ValueError):
            raise RpcError("bad_request", "cost must be a number") from None

        result = self.store.consume_rate(capability=capability, meter=meter, cost=cost)
        if not result["allowed"]:
            self.store.record_meter(capability=capability, meter="denials")
            await self.log.event(
                "auth.rate_denied",
                actor="AUTH",
                payload={"capability": capability, "meter": meter, **result},
            )
            reason = "novel_domain_burst" if meter == "novel_domains" else result["reason"]
            await self._apply_auto_state(capability, reason, {"meter": meter})
        return result

    async def record_meter(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self.store.record_meter(
            capability=str(args.get("capability") or ""),
            meter=str(args.get("meter") or ""),
            amount=float(args.get("amount", 1)),
        )
        return {"ok": True}

    async def usage_summary(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        return self.store.usage_summary()

    # -- owner verbs (dashboard uid only) --------------------------------

    async def create_account(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        with transaction(self.store.db) as conn:
            account_id = create_account(conn, created_by="OWNER")

        result = {"account_id": account_id}
        await self.log.event("account.created", actor="OWNER", payload=result)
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
        await self.log.event("execution.created", actor="OWNER", payload=result)
        return result

    async def revoke_execution_credentials(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        execution_id = args.get("execution_id")
        reason = args.get("reason")

        if not isinstance(execution_id, str) or not execution_id:
            raise RpcError("bad_request", "Execution ID required")

        if not isinstance(reason, str) or not reason.strip():
            raise RpcError("bad_request", "Revocation reason required")

        try:
            result = self.store.revoke_execution_credentials(
                execution_id=execution_id, reason=reason
            )
        except ValueError:
            raise RpcError("bad_request", "Unknown execution") from None

        await self.log.event(
            "execution.credentials_revoked",
            actor="OWNER",
            payload={"execution_id": execution_id, "reason": reason, **result},
        )
        return result

    async def create_grant(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        capability = str(args.get("capability") or "")
        if not capability:
            raise RpcError("bad_request", "capability required")
        account_id = args.get("account_id")
        if not isinstance(account_id, str) or not account_id:
            raise RpcError("bad_request", "Account ID required")

        if get_account(self.store.db, account_id) is None:
            raise RpcError("bad_request", "Unknown account")

        delegatable = args.get("delegatable", False)
        if type(delegatable) is not bool:
            raise RpcError("bad_request", "Invalid delegatable flag")

        result = self.store.create_grant(
            account_id=account_id,
            capability=capability,
            scope=args.get("scope") or {},
            created_by=str(args.get("created_by") or "OWNER"),
            experiment_id=args.get("experiment_id"),
            request_id=args.get("request_id"),
            max_spend_usd=args.get("max_spend_usd"),
            max_invocations=args.get("max_invocations"),
            expires_in_days=args.get("expires_in_days"),
            delegatable=delegatable,
        )
        await self.log.event(
            "grant.created",
            actor="OWNER",
            payload={"account_id": account_id, "capability": capability, **result, "scope": args.get("scope") or {}},
        )
        return result

    async def revoke_grant(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        grant_id = str(args.get("grant_id") or "")
        reason = str(args.get("reason") or "owner revoked")
        ok = self.store.revoke_grant(grant_id, reason)
        await self.log.event(
            "grant.revoked", actor="OWNER", payload={"grant_id": grant_id, "reason": reason, "ok": ok}
        )
        return {"ok": ok}

    async def freeze(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        actor = str(args.get("actor") or "OWNER")
        reason = str(args.get("reason") or "manual")
        result = self.store.freeze(reason, actor=actor)
        await self.log.event("system.freeze", actor=actor, payload=result)
        return result

    async def unfreeze(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        actor = str(args.get("actor") or "OWNER")
        reason = str(args.get("reason") or "manual")
        result = self.store.unfreeze(actor=actor, reason=reason)
        await self.log.event(
            "system.unfreeze", actor=actor, payload={"reason": reason, **result}
        )
        return result

    async def issue_token(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        capability = str(args.get("capability") or "")
        if capability not in TOKEN_PREFIXES:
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
            )
        except ValueError:
            raise RpcError("bad_request", "Invalid credential binding") from None
        await self.log.event(
            "auth.token_issued",
            actor=str(args.get("actor") or "OWNER"),
            payload={
                "account_id": account_id,
                "execution_id": execution_id,
                "token_id": result["token_id"], "capability": capability,
                "expires_at": result["expires_at"], "bound_ip": args.get("bound_ip"),
            },
        )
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
            )
        except ValueError:
            raise RpcError("forbidden", "Invalid execution binding") from None
        await self.log.event(
            "auth.refresh_credential_issued",
            actor="credential_delivery",
            payload={"cred_id": result["cred_id"], "expires_at": result["expires_at"]},
        )
        return result

    async def revoke_refresh_credential(
        self, ctx: CallContext, args: dict[str, Any]
    ) -> dict[str, Any]:
        cred_id = args.get("cred_id")

        if not isinstance(cred_id, str) or not cred_id:
            raise RpcError("bad_request", "Credential ID required")

        revoked = self.store.revoke_refresh_credential(cred_id)

        await self.log.event(
            "auth.refresh_credential_revoked",
            actor="credential_delivery",
            payload={
                "cred_id": cred_id,
                "revoked": revoked,
            },
        )

        return {"revoked": revoked}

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
            )
        except ValueError as exc:
            raise RpcError("bad_request", str(exc)) from None
        await self.log.event("git.commit_trusted", actor="OWNER", payload=result)
        return result

    async def revoke_commit_trust(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        sha = str(args.get("sha") or "").lower()
        reason = str(args.get("reason") or "owner revoked")
        ok = self.store.revoke_commit_trust(sha, reason)
        await self.log.event(
            "git.commit_trust_revoked",
            actor="OWNER",
            payload={"sha": sha, "reason": reason, "ok": ok},
        )
        return {"ok": ok}

    async def trusted_commits(self, ctx: CallContext, args: dict[str, Any]) -> list[dict[str, Any]]:
        return self.store.trusted_commits(
            before=args.get("before"), limit=int(args.get("limit") or 50)
        )

    async def revoke_all_tokens(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        reason = str(args.get("reason") or "owner revoked")
        count = self.store.revoke_all_tokens(reason)
        await self.log.event(
            "auth.tokens_revoked", actor="OWNER", payload={"count": count, "reason": reason}
        )
        return {"revoked": count}

    # -- wiring ----------------------------------------------------------

    def build_server(self) -> RpcServer:
        cfg = self.config
        spenders = cfg.uids(Role.INFER, Role.FETCH)
        consumers = cfg.uids(Role.INFER, Role.FETCH, Role.CAP, Role.PKG)
        readers = cfg.uids(
            Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.DASH, Role.KILLSWITCH
        )
        owner = cfg.uids(Role.DASH)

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
        }
        policy = UidPolicy(
            verb_uids={
                "introspect": readers,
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
                # Killswitch may freeze but may not unfreeze -- authority is
                # hard to gain and easy to lose.
                "freeze": owner | cfg.uids(Role.KILLSWITCH),
            }
        )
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

        if not account_id or not identity.get("execution_id"):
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

                result = service.store.delegate_grant(
                    actor_account_id=account_id, **body
                )

                event = "grant.delegated"

            else:
                if set(body) != {"grant_id"}:
                    raise ValueError("Invalid request fields")

                if not isinstance(body["grant_id"], str):
                    raise ValueError("Invalid grant ID")

                result = {
                    "grant_id": body["grant_id"],
                    "ok": service.store.revoke_delegation(
                        actor_account_id=account_id,
                        grant_id=body["grant_id"],
                    ),
                }

                if not result["ok"]:
                    return JSONResponse(
                        {"error": "revocation_denied"}, status_code=403
                    )

                event = "grant.delegation_revoked"

        except (ValueError, TypeError, OverflowError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

        await service.log.event(
            event,
            actor=account_id,
            payload=result,
        )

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
            issued = service.store.refresh_access_tokens(
                credential=credential,
                capabilities=requested,
                bound_ip=bound_ip,
            )
        except ValueError:
            return JSONResponse({"error": "unauthorized"}, status_code=401)

        tokens = {}

        for capability, result in issued.items():
            tokens[capability] = {
                "token": result["token"],
                "expires_at": result["expires_at"],
            }

            await service.log.event(
                "auth.token_issued",
                actor="SUPERVISOR",
                payload={
                    "token_id": result["token_id"],
                    "capability": capability,
                    "expires_at": result["expires_at"],
                    "bound_ip": bound_ip,
                },
            )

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
    log.info("auth service ready: %s", config.paths.auth_db)

    host, _, port = (config.section("auth").get("http_bind") or "0.0.0.0:8448").rpartition(":")
    http = uvicorn.Server(
        uvicorn.Config(
            build_http_app(service), host=host or "0.0.0.0", port=int(port),
            **tls_options(config, host or "0.0.0.0"),
            log_level="info", access_log=False,
        )
    )
    import asyncio

    await asyncio.gather(server.serve_forever(), http.serve())


if __name__ == "__main__":
    import asyncio

    asyncio.run(main())
