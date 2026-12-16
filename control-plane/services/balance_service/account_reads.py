"""Balance & Transactions: account-scoped, read-only reads bound to verified
Account & Authority identity (opt-in, internal).

What this is
------------
Three free, read-only queries for the account a `balance_read` token belongs
to: one of its own balances, the receipt of one of its own requests, and an
operation it took part in (initiator, payer owner or payee owner). Nothing
else: no setup, issuance, transfer, hold, capture, void, compensation,
funding or settlement is reachable from here, and the store connection used
is opened read-only by SQLite (`mode=ro` URI) with `query_only` on top
(BalanceStore.open_read_only).

Identity
--------
* Account & Authority stays authoritative for identity and access. The
  caller presents a `balance_read` token; this module asks Auth's existing
  `introspect` verb (over the auth socket, as the Balance uid) whether it is
  valid for that capability and from that source IP. Only the `account_id`
  Auth returns is used as the identity.
* That account id becomes the store's `TrustedCaller.principal`, with no
  capabilities (never `system`) and no actor. Execution id, display name and
  wallet (Balance account) id are never used as the identity, and no request
  argument can name or override it.
* The Balance store stays authoritative for amounts. Its own access checks
  decide what the principal may read (owner of the wallet; initiator, payer
  owner or payee owner of an operation; initiator of a request id).

Response contract (exact integers, never floats)
------------------------------------------------
balance:   account_id, asset_code, precision, posted, held, available
receipt:   operation_id, op_type, asset_code, precision, amount,
           payer_account_id, payee_account_id, compensates_operation_id,
           created_at, relation (+ hold_amount, released_amount for capture
           and void); the initiator additionally gets request_id, category,
           refs and hold_id.
Never returned: owner refs, initiator/actor principals, posting ids, event
ids, funding refs, request digests, tokens or any credential. An account or
operation that exists but is not the caller's is answered exactly like one
that does not exist (`not_found`).

Errors (RpcError codes)
-----------------------
unauthorized       token missing, invalid, revoked, expired, wrong
                   capability, wrong source IP, or system frozen
auth_unavailable   Auth could not be asked (fail closed, nothing read)
not_found          unknown, or not the caller's
bad_request        malformed or unexpected arguments
balance_unavailable the Balance database could not answer
denied             account reads are not enabled

Enablement (off by default; nothing changes for an existing config)
-------------------------------------------------------------------
    service_users:
      balance: <unix user the Balance process runs as>
    balance:
      account_reads: true

Read by common.config.balance_account_reads_enabled, the same predicate Auth
uses to allow the Balance uid to call `introspect` and the owner to issue
`balance_read` tokens. Auth enforces the opt-in itself when it receives an
introspection: while it is off, every `balance_read` token, including one
issued while it was on, is invalid, and a valid one must still have a
current, unblocked account/execution binding. In production the Balance uid
must belong to no other role (checked here and, independently, by Auth) and
be the uid this process runs as. No server is started anywhere:
build_read_server needs the internal caller role(s) named explicitly, and
choosing them (a future gateway) is a separate, later decision; in
production each caller role's uid must be exclusive too. In development
every role shares one uid, which shows the plumbing, not isolation.
"""

from __future__ import annotations

import logging
import os
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from common.clients import AuthClient
from common.config import (
    BALANCE_ACCOUNT_READS_FLAG,
    BALANCE_READ_CAPABILITY,
    BALANCE_SECTION,
    Config,
    ConfigError,
    Role,
    balance_account_reads_enabled,
)
from common.sockrpc import CallContext, RpcError, RpcServer, UidPolicy

from .errors import BalanceError, InvalidRequest, NotAuthorized, NotFound
from .store import KIND_ISSUANCE, BalanceStore, TrustedCaller

log = logging.getLogger(__name__)

#: Verbs of the read interface. There is deliberately no mutating verb.
READ_VERBS = ("account_balance", "account_receipt", "account_operation")

#: System states in which a valid token may read. FROZEN (or UNKNOWN) never.
READABLE_STATES = frozenset({"ACTIVE", "THROTTLED"})

BALANCE_FIELDS = ("account_id", "asset_code", "posted", "held", "available")
#: Receipt fields every authorized participant sees.
SHARED_RECEIPT_FIELDS = (
    "operation_id", "op_type", "asset_code", "amount",
    "payer_account_id", "payee_account_id", "compensates_operation_id", "created_at",
)
#: Present on capture and void receipts only.
OPTIONAL_SHARED_FIELDS = ("hold_amount", "released_amount")
#: Only for the account that initiated the operation.
INITIATOR_RECEIPT_FIELDS = ("request_id", "category", "refs", "hold_id")

_COMMON_ARGS = frozenset({"token", "source_ip"})


def check_account_reads_config(config: Config, *, process_uid: int | None = None) -> int:
    """Return the Balance reader uid, or raise ConfigError (fail closed)."""
    section = config.section(BALANCE_SECTION)
    flag = section.get(BALANCE_ACCOUNT_READS_FLAG, False)
    if type(flag) is not bool:
        raise ConfigError(f"{BALANCE_SECTION}.{BALANCE_ACCOUNT_READS_FLAG} must be true or false")
    if not flag:
        raise ConfigError(
            "Balance account reads are not enabled "
            f"({BALANCE_SECTION}.{BALANCE_ACCOUNT_READS_FLAG} is not true)"
        )
    if not config.has_role(Role.BALANCE):
        raise ConfigError(
            "Balance account reads need service_users.balance; "
            "no Balance service identity is configured"
        )
    if not balance_account_reads_enabled(config):
        raise ConfigError("Balance account reads are not enabled")

    uid = config.uid(Role.BALANCE)
    others = sorted(r.value for r in config.roles_of_uid(uid) if r is not Role.BALANCE)
    if config.is_production:
        if others:
            raise ConfigError(
                f"Refusing Balance account reads in production: the Balance uid {uid} "
                f"is shared with {', '.join(others)}"
            )
        running_as = os.geteuid() if process_uid is None else process_uid
        if running_as != uid:
            raise ConfigError(
                "Refusing Balance account reads in production: this process does "
                "not run as the configured Balance user"
            )
    elif others:
        log.warning(
            "DEVELOPMENT MODE: the Balance reader shares uid %s with %s; "
            "service isolation is NOT enforced.", uid, ", ".join(others),
        )
    return uid


@dataclass(frozen=True)
class VerifiedAccount:
    """Identity established by Auth introspection of a `balance_read` token.

    `account_id` is the identity. `execution_id` is kept only to show which
    execution presented the token; it never scopes anything.
    """

    account_id: str
    execution_id: str

    def caller(self) -> TrustedCaller:
        # No capabilities (in particular never `system`), no actor.
        return TrustedCaller(self.account_id)


class BalanceAccountReads:
    """The read-only interface. Build only through explicit configuration."""

    def __init__(
        self,
        store: BalanceStore,
        config: Config,
        *,
        authority: Any | None = None,
        process_uid: int | None = None,
    ) -> None:
        self.reader_uid = check_account_reads_config(config, process_uid=process_uid)
        if not getattr(store, "read_only", False):
            raise ConfigError(
                "Balance account reads need a read-only store connection "
                "(BalanceStore.open_read_only)"
            )
        self.config = config
        self.store = store
        #: Anything with AuthClient.introspect's signature and fail-closed
        #: result. Defaults to the real Auth socket.
        self.authority = authority or AuthClient(config.paths.auth_socket)

    # -- identity ----------------------------------------------------------

    async def verify(self, token: object, source_ip: object) -> VerifiedAccount:
        if not balance_account_reads_enabled(self.config):
            raise RpcError("denied")
        if not isinstance(token, str) or not token:
            raise RpcError("unauthorized")
        if source_ip is not None and not isinstance(source_ip, str):
            raise RpcError("bad_request", "source_ip must be a string")

        result = await self.authority.introspect(
            token, capability=BALANCE_READ_CAPABILITY, source_ip=source_ip,
        )
        if not result.valid:
            if result.reason == "auth_unavailable":
                raise RpcError("auth_unavailable")
            # The reason (revoked, expired, ip_mismatch, ...) is not passed on.
            raise RpcError("unauthorized")
        if (
            result.capability != BALANCE_READ_CAPABILITY
            or result.system_state not in READABLE_STATES
        ):
            raise RpcError("unauthorized")
        account_id, execution_id = result.account_id, result.execution_id
        if not (isinstance(account_id, str) and account_id
                and isinstance(execution_id, str) and execution_id):
            raise RpcError("unauthorized")
        try:
            TrustedCaller(account_id)
        except InvalidRequest:
            raise RpcError("unauthorized") from None
        return VerifiedAccount(account_id=account_id, execution_id=execution_id)

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _check_args(args: dict[str, Any], *names: str) -> None:
        unexpected = set(args) - _COMMON_ARGS - set(names)
        if unexpected:
            # Identity comes from the token only; nothing else is accepted.
            raise RpcError("bad_request", f"unexpected argument(s): {', '.join(sorted(map(str, unexpected)))}")

    @staticmethod
    def _read(fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        try:
            return fn()
        except (NotFound, NotAuthorized):
            # Someone else's and nonexistent look the same.
            raise RpcError("not_found") from None
        except InvalidRequest as exc:
            raise RpcError("bad_request", str(exc)) from None
        except (BalanceError, sqlite3.Error):
            log.exception("balance account read failed")
            raise RpcError("balance_unavailable") from None

    def _precision(self, asset_code: str) -> int:
        return self.store._asset(self.store.db, asset_code)["precision"]

    def _owner(self, account_id: str | None) -> str | None:
        if account_id is None:
            return None
        row = self.store.db.execute(
            "SELECT owner_ref FROM accounts WHERE account_id = ?", (account_id,)
        ).fetchone()
        return None if row is None else row["owner_ref"]

    def _receipt_view(self, verified: VerifiedAccount, receipt: dict[str, Any]) -> dict[str, Any]:
        principal = verified.account_id
        relation = []
        if receipt.get("initiator") == principal:
            relation.append("initiator")
        if self._owner(receipt.get("payer_account_id")) == principal:
            relation.append("payer")
        if self._owner(receipt.get("payee_account_id")) == principal:
            relation.append("payee")
        if not relation:
            # Defence in depth: the store's check already passed.
            raise NotFound("not a participant")
        view: dict[str, Any] = {k: receipt.get(k) for k in SHARED_RECEIPT_FIELDS}
        for key in OPTIONAL_SHARED_FIELDS:
            if key in receipt:
                view[key] = receipt[key]
        if "initiator" in relation:
            for key in INITIATOR_RECEIPT_FIELDS:
                view[key] = receipt.get(key)
        view["precision"] = self._precision(receipt["asset_code"])
        view["relation"] = relation
        return view

    # -- reads (plain methods) -----------------------------------------------

    def balance(self, verified: VerifiedAccount, account_id: object) -> dict[str, Any]:
        def read() -> dict[str, Any]:
            account = self.store.get_balance(verified.caller(), account_id)
            if account["kind"] == KIND_ISSUANCE:
                raise NotFound("not an account balance")
            view = {k: account[k] for k in BALANCE_FIELDS}
            view["precision"] = self._precision(account["asset_code"])
            return view
        return self._read(read)

    def receipt(self, verified: VerifiedAccount, request_id: object) -> dict[str, Any]:
        return self._read(lambda: self._receipt_view(
            verified, self.store.get_receipt(verified.caller(), request_id)
        ))

    def operation(self, verified: VerifiedAccount, operation_id: object) -> dict[str, Any]:
        return self._read(lambda: self._receipt_view(
            verified, self.store.get_operation(verified.caller(), operation_id)
        ))

    # -- RPC handlers ----------------------------------------------------------

    async def account_balance(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "account_id")
        verified = await self.verify(args.get("token"), args.get("source_ip"))
        return self.balance(verified, args.get("account_id"))

    async def account_receipt(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "request_id")
        verified = await self.verify(args.get("token"), args.get("source_ip"))
        return self.receipt(verified, args.get("request_id"))

    async def account_operation(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "operation_id")
        verified = await self.verify(args.get("token"), args.get("source_ip"))
        return self.operation(verified, args.get("operation_id"))


def check_caller_roles(config: Config, caller_roles: Iterable[Role], *, interface: str) -> set[int]:
    """The uids of the explicitly named internal caller role(s) of a Balance
    interface, or ConfigError. Every role must be configured and must not be
    Balance itself; in production each role's uid must be exclusive to it."""
    roles = tuple(caller_roles)
    if not roles:
        raise ConfigError(f"name the internal caller role(s) of the Balance {interface} interface")
    for role in roles:
        if not isinstance(role, Role):
            raise ConfigError(f"not a service role: {role!r}")
        if role is Role.BALANCE:
            raise ConfigError(
                f"the Balance service cannot be a caller of its own {interface} interface"
            )
        if not config.has_role(role):
            raise ConfigError(f"caller role {role.value} has no configured service user")
        if config.is_production:
            uid = config.uid(role)
            others = sorted(r.value for r in config.roles_of_uid(uid) if r is not role)
            if others:
                raise ConfigError(
                    f"Refusing the Balance {interface} interface in production: caller role "
                    f"{role.value} uid {uid} is shared with {', '.join(others)}"
                )
    return config.uids(*roles)


def build_read_server(
    reads: BalanceAccountReads,
    socket_path: str | Path,
    *,
    caller_roles: Iterable[Role],
) -> RpcServer:
    """A unix-socket server for the three read verbs, reachable only from the
    explicitly named internal caller role(s). There is no default caller and
    nothing starts this server; see the module docstring.

    Every caller role must be configured and must not be Balance itself. In
    production each caller role's uid must also be exclusive to that role
    (shared with no other role, the Balance reader included), so the kernel
    uid identifies exactly the caller that was authorized."""
    config = reads.config
    uids = check_caller_roles(config, caller_roles, interface="read")
    handlers = {
        "account_balance": reads.account_balance,
        "account_receipt": reads.account_receipt,
        "account_operation": reads.account_operation,
    }
    policy = UidPolicy(verb_uids={verb: set(uids) for verb in READ_VERBS})
    return RpcServer(socket_path, handlers=handlers, policy=policy)
