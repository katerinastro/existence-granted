"""Checks shared by callers spending their own wallet."""

import sqlite3

from common.sockrpc import RpcError

from .errors import InvalidRequest
from .store import KIND_AGENT, TrustedCaller


async def verify_payer(authority, capability: str, token: object, source_ip: object) -> tuple[str, str, str]:
    """The service chooses the capability. Request arguments never select it."""
    if not isinstance(token, str) or not token:
        raise RpcError("unauthorized")
    if source_ip is not None and not isinstance(source_ip, str):
        raise RpcError("bad_request", "source_ip must be a string")
    result = await authority.introspect(token, capability=capability, source_ip=source_ip)
    if not result.valid:
        if result.reason == "auth_unavailable":
            raise RpcError("auth_unavailable")
        raise RpcError("unauthorized")
    if result.capability != capability or result.system_state not in ("ACTIVE", "THROTTLED"):
        raise RpcError("unauthorized")
    ids = (result.account_id, result.execution_id, result.token_id)
    if not all(isinstance(v, str) and v for v in ids):
        raise RpcError("unauthorized")
    try:
        TrustedCaller(result.account_id)
    except InvalidRequest:
        raise RpcError("unauthorized") from None
    return ids


def available_in(conn: sqlite3.Connection, intent: dict) -> int:
    """Preflight in the recording transaction. The hold rechecks available funds."""
    source = conn.execute(
        "SELECT a.asset_code, a.kind, a.owner_ref, b.posted, b.held "
        "FROM accounts a JOIN balances b ON b.account_id = a.account_id "
        "WHERE a.account_id = ?", (intent["payer_account_id"],),
    ).fetchone()
    if source is None or source["kind"] != KIND_AGENT or source["owner_ref"] != intent["account_id"]:
        raise RpcError("not_found")
    if source["asset_code"] != intent["asset_code"]:
        raise RpcError("bad_request", "the paying wallet holds another asset")
    return source["posted"] - source["held"]
