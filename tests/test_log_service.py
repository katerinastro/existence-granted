"""Trusted log: append-only semantics, hash chaining, tamper detection,
redaction at the write boundary, separation of agent claims, per-account
attribution, and the citation cross-check index.

All account ids and URLs here are synthetic.
"""

from __future__ import annotations

import dataclasses
import json

import pytest

from common.clients import LogClient
from common.config import ConfigError, Mode, Role
from common.dbutil import transaction
from common.redact import default_redactor
from common.sockrpc import CallContext, RpcClient, RpcError
from services.log_service.service import LogService

pytestmark = pytest.mark.asyncio

ACCOUNT_A = "00000000-0000-4000-8000-00000000000a"
ACCOUNT_B = "00000000-0000-4000-8000-00000000000b"


@pytest.fixture
async def log_service(config):
    service = LogService(config)
    server = service.build_server()
    await server.start()
    yield service, config.paths.log_socket
    await server.stop()


async def test_append_builds_a_hash_chain(log_service):
    service, socket_path = log_service
    client = LogClient(socket_path, producer="test")

    for i in range(5):
        assert await client.event("test.event", actor="SYSTEM", payload={"i": i}) == i + 1

    result = await RpcClient(socket_path).call("verify", from_seq=1)
    assert result["ok"] is True
    assert result["checked"] == 5


async def test_tampering_with_a_payload_breaks_the_chain(log_service):
    """The chain does not prevent an edit by someone with the database file --
    it makes a partial edit detectable. (A full re-hash of the chain is not
    detectable this way; see common/hashchain.py.)"""
    service, socket_path = log_service
    client = LogClient(socket_path, producer="test")
    for i in range(5):
        await client.event("test.event", actor="SYSTEM", payload={"i": i})

    with transaction(service.db) as conn:
        conn.execute(
            "UPDATE trusted_events SET payload = ? WHERE seq = 3",
            (json.dumps({"i": 999}),),
        )

    result = await RpcClient(socket_path).call("verify", from_seq=1)
    assert result["ok"] is False
    assert result["first_bad_seq"] == 3


async def test_deleting_an_entry_is_detected_as_a_gap(log_service):
    service, socket_path = log_service
    client = LogClient(socket_path, producer="test")
    for i in range(5):
        await client.event("test.event", actor="SYSTEM", payload={"i": i})

    with transaction(service.db) as conn:
        conn.execute("DELETE FROM trusted_events WHERE seq = 3")

    result = await RpcClient(socket_path).call("verify", from_seq=1)
    assert result["ok"] is False
    assert result["reason"].startswith("sequence gap")


async def test_no_mutation_verb_is_reachable(log_service):
    """There is no update or delete verb at any uid. A caller that wants one
    gets the same response as a caller naming a verb that does not exist."""
    _, socket_path = log_service
    client = RpcClient(socket_path)
    for verb in ("update", "delete", "truncate", "rewrite", "drop"):
        with pytest.raises(RpcError) as excinfo:
            await client.call(verb, seq=1)
        assert excinfo.value.code == "denied"


async def test_secrets_are_redacted_at_the_write_boundary(log_service):
    """A caller that forgets to redact must not be able to write a live secret
    into the permanent record."""
    service, socket_path = log_service
    default_redactor.register_secret("sk-ant-LIVEKEYVALUE1234567890")

    # Call the RPC directly, bypassing LogClient's own client-side scrub.
    await RpcClient(socket_path).call(
        "append",
        producer="test",
        event_type="test.event",
        actor="SYSTEM",
        payload={
            "authorization": "Bearer abcdefghijklmnopqrstuvwxyz",
            "note": "the key is sk-ant-LIVEKEYVALUE1234567890 here",
        },
    )

    rows = await RpcClient(socket_path).call("query", event_type="test.event")
    payload = rows[0]["payload"]
    assert payload["authorization"] == "[REDACTED]"
    assert "sk-ant-LIVEKEYVALUE" not in payload["note"]


async def test_agent_claims_are_a_separate_stream(log_service):
    """An agent's self-reports must never appear alongside what infrastructure
    actually observed."""
    _, socket_path = log_service
    client = LogClient(socket_path, producer="test")

    await client.event("payment.executed", actor="SYSTEM", payload={"usd": 20})
    await client.agent_claim(
        "self_report", {"claim": "I spent $20"}, account_id=ACCOUNT_A
    )

    trusted = await RpcClient(socket_path).call("query", limit=100)
    assert len(trusted) == 1
    assert trusted[0]["event_type"] == "payment.executed"

    stats = await RpcClient(socket_path).call("stats")
    assert stats["trusted_events"] == 1
    assert stats["agent_claims"] == 1


async def test_citation_cross_check_matches_only_real_fetches(log_service):
    """The control that catches fabricated evidence an agent cites."""
    _, socket_path = log_service
    client = LogClient(socket_path, producer="research_proxy")

    await client.event(
        "research.fetch",
        actor=ACCOUNT_A,
        payload={
            "account_id": ACCOUNT_A,
            "url": "https://example.com/pricing?utm_source=x",
            "status": 200,
            "content_hash": "abc123",
            "body_key": "fetch_bodies/abc123",
        },
    )

    result = await RpcClient(socket_path).call(
        "fetched_urls",
        account_id=ACCOUNT_A,
        urls=[
            "https://example.com/pricing",          # same page, tracking param stripped
            "https://EXAMPLE.com/pricing/",         # case + trailing slash
            "https://example.com/never-visited",    # fabricated citation
        ],
    )
    assert result["https://example.com/pricing"]["fetched"] is True
    assert result["https://EXAMPLE.com/pricing/"]["fetched"] is True
    assert result["https://example.com/never-visited"]["fetched"] is False


async def test_worm_export_is_incremental(log_service):
    service, socket_path = log_service
    client = LogClient(socket_path, producer="test")

    for i in range(3):
        await client.event("test.event", actor="SYSTEM", payload={"i": i})
    assert service.export_pending() == 3
    assert service.export_pending() == 0

    await client.event("test.event", actor="SYSTEM", payload={"i": 3})
    assert service.export_pending() == 1

    exported = sorted((service.config.paths.worm_dir / "trusted_events").iterdir())
    assert len(exported) == 2
    lines = exported[0].read_text().strip().split("\n")
    assert json.loads(lines[0])["seq"] == 1


async def test_old_and_new_credentials_are_redacted(log_service):
    """Current cp* tokens and the legacy a001* tokens (still accepted by the
    auth store, see test_legacy_credentials_remain_valid) are both scrubbed."""
    _, socket_path = log_service

    prefixes = (
        "cpinf", "cpfch", "cpcap", "cppkg", "cpgit", "cprfr",
        "a001inf", "a001fch", "a001cap",
        "a001pkg", "a001git", "a001rfr",
    )
    credentials = [prefix + "_" + "X" * 43 for prefix in prefixes]

    client = RpcClient(socket_path)
    await client.call(
        "append",
        producer="test",
        event_type="test.credential_redaction",
        actor="SYSTEM",
        payload={"note": " ".join(credentials)},
    )

    rows = await client.call(
        "query", event_type="test.credential_redaction"
    )

    for credential in credentials:
        assert credential not in rows[0]["payload"]["note"]


# --------------------------------------------------------------------------
# Chain anchoring: deletion at the start of a verification window
# --------------------------------------------------------------------------


async def test_deleting_the_first_entry_is_detected(log_service):
    """Without anchoring, a run starting at seq 2 verified cleanly when seq 1
    was gone: the first entry of a window was trusted as given."""
    service, socket_path = log_service
    client = LogClient(socket_path, producer="test")
    for i in range(3):
        await client.event("test.event", actor="SYSTEM", payload={"i": i})

    with transaction(service.db) as conn:
        conn.execute("DELETE FROM trusted_events WHERE seq = 1")

    result = await RpcClient(socket_path).call("verify", from_seq=1)
    assert result["ok"] is False
    assert result["reason"].startswith("sequence gap")


async def test_deleting_the_window_start_is_detected(log_service):
    service, socket_path = log_service
    client = LogClient(socket_path, producer="test")
    for i in range(5):
        await client.event("test.event", actor="SYSTEM", payload={"i": i})

    with transaction(service.db) as conn:
        conn.execute("DELETE FROM trusted_events WHERE seq = 3")

    result = await RpcClient(socket_path).call("verify", from_seq=3)
    assert result["ok"] is False


async def test_window_must_link_to_the_preceding_entry(log_service):
    service, socket_path = log_service
    client = LogClient(socket_path, producer="test")
    for i in range(4):
        await client.event("test.event", actor="SYSTEM", payload={"i": i})

    # Rewrite entry 2 consistently with itself (fresh entry_hash). Verifying
    # only from 3 onward must still notice that 3 no longer links to it.
    with transaction(service.db) as conn:
        conn.execute("UPDATE trusted_events SET entry_hash = ? WHERE seq = 2", ("f" * 64,))

    result = await RpcClient(socket_path).call("verify", from_seq=3)
    assert result["ok"] is False
    assert result["first_bad_seq"] == 3
    assert "anchor" in result["reason"]


async def test_first_entry_must_link_to_genesis(log_service):
    service, socket_path = log_service
    client = LogClient(socket_path, producer="test")
    await client.event("test.event", actor="SYSTEM", payload={"i": 0})

    with transaction(service.db) as conn:
        conn.execute("UPDATE trusted_events SET prev_hash = ? WHERE seq = 1", ("1" * 64,))

    result = await RpcClient(socket_path).call("verify", from_seq=1)
    assert result["ok"] is False
    assert result["first_bad_seq"] == 1


async def test_negative_limit_cannot_bypass_the_query_cap(log_service, monkeypatch):
    """SQLite reads LIMIT -1 as "no limit"."""
    import services.log_service.service as log_module

    monkeypatch.setattr(log_module, "MAX_QUERY_LIMIT", 3)
    _, socket_path = log_service
    client = LogClient(socket_path, producer="test")
    for i in range(5):
        await client.event("test.event", actor="SYSTEM", payload={"i": i})

    rows = await RpcClient(socket_path).call("query", limit=-1)
    assert len(rows) <= 3


# --------------------------------------------------------------------------
# Multiple accounts
# --------------------------------------------------------------------------


async def test_claims_require_an_account(log_service):
    _, socket_path = log_service
    with pytest.raises(RpcError) as excinfo:
        await RpcClient(socket_path).call(
            "append_claim", producer="test", claim_type="self_report",
            payload={"claim": "unattributed"},
        )
    assert excinfo.value.code == "bad_request"


async def test_claims_are_attributed_per_account(log_service):
    service, socket_path = log_service
    client = LogClient(socket_path, producer="test")

    await client.agent_claim("self_report", {"claim": "a"}, account_id=ACCOUNT_A)
    await client.agent_claim(
        "self_report", {"claim": "b"}, account_id=ACCOUNT_B, execution_id="exec-b-1"
    )

    rows = service.db.execute(
        "SELECT account_id, execution_id, payload FROM agent_claims ORDER BY seq"
    ).fetchall()
    assert [(r["account_id"], r["execution_id"]) for r in rows] == [
        (ACCOUNT_A, None),
        (ACCOUNT_B, "exec-b-1"),
    ]
    # Claims never leak into the trusted stream, whichever account made them.
    assert await RpcClient(socket_path).call("query") == []


async def test_citation_check_is_scoped_to_the_citing_account(log_service):
    """Account B must not pass the check by citing a page only A fetched, and an
    unattributed fetch counts for nobody."""
    _, socket_path = log_service
    client = LogClient(socket_path, producer="research_proxy")

    await client.event(
        "research.fetch", actor=ACCOUNT_A,
        payload={"account_id": ACCOUNT_A, "url": "https://example.com/a", "status": 200},
    )
    await client.event(
        "research.fetch", actor="SYSTEM",
        payload={"url": "https://example.com/unattributed", "status": 200},
    )

    urls = ["https://example.com/a", "https://example.com/unattributed"]
    for_a = await client.fetch_log_contains(urls, account_id=ACCOUNT_A)
    for_b = await client.fetch_log_contains(urls, account_id=ACCOUNT_B)

    assert for_a["https://example.com/a"]["fetched"] is True
    assert for_a["https://example.com/unattributed"]["fetched"] is False
    assert for_b["https://example.com/a"]["fetched"] is False
    assert for_b["https://example.com/unattributed"]["fetched"] is False


async def test_citation_check_requires_an_account(log_service):
    _, socket_path = log_service
    with pytest.raises(RpcError) as excinfo:
        await RpcClient(socket_path).call("fetched_urls", urls=["https://example.com/"])
    assert excinfo.value.code == "bad_request"


# --------------------------------------------------------------------------
# Service authentication: who may write the authority record
# --------------------------------------------------------------------------


@pytest.fixture
def separated_config(config):
    """Distinct synthetic uids per role. In the development config every role is
    the current uid, which makes per-uid checks vacuous over a real socket, so
    these tests call the handler directly with a kernel-shaped CallContext."""
    uids = {role: 20_000 + i for i, role in enumerate(Role)}
    return dataclasses.replace(config, service_uids=uids)


def _ctx(cfg, role: Role) -> CallContext:
    return CallContext(uid=cfg.uid(role), gid=None, pid=None)


@pytest.mark.parametrize(
    "event_type",
    [
        "account.created",
        "execution.credentials_revoked",
        "grant.created",
        "grant.delegated",
        "auth.token_issued",
        "system.freeze",
        "system.unfreeze",
        "inference.settled",
        "git.commit_trusted",
    ],
)
async def test_authority_events_are_reserved_for_the_auth_service(
    separated_config, event_type
):
    service = LogService(separated_config)

    # Any other writer, including the dashboard and the killswitch, is refused.
    for role in (Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.DASH, Role.KILLSWITCH):
        with pytest.raises(RpcError) as excinfo:
            await service.append(
                _ctx(separated_config, role),
                {"producer": "forger", "event_type": event_type, "actor": "OWNER",
                 "payload": {"account_id": ACCOUNT_A}},
            )
        assert excinfo.value.code == "denied"

    result = await service.append(
        _ctx(separated_config, Role.AUTH),
        {"producer": "auth_service", "event_type": event_type, "actor": "OWNER",
         "payload": {"account_id": ACCOUNT_A}},
    )
    assert result["seq"] == 1


async def test_unreserved_events_remain_writable_by_other_services(separated_config):
    service = LogService(separated_config)
    result = await service.append(
        _ctx(separated_config, Role.CAP),
        {"producer": "capability_service", "event_type": "payment.executed",
         "actor": ACCOUNT_A, "payload": {"account_id": ACCOUNT_A, "usd": 1}},
    )
    assert result["seq"] == 1


@pytest.mark.parametrize(
    "event_type",
    ["Grant.created", " grant.created", "grant.created ", "grant..created",
     ".grant", "grant.", "grant created", "grant.créé"],
)
async def test_look_alike_event_types_are_rejected(separated_config, event_type):
    """Reserved-namespace matching is only sound if event types have one
    spelling."""
    service = LogService(separated_config)
    with pytest.raises(RpcError) as excinfo:
        await service.append(
            _ctx(separated_config, Role.FETCH),
            {"producer": "forger", "event_type": event_type, "payload": {}},
        )
    assert excinfo.value.code == "bad_request"


# --------------------------------------------------------------------------
# Review follow-up 1: producer comes from the peer uid, not the message
# --------------------------------------------------------------------------


async def test_event_producer_is_derived_from_the_peer_uid(separated_config):
    """The package proxy claiming to be the auth service is recorded as what
    the kernel says it is."""
    service = LogService(separated_config)
    await service.append(
        _ctx(separated_config, Role.PKG),
        {"producer": "auth_service", "event_type": "test.event", "payload": {}},
    )
    rows = await service.query(_ctx(separated_config, Role.DASH), {})
    assert rows[0]["producer"] == "pkg"
    assert (await service.verify(_ctx(separated_config, Role.DASH), {}))["ok"] is True


async def test_claim_producer_is_derived_from_the_peer_uid(separated_config):
    service = LogService(separated_config)
    await service.append_claim(
        _ctx(separated_config, Role.CAP),
        {"producer": "auth_service", "claim_type": "self_report",
         "account_id": ACCOUNT_A, "payload": {}},
    )
    row = service.db.execute("SELECT producer FROM agent_claims").fetchone()
    assert row["producer"] == "cap"


async def test_shared_uid_producer_is_marked_unverified(config):
    """Development mode: every role is one uid, so the caller's label is kept
    only as an explicitly unverified, redacted, length-capped hint."""
    service = LogService(config)
    ctx = CallContext(uid=config.uid(Role.AUTH), gid=None, pid=None)

    await service.append(ctx, {"producer": "auth_service", "event_type": "test.event"})
    await service.append(ctx, {"producer": "cpinf_" + "S" * 43, "event_type": "test.event"})
    await service.append(ctx, {"producer": "p" * 500, "event_type": "test.event"})

    producers = [
        r["producer"] for r in await service.query(ctx, {"ascending": True})
    ]
    assert producers[0] == "unverified:auth_service"
    assert producers[1] == "unverified:[REDACTED]"
    assert producers[2] == "unverified:" + "p" * 64


# --------------------------------------------------------------------------
# Review follow-up 2: only the fetch service may record fetch evidence
# --------------------------------------------------------------------------


async def test_fetch_evidence_is_reserved_for_the_fetch_service(separated_config):
    service = LogService(separated_config)
    fetch = {
        "producer": "research_proxy", "event_type": "research.fetch",
        "actor": ACCOUNT_A,
        "payload": {"account_id": ACCOUNT_A, "url": "https://example.com/forged"},
    }

    for role in (Role.INFER, Role.CAP, Role.PKG, Role.AUTH, Role.DASH, Role.KILLSWITCH):
        with pytest.raises(RpcError) as excinfo:
            await service.append(_ctx(separated_config, role), fetch)
        assert excinfo.value.code == "denied"

    # A refused append leaves no trace in the trusted stream or the index.
    assert service.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0] == 0
    assert service.db.execute("SELECT COUNT(*) FROM fetch_index").fetchone()[0] == 0
    check = await service.fetched_urls(
        _ctx(separated_config, Role.CAP),
        {"account_id": ACCOUNT_A, "urls": ["https://example.com/forged"]},
    )
    assert check["https://example.com/forged"]["fetched"] is False

    await service.append(_ctx(separated_config, Role.FETCH), fetch)
    check = await service.fetched_urls(
        _ctx(separated_config, Role.CAP),
        {"account_id": ACCOUNT_A, "urls": ["https://example.com/forged"]},
    )
    assert check["https://example.com/forged"]["fetched"] is True


# --------------------------------------------------------------------------
# Review follow-up 3: secrets in metadata, not only in payloads
# --------------------------------------------------------------------------

BEARER = "Bearer abcdefghijklmnopqrstuvwxyz0123"
LOWERCASE_TOKEN = "cpinf_" + "a" * 43  # also a valid-looking event type


async def test_event_actor_is_redacted(separated_config):
    service = LogService(separated_config)
    await service.append(
        _ctx(separated_config, Role.CAP),
        {"event_type": "test.event", "actor": f"agent {BEARER}", "payload": {}},
    )
    row = service.db.execute("SELECT actor FROM trusted_events").fetchone()
    assert BEARER not in row["actor"]
    assert "[REDACTED]" in row["actor"]
    assert (await service.verify(_ctx(separated_config, Role.DASH), {}))["ok"] is True


async def test_event_type_carrying_a_secret_is_refused(separated_config):
    service = LogService(separated_config)
    for event_type in (LOWERCASE_TOKEN, f"test.{LOWERCASE_TOKEN}"):
        with pytest.raises(RpcError) as excinfo:
            await service.append(
                _ctx(separated_config, Role.CAP), {"event_type": event_type, "payload": {}}
            )
        assert excinfo.value.code == "bad_request"
    assert service.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0] == 0


async def test_claim_type_is_redacted(separated_config):
    service = LogService(separated_config)
    await service.append_claim(
        _ctx(separated_config, Role.CAP),
        {"claim_type": f"note {BEARER}", "account_id": ACCOUNT_A, "payload": {}},
    )
    row = service.db.execute("SELECT claim_type FROM agent_claims").fetchone()
    assert BEARER not in row["claim_type"]


@pytest.mark.parametrize("field", ["account_id", "execution_id"])
async def test_claim_identifiers_carrying_a_secret_are_refused(separated_config, field):
    service = LogService(separated_config)
    args = {"claim_type": "self_report", "account_id": ACCOUNT_A, "payload": {}}
    args[field] = LOWERCASE_TOKEN
    with pytest.raises(RpcError) as excinfo:
        await service.append_claim(_ctx(separated_config, Role.CAP), args)
    assert excinfo.value.code == "bad_request"
    assert service.db.execute("SELECT COUNT(*) FROM agent_claims").fetchone()[0] == 0


async def test_no_metadata_secret_reaches_the_database_file(separated_config):
    """End to end over every caller-supplied field, checked in the raw files."""
    service = LogService(separated_config)
    cap = _ctx(separated_config, Role.CAP)
    await service.append(cap, {"producer": BEARER, "event_type": "test.event",
                               "actor": BEARER, "payload": {"note": BEARER}})
    await service.append_claim(cap, {"producer": BEARER, "claim_type": BEARER,
                                     "account_id": ACCOUNT_A, "payload": {"note": BEARER}})

    service.db.execute("PRAGMA wal_checkpoint(FULL)")
    ledger = separated_config.paths.ledger_db
    raw = b"".join(p.read_bytes() for p in ledger.parent.glob(ledger.name + "*") if p.is_file())
    assert raw
    assert b"abcdefghijklmnopqrstuvwxyz0123" not in raw


# --------------------------------------------------------------------------
# Production startup: every writing role needs its own uid
# --------------------------------------------------------------------------


def _production(config, uids):
    return dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids)


def _distinct_uids():
    return {role: 20_000 + i for i, role in enumerate(Role)}


async def test_production_starts_with_a_uid_per_role(config):
    service = LogService(_production(config, _distinct_uids()))
    assert service.config.is_production


async def test_production_refuses_writers_sharing_a_uid(config):
    uids = _distinct_uids()
    uids[Role.CAP] = uids[Role.AUTH]

    with pytest.raises(ConfigError) as excinfo:
        LogService(_production(config, uids))
    assert "auth, cap" in str(excinfo.value)
    # Refused before the ledger was created or opened.
    assert not config.paths.ledger_db.exists()


async def test_production_refuses_a_writer_sharing_with_a_non_writer(config):
    """Delivery cannot append, but sharing the auth uid would let its process
    write authority events as the auth service."""
    uids = _distinct_uids()
    uids[Role.DELIVERY] = uids[Role.AUTH]

    with pytest.raises(ConfigError) as excinfo:
        LogService(_production(config, uids))
    assert "auth, delivery" in str(excinfo.value)


async def test_production_allows_non_writers_to_share_among_themselves(config):
    """Only writing roles are constrained; this check is not a general
    one-user-per-service policy."""
    uids = _distinct_uids()
    uids[Role.TELEMETRY] = uids[Role.DELIVERY]
    LogService(_production(config, uids))


async def test_development_mode_still_starts_with_one_shared_uid(config):
    assert config.mode is Mode.DEVELOPMENT
    assert len(set(config.service_uids.values())) == 1
    LogService(config)
