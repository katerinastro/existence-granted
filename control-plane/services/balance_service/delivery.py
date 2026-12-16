"""Balance & Transactions -> Trusted Log delivery (post-commit, opt-in).

The Balance database stays the only authoritative monetary store. Each
committed operation already wrote its event into the store's own
`audit_outbox`, in the operation's transaction (see outbox.py). This module
sends those committed rows to the Trusted Log afterwards, using the same relay
as Account & Authority (common/outbox_relay.py) and the log's existing
stable-id receipts. It is not a distributed transaction:

* A log outage, refusal or lost response never touches balances, postings,
  holds or operations. The relay updates only the delivery columns of
  `audit_outbox` (status, attempts, errors, receipt), in short transactions,
  and never while awaiting the network.
* Delivery is at least once; the log records each (producer, event_id) once
  and answers a repeat with the original receipt.
* A row is marked delivered only on a receipt naming its event id with a
  well-formed seq, entry hash and time. That is a check of the receipt, not
  proof that the log's chain is intact: use the log's `verify` for that.

Enabling it needs explicit configuration (nothing changes for an existing
config):

    service_users:
      balance: <unix user the Balance process runs as>
    balance:
      trusted_log_delivery: true

Both conditions are read through common.config.balance_log_delivery_enabled,
the same predicate the Trusted Log applies to every incoming `balance.*`
append: a log whose own config lacks either refuses them (`denied`, retried,
rows stay pending). This client re-checks it before every pass as well.
`check_delivery_config` refuses to build the delivery otherwise, and in
production also refuses if the Balance uid is shared with any other role or
this process is not running as that uid. The production uid rule is the same
one the Trusted Log applies at startup to every writer
(log_service.check_writer_uid_separation), so the two cannot disagree about
whether a Balance identity is separate. Malformed optional tuning keys
(`delivery_settings`) also refuse delivery. In development every role is the
same uid; that mode shows the plumbing, not producer isolation.

No RPC verb is added. `BalanceLogDelivery.status()` is an in-process report
(counts, head of line, rejected rows; no payloads) for owner/operator tooling.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
from typing import Any

from common.clients import LogClient
from common.config import (
    BALANCE_DELIVERY_FLAG,
    BALANCE_SECTION,
    Config,
    ConfigError,
    Role,
    balance_log_delivery_enabled,
)
from common.external_receipt_events import (
    EXTERNAL_EVENT_TYPES,
    InvalidExternalEvent,
    check_external_event,
)
from common.metered_incident_events import (
    INCIDENT_EVENT_TYPES,
    InvalidIncidentEvent,
    check_incident_event,
)
from common.outbox_relay import OutboxRelay
from common.redact import default_redactor

from .store import EVENT_TYPES, SETUP_EVENT_TYPES, BalanceStore

log = logging.getLogger(__name__)

#: Label sent with each append. Informational only: the log derives the
#: producer from the caller's uid ("balance" with a dedicated uid).
BALANCE_PRODUCER_LABEL = "balance_service"

#: Every event type the store writes; the only ones this delivery will send.
DELIVERABLE_EVENT_TYPES: frozenset[str] = (
    frozenset(EVENT_TYPES.values()) | SETUP_EVENT_TYPES | INCIDENT_EVENT_TYPES
    | EXTERNAL_EVENT_TYPES
)

#: Local rejection codes (row kept, status `rejected`, never sent).
REJECT_UNAPPROVED_TYPE = "unapproved_event_type"
REJECT_REDACTION = "redaction_would_alter"
REJECT_UNREADABLE = "unreadable_event"
REJECT_MALFORMED = "malformed_financial_event"

#: Same names the Trusted Log reads (common.config), so both sides consult
#: one setting.
DELIVERY_SECTION = BALANCE_SECTION
DELIVERY_FLAG = BALANCE_DELIVERY_FLAG

#: Optional relay tuning keys in the `balance:` section, with their defaults.
#: Same names and defaults as the Auth relay (auth_service/service.py), plus
#: the per-send timeout. Unlike Auth, values are validated strictly: a wrong
#: type or out-of-range value refuses delivery (ConfigError) instead of being
#: coerced or silently clamped.
TUNING_DEFAULTS: dict[str, int | float] = {
    "outbox_batch_size": 50,
    "outbox_poll_seconds": 1.0,
    "outbox_retry_base_seconds": 1.0,
    "outbox_retry_max_seconds": 300.0,
    "outbox_flush_timeout_seconds": 2.0,
    "outbox_send_timeout_seconds": 15.0,
}
#: Largest accepted batch size and duration (seconds).
MAX_BATCH_SIZE = 10_000
MAX_SECONDS = 86_400.0
#: Prefix of the delivery keys. Any other key with this prefix is a typo and
#: is refused, so a misspelt setting is never silently ignored.
TUNING_PREFIX = "outbox_"


def delivery_settings(config: Config) -> dict[str, int | float]:
    """Validated relay tuning from the `balance:` section, or ConfigError.

    Does not check enablement or identity; see check_delivery_config.
    """
    section = config.section(DELIVERY_SECTION)
    unknown = sorted(
        str(k) for k in section
        if str(k).startswith(TUNING_PREFIX) and k not in TUNING_DEFAULTS
    )
    if unknown:
        raise ConfigError(
            f"unknown Balance delivery setting(s): "
            f"{', '.join(f'{DELIVERY_SECTION}.{k}' for k in unknown)}"
        )

    settings: dict[str, int | float] = {}
    for key, default in TUNING_DEFAULTS.items():
        value = section.get(key, default)
        name = f"{DELIVERY_SECTION}.{key}"
        if key == "outbox_batch_size":
            if type(value) is not int or not 1 <= value <= MAX_BATCH_SIZE:
                raise ConfigError(f"{name} must be an integer from 1 to {MAX_BATCH_SIZE}")
            settings[key] = value
            continue
        # bool is an int subclass; refuse it explicitly. NaN fails the range
        # check (every comparison with NaN is false), and so does infinity.
        if type(value) not in (int, float) or not 0 < value <= MAX_SECONDS:
            raise ConfigError(f"{name} must be a number of seconds above 0 and at most {MAX_SECONDS:g}")
        settings[key] = float(value)

    if settings["outbox_retry_max_seconds"] < settings["outbox_retry_base_seconds"]:
        raise ConfigError(
            f"{DELIVERY_SECTION}.outbox_retry_max_seconds must not be below "
            f"{DELIVERY_SECTION}.outbox_retry_base_seconds"
        )
    return settings


def check_delivery_config(config: Config, *, process_uid: int | None = None) -> int:
    """Return the Balance producer uid, or raise ConfigError.

    Fails closed: delivery must be switched on explicitly, the Balance
    service user must be configured, and in production that uid must belong
    to no other role and be the uid this process runs as.
    """
    section = config.section(DELIVERY_SECTION)
    flag = section.get(DELIVERY_FLAG, False)
    if type(flag) is not bool:
        raise ConfigError(f"{DELIVERY_SECTION}.{DELIVERY_FLAG} must be true or false")
    if not flag:
        raise ConfigError(
            "Balance -> Trusted Log delivery is not enabled "
            f"({DELIVERY_SECTION}.{DELIVERY_FLAG} is not true)"
        )
    if not config.has_role(Role.BALANCE):
        raise ConfigError(
            "Balance -> Trusted Log delivery needs service_users.balance; "
            "no Balance producer identity is configured"
        )
    # The predicate the Trusted Log applies at its receiving boundary. The
    # checks above explain a refusal; this one keeps the two sides from ever
    # disagreeing about whether delivery is enabled.
    if not balance_log_delivery_enabled(config):
        raise ConfigError("Balance -> Trusted Log delivery is not enabled")

    uid = config.uid(Role.BALANCE)
    others = sorted(r.value for r in config.roles_of_uid(uid) if r is not Role.BALANCE)
    if config.is_production:
        if others:
            raise ConfigError(
                f"Refusing Balance delivery in production: uid {uid} of the Balance "
                f"producer is shared with {', '.join(others)}"
            )
        running_as = os.geteuid() if process_uid is None else process_uid
        if running_as != uid:
            raise ConfigError(
                "Refusing Balance delivery in production: this process does not "
                "run as the configured Balance producer user"
            )
    elif others:
        log.warning(
            "DEVELOPMENT MODE: the Balance producer shares uid %s with %s. The "
            "log cannot tell them apart; producer isolation is NOT enforced.",
            uid, ", ".join(others),
        )
    delivery_settings(config)  # malformed tuning also refuses delivery
    return uid


def prepare_check(row: sqlite3.Row) -> str | None:
    """Local check before a row is sent. None to send it; otherwise the row
    is rejected (kept, reported) without being sent.

    The log refuses a monetary event the redactor would alter, instead of
    storing a changed amount, account or reference. Checking here first
    avoids sending such content at all and gives a clear local reason.
    Metered incident events must also have exactly their approved shape
    (common.metered_incident_events), the same check the log applies.
    Event content is immutable, so a failing row can never pass later.
    """
    if row["event_type"] not in DELIVERABLE_EVENT_TYPES:
        return REJECT_UNAPPROVED_TYPE
    try:
        payload = json.loads(row["payload"])
        actor = row["actor"]
        if not isinstance(payload, dict) or not isinstance(actor, str):
            return REJECT_UNREADABLE
        if default_redactor.scrub(payload) != payload:
            return REJECT_REDACTION
        if default_redactor.scrub_text(actor) != actor:
            return REJECT_REDACTION
        if row["event_type"] in INCIDENT_EVENT_TYPES:
            # The exact shape the Trusted Log will require (same check).
            try:
                check_incident_event(row["event_type"], payload)
            except InvalidIncidentEvent:
                return REJECT_MALFORMED
        if row["event_type"] in EXTERNAL_EVENT_TYPES:
            # External receipt evidence: digests, codes and exact integers
            # only, never a raw reference (common.external_receipt_events).
            try:
                check_external_event(row["event_type"], payload)
            except InvalidExternalEvent:
                return REJECT_MALFORMED
    except (TypeError, ValueError, RecursionError):
        return REJECT_UNREADABLE
    return None


class BalanceLogDelivery:
    """Relay for the Balance store's committed events. Build only through
    explicit configuration; see check_delivery_config."""

    def __init__(
        self,
        store: BalanceStore,
        config: Config,
        *,
        log_client: Any | None = None,
        process_uid: int | None = None,
    ) -> None:
        self.producer_uid = check_delivery_config(config, process_uid=process_uid)
        settings = delivery_settings(config)
        self.settings = settings
        self.config = config
        self.store = store
        self.log_client = log_client or LogClient(
            config.paths.log_socket, producer=BALANCE_PRODUCER_LABEL
        )
        self.relay = OutboxRelay(
            store.db,
            self.log_client,
            batch_size=settings["outbox_batch_size"],
            poll_interval=settings["outbox_poll_seconds"],
            base_backoff=settings["outbox_retry_base_seconds"],
            max_backoff=settings["outbox_retry_max_seconds"],
            flush_timeout=settings["outbox_flush_timeout_seconds"],
            send_timeout=settings["outbox_send_timeout_seconds"],
            prepare=prepare_check,
            logger=log,
            label="balance",
        )
        self._task: asyncio.Task | None = None

    def _require_enabled(self) -> None:
        """Re-check the opt-in before every pass, not only at construction.
        Nothing is sent and no outbox row is touched when it fails."""
        if not balance_log_delivery_enabled(self.config):
            raise ConfigError("Balance -> Trusted Log delivery is not enabled")

    async def deliver_pending(self, *, limit: int | None = None) -> dict[str, int]:
        self._require_enabled()
        return await self.relay.deliver_pending(limit=limit)

    async def flush(self) -> None:
        """Post-commit nudge; never raises (see OutboxRelay.flush)."""
        if not balance_log_delivery_enabled(self.config):
            log.warning("Balance -> Trusted Log delivery is not enabled; nothing sent")
            return
        await self.relay.flush()

    async def _run(self) -> None:
        """Background loop: OutboxRelay.run, with the opt-in re-checked on
        every pass."""
        while True:
            try:
                await self.deliver_pending()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("balance outbox relay pass failed; retrying later")
            await asyncio.sleep(self.relay.poll_interval)

    def start(self) -> asyncio.Task:
        self._require_enabled()
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run())
        return self._task

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    def status(self, *, rejected_limit: int = 100) -> dict[str, Any]:
        """Owner/operator report. Counts and identifiers only, no payloads,
        amounts or actors. `delivered` means a confirming receipt was
        recorded, not that the log's chain was verified."""
        return {"producer": Role.BALANCE.value, **self.relay.status(rejected_limit=rejected_limit)}
