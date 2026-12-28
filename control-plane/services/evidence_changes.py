"""Durable notices of later evidence about a dispatch (diagnostics only).

Issue #63 (owner-approved offline scope) retired automatic settled-evidence
review: nothing schedules, reads, owns, acknowledges or clears these notices.
Each source still records one notice per dispatch, in the transaction that
appends a non-final statement, so a late discrepancy stays visible for an
operator-directed named audit (`BalanceMetered.review_evidence`). The table
is never rewritten, migrated or emptied; notices written by earlier builds
stay exactly as they are. The statements themselves remain the evidence.
"""


from contextvars import ContextVar


# Propagate through forwarding services without changing the status protocol.
named_audit = ContextVar("named_audit", default=False)


def install_changes(db, table, column):
    # Both names are fixed by the adapter. Run inside its schema transaction.
    first = not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                           "AND name='evidence_pending'").fetchone()
    db.execute("""CREATE TABLE IF NOT EXISTS evidence_pending (
        ticket INTEGER PRIMARY KEY AUTOINCREMENT,
        dispatch_id TEXT NOT NULL UNIQUE,
        statement_id TEXT NOT NULL)""")
    db.execute(f"""CREATE TRIGGER IF NOT EXISTS notify_evidence AFTER INSERT ON {table}
        WHEN NEW.{column} <> 'final'
        BEGIN
            INSERT INTO evidence_pending(dispatch_id, statement_id)
            VALUES (NEW.dispatch_id, NEW.statement_id)
            ON CONFLICT(dispatch_id) DO UPDATE SET statement_id=excluded.statement_id;
        END""")
    if first:
        # Cover amendments already committed at cutover. Never repeat at restart.
        db.execute(f"""INSERT INTO evidence_pending(dispatch_id, statement_id)
            SELECT dispatch_id, statement_id FROM {table} WHERE {column} <> 'final' ORDER BY rowid
            ON CONFLICT(dispatch_id) DO UPDATE SET statement_id=excluded.statement_id""")


def pending_notices(db):
    """Read-only operator diagnostics: every recorded notice, oldest first,
    as (ticket, dispatch_id, statement_id). Consumes and changes nothing."""
    return [tuple(r) for r in db.execute(
        "SELECT ticket, dispatch_id, statement_id FROM evidence_pending ORDER BY ticket")]
