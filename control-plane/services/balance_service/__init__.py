"""Balance & Transactions, Phase 1: standalone local monetary store.

Not a deployed service: no network and no Gateway integration. Opt-in,
post-commit Trusted Log delivery (delivery.py) and opt-in, read-only
account-scoped reads bound to Account & Authority identity (account_reads.py)
exist for synthetic integration only. See docs/balance-and-transactions.md.
"""
