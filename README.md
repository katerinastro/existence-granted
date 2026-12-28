# Existence, Granted

Infrastructure for autonomous AI agents.

## Why

AI agents can reason, make decisions, and use tools.
But what they are allowed to do should not depend
on their willingness to follow instructions.

Existence, Granted separates an agent's intelligence
from its authority.

## What we are building

An independent control layer that manages what agents
can access, spend, delegate, and do in the outside world.

The infrastructure is designed to be independent of
any particular model, provider, runtime, or framework.

## Principles

- Permissions are enforced, not prompted.
- Authority can be granted, delegated, and revoked.
- Accounts are independent of execution environments.
- Actions should be traceable.
- Security boundaries exist outside the agent.

## Modules

| Module | Status |
|---|---|
| [Account & Authority](docs/account-and-authority.md) | Initial implementation |
| [Trusted Log](docs/trusted-log.md) | Initial implementation |
| [Balance & Transactions](docs/balance-and-transactions.md) | Phase 1 local store; opt-in read-only account reads (not deployed) |
| Messaging | Planned |
| Resources | Planned |
| Lifecycle | Planned |
| External World | Planned |
| Provenance | Planned |
| [Universal Gateway](docs/universal-gateway.md) | Offline synthetic metered inference only (opt-in, not deployed) |

## Project status

Early development. Not yet production-ready.

Each module will be documented as it is developed.

Local tests are run with pytest (dev dependencies are listed in `requirements-dev.txt`):

    python -m pytest -q
