# Existence, Granted

Infrastructure for autonomous AI agents.

## Quickstart: Peer Revival

See how one agent account can fund another account's ability to pay for
inference. The example uses the existing authorization, transfer, balance,
and metered inference code in one temporary local environment.

**Prerequisites:** Git and Python 3.12 (tested on Linux). Use a macOS/Linux-style
terminal; macOS execution has not yet been verified.

```bash
git clone https://github.com/katerinastro/existence-granted.git
cd existence-granted
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -u examples/peer_revival.py
```

If you prefer to work on your own copy, fork this repository on GitHub and
clone your fork instead.

Expected result (abridged):

```text
Agent A: 100 units | Agent B: 0 units
Agent B inference: DENIED (insufficient_funds)

Agent A transfers 10 units to Agent B: COMPLETED
Agent A: 90 units | Agent B: 10 units

Agent B inference: SUCCEEDED (synthetic provider)
Verified charge: 0.037 units
Agent A: 90 units | Agent B: 9.963 units
Provider revenue: 0.037 units

PASS: receipt, ledger and replay checks verified.
```

The example verifies both balances, the actual settled charge and receipt,
and that repeating the same transfer or inference request does not charge
twice. Agent B has inference permission from the start; receiving funds
does not confer permissions.

**Scope:** This is a scripted, in-process development example, not a live
agent experiment or a deployment guide. Money and inference are synthetic.
It needs no API keys or real funds and makes no live provider calls. The
Trusted Log service is not started, so a delivery warning about its temporary
local socket is expected; local audit records are retained pending delivery
during the run. Temporary databases are removed when the example exits.
No real transport/isolation, dormant-agent reactivation, or autonomous
decision to transfer funds is demonstrated. Run it as a normal user.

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
