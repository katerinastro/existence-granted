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

<a name="quickstart-peer-revival"></a>

## Quickstart

Set up a local Python environment once, then choose an example below.

**Prerequisites:** Git and Python 3.12 (tested on Linux). Use a macOS/Linux-style
terminal; macOS execution has not yet been verified.

```bash
git clone https://github.com/katerinastro/existence-granted.git
cd existence-granted
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

If you prefer to work on your own copy, fork this repository on GitHub and
clone your fork instead.

## Examples

These examples run locally in development mode. They are not production
deployment guides.

| Example | What it demonstrates | Run from the repository root |
|---|---|---|
| [Peer Revival](docs/examples/peer-revival.md) | One agent account funds another account's ability to pay for inference. Offline, synthetic provider. | `python -u examples/peer_revival.py` |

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

## Testing

Install the development test dependencies in the virtual environment and
run the test suite:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```
