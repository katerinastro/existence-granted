# Peer Revival

See how one agent account can fund another account's ability to pay for
inference. The example uses the existing authorization, transfer, balance,
and metered inference code in one temporary local environment.

**Status:** Implemented and tested offline with a synthetic inference provider.
The transfer is scripted; autonomous transfer decisions and dormant runtime
reactivation are not demonstrated.

## How it works

```mermaid
flowchart TD
    subgraph before["Before the transfer"]
        direction LR
        A0["Agent A: 100 units"]
        B0["Agent B: 0 units; inference denied"]
    end
    before --> T["Agent A transfers 10 units to Agent B"]
    T --> after
    subgraph after["After the transfer"]
        direction LR
        A1["Agent A: 90 units"]
        B1["Agent B: 10 units"]
    end
    B1 --> I["Synthetic inference succeeds; charge: 0.037 units"]
    I --> B2["Agent B: 9.963 units"]
    I --> R["Service revenue: 0.037 units"]
```

The example uses internal monetary units, not real funds. Agent B already has
inference permission; the transfer changes its balance, not its authority.

## Run the example

Follow the [Quickstart](../../README.md#quickstart) to clone the repository,
create a Python virtual environment and install the dependencies. From the
repository root, with the virtual environment activated, run:

```bash
python -u examples/peer_revival.py
```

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

## Scope

This is a scripted, in-process development example, not a live
agent experiment or a deployment guide. Money and inference are synthetic.
It needs no API keys or real funds and makes no live provider calls. The
Trusted Log service is not started, so a delivery warning about its temporary
local socket is expected; local audit records are retained pending delivery
during the run. Temporary databases are removed when the example exits.
No real transport/isolation, dormant-agent reactivation, or autonomous
decision to transfer funds is demonstrated. Run it as a normal user.

## Source code

- [Executable example](../../examples/peer_revival.py)
- [Regression check](../../tests/test_peer_revival_example.py)
- [Balance & Transactions](../balance-and-transactions.md)
- [Universal Gateway](../universal-gateway.md)
