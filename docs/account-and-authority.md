# Account & Authority

## What it does

Account & Authority controls what agents are allowed to do.

It runs outside the agent. Changing the agent's model,
runtime, or instructions does not change its permissions.

An agent can use the permissions it has been given,
but cannot give itself more.

## How it works

### Account

An account holds permissions. It stays the same even
when the agent changes its runtime.

### Execution

An execution is a running instance associated with
an account. Its credentials can be revoked without
deleting the account.

### Credentials

Credentials allow an execution to authenticate itself.
They can expire, be renewed, or be revoked.

Credentials are not the agent's identity.

### Grants

A grant gives an account permission to use a capability.
It can limit how much the account can spend, how many
times it can use the capability, and for how long.

### Delegation

An account can pass some of its permissions to another
account if the original grant allows it.

It cannot delegate more authority than it holds.

### Revocation

Permissions can be withdrawn according to the
revocation rules of the grant.

## Example

Suppose Account A has permission to spend up to $100
on model inference.

If delegation is allowed, Account A can delegate
part of that permission to Account B.

Account B does not receive an additional budget.
Its spending remains subject to the original grant's
limits.

The agents cannot change these limits themselves.

## Security

- Permissions are enforced outside the agent.
- Administrative operations are restricted by Unix
  user permissions.
- Agents need valid credentials to delegate or revoke
  authority.
- Network connections outside localhost require HTTPS.
- Source IP restrictions provide an additional check.
- The system can be frozen in an emergency.
- Only authorized administrators can unfreeze it.
- Authority events are recorded in the
  [Trusted Log](trusted-log.md). Only this service
  can write them there.

## API

| Method | Endpoint | What it does |
|---|---|---|
| POST | /authority/delegate | Delegate permissions |
| POST | /authority/revoke | Revoke delegated permissions |
| POST | /token/refresh | Renew access tokens |
| GET | /state | Read the system state from an allowed IP |

Internal services communicate through a Unix socket.

## Implementation

Language: Python

Database: SQLite

HTTP API: FastAPI and Uvicorn

Source: control-plane/services/auth_service/

Configuration: control-plane/policy/control_plane.yaml

Run tests:

    python -m pytest -q

## Current status

As of December 9, 2026:

- Independent repository and Python environment.
- 59 automated tests passed.
- Local service startup verified.
- TLS configuration enforcement tested.

As of December 14, 2026:

- Connected to the Trusted Log. Integration tests
  check that authority actions are recorded in order,
  with the right accounts, without secrets, and in a
  hash chain that verifies.
- 116 automated tests passed in the full suite.

## Limitations

- If the Trusted Log is unavailable, authority actions
  still succeed but their log events are lost. A
  Transactional Outbox is planned to fix this; see the
  [Trusted Log roadmap](trusted-log-roadmap.md).
- Delegation and revocation over HTTP are not yet
  covered by Trusted Log integration tests.
- Production deployment has not been verified.
- End-to-end HTTPS and service access controls
  still require integration testing.
- Freezing currently affects the entire system.
- A full Balance & Transactions module is not
  yet implemented.
