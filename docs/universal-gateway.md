# Universal Gateway

**Status: first offline integration only.** One synthetic,
non-streaming inference path, in-process, off by default.
No listener, network, real provider, credential, price or
funds. Nothing starts it. Not deployed.

Code: `control-plane/services/gateway_service/inference.py`.
Synthetic provider:
`control-plane/services/synthetic_service/inference_provider.py`.
Tests: `tests/test_gateway_inference.py`.

## What it does

A caller asks for one inference and pays the verified cost
of it, up to an authorized maximum, from its own wallet.
The Gateway decides nothing about money or authority. It
reuses, unchanged:

- **Account & Authority** for identity and permission;
- **Balance & Transactions** metered settlement
  (see [Metered activity settlement](balance-and-transactions.md))
  for the quote, wallet ownership, funds, hold, capture or
  void, release, receipts, incidents and audit events;
- the shared metered intent and statement shapes
  (`common/metered_intent.py`).

The Gateway's adapter is a trusted metering service in
Balance's sense: its work is one call to a provider.

## Supported configuration

Per Balance store, each inference service has **one logical
Gateway with one durable request and evidence database**.
The database has a stable identity, created with it. The
first Balance coordinator that registers its adapter claims
the service for that database; the claim is never
reassigned.

Supported: many accounts and executions; distinct services
on one store (each service with its own database, or a
service without this adapter), on one coordinator or
several; reopening the same database after a restart.

Refused at runtime, before anything can be recorded,
reserved, claimed, dispatched, polled or settled:

- a second, independent Gateway database serving the same
  service on the same Balance store (also through Balance's
  own coordinator and recovery);
- any other instance registered under a service that a
  Gateway database owns;
- a claim while Balance holds unresolved records of the
  service that the database does not bind. Ownership of that
  work cannot be established, so nothing is adopted,
  discarded or reassigned; moving a service to another
  database is an owner decision;
- a claim while Balance holds records of the service that
  were dispatched to another or an unidentified store, or
  with no dispatcher recorded, whether settled or not. This
  is an incompatible historical configuration, such as two
  databases that served one service before ownership was
  recorded. Every database is refused with an owner-action
  error and nothing changes. There is no partial recovery and
  no automatic migration;
- a start (a restart included) of the database that already
  owns the service while Balance holds SETTLED records of it
  dispatched to another or an unidentified store, or with no
  dispatcher recorded: their later evidence could never be
  reviewed. Refused the same way, before anything changes.

A dispatched record whose dispatcher was never recorded, or
is unknown, is kept for human review. Its hold and evidence
stay intact. No store is asked about it, and nothing is
released, charged, dispatched again or reviewed for it.

Concurrent setups serialize on Balance's write lock. One
claims the service and the other is refused.

### Pairing with Balance in local synthetic development

During trusted setup, call `store.provision_gateway_ledger(caller)`
with the existing Balance setup capability on the approved ledger.
Keep the returned value in the trusted local configuration as
`gateway.balance_pin` across restarts. Multiple services using that
ledger share this value. Never obtain a new pin from whichever
database happens to be available at startup. No request supplies
this setting. It is an identifier, not a credential.

A fresh Gateway records the pin with its immutable store identity.
Reopening requires that pin and the same inference service. Balance
checks the registered adapter against its own ledger before writing
any service claims. Provider, model and price changes never rebind it.

This opt-in path assumes stable files on a trusted local filesystem.
The Balance pin combines a random ledger identifier with the device
and inode of the provisioned SQLite file. An independent database,
a file copy or a replaced file cannot automatically take its place.
A move to a new device or inode, a restore, or a Gateway created
without a pin requires owner inspection. This release has no automatic
migration. Never reset a database or discard pending work to pair it.

### First supported Gateway storage format

Start with fresh, compatible development stores. Restarts, concurrent
writers using the current format, interrupted initialization, and
supported configuration changes must preserve recovery, evidence,
original quotes, receipts, retained amendment evidence and its named
audit. Changing a model or
provider cannot change the service identity or rewrite an earlier send.

We do not support upgrading pre-release databases or running old binaries
alongside this version. Examples include a missing ledger pin, service
binding or send source, incompatible outstanding bindings from earlier
builds and older Balance rows with unknown admission keys. This exclusion
only applies to states shown to require an unsupported version. A state
reachable on the current version is a defect if it breaks these guarantees.

Refuse incompatible data safely and visibly. Keep existing financial and
audit protections, including pending holds, receipts, claims and evidence.
Never reset a store, guess attribution or treat unknown work as unbound.
If recovery or a named amendment audit is blocked, report that limitation to the
operator. A coordinator cannot attest to review of a store it never opened.

Other metering services may
use any valid owner identifier, including names beginning with `gws_`.
A claimed service can settle only its recorded owner's dispatches.
Balance enforces this inside the settlement transaction for every writer.

An in-place rollback of the same ledger can retain both the file
identity and the pin. The pin does not detect this. Restoring files
independently, replacing them while open or running cloned Gateways
side by side is outside this setup. Keep the system offline during
restore and verify matching histories before activation.

## Flow

1. **Credentials.** The caller presents an `infer` token and
   a `balance_metered` token. Both must be valid, bound to
   the same account and the same execution, and the system
   must not be frozen. A mismatch is refused before anything
   is recorded. The source address used for token IP binding
   comes only from the transport (`RequestOrigin`), never
   from the request arguments; a `source_ip` argument is
   refused.
2. **Policy.** The request has exactly `model`, `input` and
   `max_output_tokens`. The model must be the quote's model;
   input and output must be within the quote's limits.
   Identity, wallet owner, quote, price, maximum, provider,
   beneficiary and cost are never accepted from the caller.
3. **Binding.** Per (account, request id), the Gateway
   records the normalized request, a digest over it, the
   verified context, the policy version and the quote, and a
   random opaque reference. Only that reference reaches
   Balance and Auth. The same id with a changed request,
   wallet or execution is a conflict.
4. **Authorization and funds.** Auth verifies the account, execution
   and metered permission for this service and asset. Balance checks
   wallet ownership and holds the quoted maximum from available funds.
   Dispatch requires the single-use claim. Auth sets no additional
   monetary allowance on personal wallets.
5. **Dispatch.** The adapter records the dispatch, reads the
   stop condition, and only then marks it as sent and calls
   the provider once. Recovery never sends again.
6. **Evidence.** Provider-neutral usage records are checked
   and stored; Balance charges the verified cost (see below).
7. **Result.** The result is kept in the Gateway's own
   records and returned only to the account and execution
   the request is bound to. Other accounts see `not_found`.
   Status and receipts are shown only if Balance's record is
   the one bound to the request (its reference, service and
   quote); a request id held by other metered activity is a
   `conflict`.

## The quote

One immutable quote, set up before use: service, approved
synthetic provider, model, input and output token limits,
exact price version, integer per-token rates, asset,
beneficiary and maximum. The maximum must cover a request
at both limits. Changing any value needs a new quote id.
The Balance side of the quote is registered by a setup
caller; the request path holds no setup capability. Before
recording anything, the Gateway checks that Balance's quote
of that id names this service, asset, maximum and
beneficiary; otherwise the request is refused, so it can
never be authorized against another service's grant.

The connected provider must be the quote's provider,
executing the quote's model at its price version and
integer rates, reporting usage from a trusted telemetry
source, and naming the idempotency scope in which it
honours its keys and tombstones.

Each request is bound to the quote it was made under. Its
retries, provider response, recovery, usage evidence and
the service its Balance record must name are always judged
against that quote, so a new quote affects only new
requests.

Each send is recorded with the provider id and idempotency
scope that received it. Only that provider and scope is
asked what became of it, and no other provider, even one
with the same id, can be connected while a send with an
unknown outcome is outstanding: it would have no record of
the send and answer "never received" for work that ran.
While such sends are outstanding, a pending request whose
quote that provider does not execute is kept pending (never
reserved or claimed) rather than refusing the start; any
other start under such a configuration is still refused.

The Gateway checks the request reference and dispatch id together.
For bound work it derives a compatibility key from the provider, model,
price version and both rates. Balance checks this key against indexed
unsent work in the same transaction that records the request. Unbound
requests remain pending without a reservation or dispatch and cannot
block another model. A historical rate outside the settlement range
cannot start work or block current offers.

Stop older writers before upgrading. An older process cannot omit
the compatibility check or mark a dispatch as sending without its
telemetry source. Existing incompatible pending pairs need an owner
decision. The Gateway refuses to open a store with missing send
sources, including completed sends whose evidence may arrive later.
It never guesses the source or changes a hold to resolve the conflict.

## Charges

| Case | Charge |
|---|---|
| Not sent (stopped, never sent, never received by the provider, refused) | Zero; hold voided |
| Sent, cost unknown (no valid completion statement yet) | Nothing; hold kept |
| Verified cost C within the maximum (zero allowed; success or failure) | Exactly C; rest released |
| Verified cost above the maximum | The maximum; the rest is a system-side incident, never debt |

The cost is derived from the reported usage and the quote's
rates as an exact integer, and must equal the provider's
stated cost.

Before NFC normalization the Gateway caps raw input length and
counts consecutive non-starters after per-character NFKD decomposition.
The normalized input still has its own size limit.

## Usage evidence

A usage record is accepted only if it comes from a
configured telemetry source, or from the source recorded
with that dispatch's own send (so reconfiguring the trusted
sources never rejects delayed usage or amendments of work
already sent), and names a dispatch that was actually sent,
the quote's provider, model and price version, exactly two
usage dimensions (input and output tokens, non-negative
integers) and the matching cost.
Anything else is rejected and kept (digest and reason only).

Accepted records are deduplicated by content. The
provider's completion statement settles; it settles even if
it arrives after later statements, including a later
statement that reused its statement reference (that earlier
record stays additional evidence). Later statements, a
second completion statement, or changed content under a
statement reference are passed to Balance as additional
evidence: recorded as an incident, never charged, and the
service is gated until an owner resolves it.

## Recovery

Balance schedules recovery for each registered service and store. A
Gateway's execution terms, catalog and telemetry configuration identify
its turn even when a forwarder omits the scope method. Balance obtains
the scope from the source fixed at registration. An unavailable store
or incomplete provider configuration leaves its own work pending and
allows healthy groups to proceed.
An equivalent replacement resumes at the same position. Each send keeps
its original provider ID and idempotency scope. Only that provider scope
can recover a lost response. A separate turn checks work outside the
registration set and survives registration changes. All turns share one call
limit. Within each turn, requests follow insertion order up to a fixed
end. New arrivals wait for the next round.

Before processing each request, Balance saves the group's position, end
and revision together. Restarts resume there. A stale pass stops when
another pass has advanced the revision. The cursor schedules a check.
It cannot authorize a dispatch, charge, release or change of ownership.
The Gateway checks its private bindings and handles provider communication
and evidence.

For the local synthetic path, switch versions with old processes stopped.
The first pass with a new scheduling key may recheck pending work.
Receipts and holds remain in place.

At registration Balance creates a partial SQLite index for each distinct
set of excluded Gateway service IDs. Matching configurations reuse it.
The first setup of a new set may scan existing requests. Additional
configurations cost storage and index maintenance on writes. Adding
agents, models or requests to a fixed configuration creates no index.
Old scheduling rows remain intact, including unused `changes|` rows of
the retired automatic review.

Starting the Balance metered RPC server starts one recovery task for
pending initial settlement. The first pass starts immediately. Ten
seconds after each pass, the next handles up to 100 pending records.
Under the #63 offline scope, delivery of additional or conflicting
evidence after settlement does not trigger automatic review. The
Gateway retains the evidence and its durable notice, lists notices
with `evidence_notices()` and logs the dispatch to audit. Discovery of
a discrepancy can wait until an operator calls
`review_evidence(dispatch_id)`. This named audit also covers a changed
answer without new evidence. No background task scans settled history.

Each record has a five-second cooperative async timeout. A provider
reply lookup times out after two seconds so verified usage can still
settle independently. A timeout by itself never proves non-execution
or authorizes a charge, release or resend. Pending work is revisited.
Stopping the server cancels and joins its task before stores are closed.

For the in-process synthetic host without an RPC server, call
`metered.start_recovery()` once after Gateway validation and telemetry
registration. Use `await metered.stop_recovery()` in the host's finally
block before closing either store. Never run both lifecycles on the same
coordinator. Construction alone starts nothing. A client disconnect cannot
stop the host task. It can settle delayed verified usage without another
client request, but cannot supply missing provider evidence.

- Recovery can make a first authorized send for a pending request.
  Once status records a dispatch as never sent, a late sender
  can no longer start it.
- A send whose outcome is unknown is not repeated. The
  provider is asked to retrieve it (which never executes);
  a lost response is recovered from there. A key the
  provider never received is tombstoned by the provider, so
  marking it not dispatched is final.
- Concurrent retries and restarts reuse the binding and
  Balance's record: at most one execution and one capture
  per request.
- A freeze committed before the claim denies the request. A
  request claimed before a freeze but not yet sent is
  stopped before its first send, also during recovery.
  Usage already incurred is still settled.

## OpenRouter-compatible integration (offline fixtures only)

`services/gateway_service/openrouter.py` is a provider
integration behind the same `InferenceAdapter` and
`InferenceGateway`. It is not a new gateway, ledger, store,
service or provider account: reservation, holds, the claim,
settlement, recovery, receipts, incidents and Trusted Log
delivery are the existing ones. It accepts only a transport
that declares itself an offline fixture
(`services/synthetic_service/openrouter_fixture.py`); no
network transport, API key, endpoint or real price exists in
this repository.

Approved models. The adapter takes a primary `quote` and an
optional `catalog` of further quotes: one quote per approved
model, all of one service, provider and asset. Model ids are
one lowercase name or a slash-qualified `vendor/name`. A new
request is bound under the quote of the model it names, so
one account can choose a different approved model on each
invocation; its identity, wallet and earlier bindings do not
change. Each binding keeps its quote for good. Limits, the
maximum and the rates come from that model's quote. A model
outside the catalog is refused (`model_not_allowed`) before
anything is recorded. Catalog membership is fixed when a
quote is first stored (`inference_quote_catalog`). A quote
first offered alone never joins a catalog, and a catalog
quote never joins another one. Every catalog quote shares the
catalog's execution key. This lets Balance's admission check
accept concurrent unsent work for different models of one
catalog. It still refuses work that no single provider
configuration could run. The integration is connected only if
it lists every approved model at exactly that quote's price
version and integer rates.

Request sent (once per dispatch, never resent):

    {"model": "<approved id>", "stream": false,
     "messages": [{"role": "user", "content": "<input>"}],
     "max_tokens": <max_output_tokens>,
     "usage": {"include": true}}

No identity, wallet, token, request id, price or cost is
sent.

Reply accepted: `object: "chat.completion"`, an `id`
(the generation id), the same `model`, exactly one choice
whose `finish_reason` is `stop`, `length` or `error`, with an
`assistant` message, and `usage` with `prompt_tokens`,
`completion_tokens`, `total_tokens` and `cost`. Generation
lookup accepts `data` with `id`, `model`, `tokens_prompt`,
`tokens_completion`, `total_cost` and `finish_reason`.
Streaming, tools, other roles, several choices, another
model, `error` bodies and malformed fields are not supported.
Nothing is inferred from them.

Cost. Fixture prices are decimal credits per token. They are
converted exactly to integer subunits at a configured scale,
and a price that does not convert exactly is refused at
setup. A reported cost is converted the same way, with no
rounding (a JSON number is read by its round-trip text). A
cost that is not exact yields no usage statement, and the
hold stays. The adapter then checks the statement against
the cost derived from the bound quote's rates, as for any
provider. Each generation produces one statement (`seq` 1,
`statement_ref` = the generation id). A reply and a later
lookup produce the same statement, so the second is a
duplicate and never a second charge. One capture per request.

Decimal strings use ASCII digits, an optional sign, an optional decimal
point and an optional signed decimal exponent. At least one mantissa
digit is required. Whitespace, digit separators and non-ASCII digits
are rejected. Exact conversion and the existing amount limits still
apply. Message text must encode as UTF-8 before the adapter accepts a
reply or emits its usage. A separately recorded generation can still
supply independently verified usage through lookup.

Generation-based sends with a stored conversion scale retain their
provider scope until final usage matches the recorded generation,
even if the response arrived first. Either arrival order of the two
records releases the pin on an exact match. When upgrading an existing
database, check every reconstructed pin against the configured scope.
An incompatible scope prevents opening the store. A disputed final
cannot settle pending work. A named audit reports the discrepancy and
compares validated statements individually against the settled record.
Repeated audits preserve the original charge and incident history.

Generation ids and recovery. A generation id is recorded in
the adapter's database (`inference_provider_generations`,
immutable) as soon as the transport reports it, even if the
reply is then lost. Recovery uses the existing status and
reconcile path:

- a received reply is returned as recorded. If saving the response
  failed, the original provider instance can restore its retained reply
  for that exact dispatch and generation, even after usage is final.
  Recovery validates the reply again without repeating the request.
- when the reply is unavailable but the generation id is known,
  the generation is looked up for missing usage and
  never resent, and its usage settles the charge. The text is
  not part of a lookup, so the caller's result stays
  unavailable;
- with no known generation id, or a lookup that fails, is
  not found or is malformed, the outcome stays unknown. The
  dispatch stays `sending` and the hold of the maximum stays
  until valid evidence arrives or an authorized owner
  resolves it.

The integration never answers "never received" for a request
it handed to the transport, so a lost request is never
released at zero. OpenRouter has no idempotency key: single
sending rests on the adapter's durable `accepted -> sending`
step, and the integration refuses to hand any key over twice.
Its `idempotency_scope` is configured and stays the same
across restarts. It only identifies where generation ids are
recorded.

Recorder attachment is part of store initialization. Refusing a shared
provider rolls back the new binding and catalog. The original provider
remains attached to its own adapter.

Tests include `tests/test_gateway_openrouter.py`,
`tests/test_remaining63.py` and `tests/test_eg63_recovery_guards.py`.

## Privacy

Request content, results and tokens are never written to
Balance or Auth records or to logs. Balance and Auth see an
opaque reference, a dispatch reference, integer usage costs
and statement ids.

## Enablement (not done in this repository)

    service_users:
      balance: <unix user>
    balance:
      account_metered: true
    gateway:
      metered_inference: true

Both flags must be the boolean `true`. Production mode is
refused, and the provider must be the synthetic one. The
shipped configuration enables none of this.

## Ordering assumptions

- Auth's claim is the authorization ordering point. The stop
  condition is read again immediately before the durable
  "sent" marker; a freeze committed after that read does not
  stop that one send.
- The provider honours its idempotency key and its
  tombstones. Without that, "never received" could not be
  trusted.
- A configured telemetry source is trusted to report usage;
  wrong but well-formed usage from it is not detectable
  beyond the checks above.

## Limitations and remaining work

- Offline only: the in-memory synthetic provider, and the
  OpenRouter-compatible integration over an offline fixture
  transport. Word-count tokenizer, fictional rates. No
  network transport, real tokenizer, price table,
  credentials, streaming, tools or dynamic model catalog.
- OpenRouter-compatible recovery: a reply lost before its
  generation id is known can't be resolved by the
  integration. The hold stays until an authorized owner
  decision. Text lost with a reply can't be recovered from a
  generation lookup; only the charge settles.
- Non-streaming only. No listener, RPC verb, process entry
  point or production configuration.
- Usage above the quote's token limits is accepted as
  verified usage; the threshold is monetary, not in tokens.
  If its cost is within the authorized maximum it is charged
  in full, with no incident and no gate (for example 709
  under a maximum of 1,000). Only a cost above the maximum
  is an overrun: charged the maximum, with an incident that
  gates the service. Whether a real provider can exceed
  limits, and how to recover the difference, is a policy
  decision not made here.
- A conflicting statement that arrives before any completion
  statement is visible only in the Gateway's records; the
  cost stays pending and the hold stays.
- Rejected usage records and Gateway-side conflicts have no
  owner RPC view yet (in-process only).
- A request id refused by Balance (for example for
  insufficient funds) stays bound to its first request; a
  changed request needs a new id.
- The `infer` token is checked as a permission only; its
  legacy USD budget is not used or reconciled.
- The Gateway records delivered late evidence and a durable notice.
  Only an operator-requested named audit checks a settled dispatch.
  Late evidence never changes a settled charge. Missing usage never
  expires an unresolved hold.
- Deployment gates are unchanged: provisioning, owner
  approval, real pricing policy, independent emergency
  enforcement.
