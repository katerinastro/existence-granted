"""Peer Revival: an offline, scripted example of real Existence, Granted accounting.

Uses the same in-process development approach as the transfer and inference
integration tests. Accounts, funds, caller identities and provider inference are
synthetic; the authorization, transfer, ledger and Gateway code are real. No
deployment, real funds, API keys, external provider calls, or agent activation.
"""

from __future__ import annotations

import asyncio
from contextlib import ExitStack
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "control-plane")]

from common.clients import Introspection
from common.config import (
    BALANCE_METERED_CAPABILITY,
    BALANCE_TRANSFER_CAPABILITY,
    Config,
    Mode,
    Paths,
    Role,
)
from common.dbutil import transaction
from common.sockrpc import CallContext, RpcError
from services.auth_service.accounts import create_account, create_execution
from services.auth_service.service import AuthService
from services.balance_service.metered import BalanceMetered, define_quote
from services.balance_service.store import (
    CAP_ISSUE, CAP_SETUP, CAP_SYSTEM, BalanceStore, TrustedCaller,
)
from services.balance_service.transfers import BalanceTransfers
from services.gateway_service.inference import InferenceAdapter, InferenceGateway, InferenceQuote, RequestOrigin
from services.synthetic_service.inference_provider import SyntheticInferenceProvider

UNIT = 10**9
ASSET = "DEMO"
RESOURCE = "demo-host"
SERVICE = "demo-inference"
PROVIDER = "demo-provider"
MODEL = "demo-model"
PRICE = "demo-price-v1"
SOURCE = "demo-telemetry"
REVENUE = "demo-provider-revenue"
IP = "127.0.0.1"
INPUT_RATE = 3 * UNIT // 1000
OUTPUT_RATE = 7 * UNIT // 1000
MAX_COST = 400 * UNIT // 1000
PROMPT = "hello synthetic world"
EXPECTED_COST = 3 * INPUT_RATE + 4 * OUTPUT_RATE

OWNER = TrustedCaller("demo-owner", capabilities=frozenset({CAP_SETUP}))
FUNDER = TrustedCaller("demo-funding", actor="demo-owner", capabilities=frozenset({CAP_ISSUE}))
AUDITOR = TrustedCaller("demo-auditor", capabilities=frozenset({CAP_SYSTEM}))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"Peer Revival verification failed: {message}")


def money(amount: int) -> str:
    whole, fraction = divmod(amount, UNIT)
    return f"{whole}.{fraction:09d}".rstrip("0").rstrip(".")


def context(cfg: Config, role: Role) -> CallContext:
    return CallContext(uid=cfg.uid(role), gid=None, pid=None)


class LocalAuth:
    """Development-only, in-process transport; policy and handlers are real.

    The caller role is fixed by the example, not provided by a demo agent.
    Each call goes through Auth's configured UID policy before its handler.
    This is not a real Unix-peer-credential or network-isolation demonstration.
    """

    def __init__(self, service: AuthService, caller: CallContext) -> None:
        self.service = service
        self.caller = caller

    async def _call(self, verb: str, args: dict) -> dict:
        if not self.service.build_server().policy.allows(verb, self.caller.uid):
            raise RpcError("denied")
        result = await getattr(self.service, verb)(self.caller, json.loads(json.dumps(args)))
        return json.loads(json.dumps(result))

    async def introspect(self, token: str, *, capability: str, source_ip: str) -> Introspection:
        result = await self._call("introspect", {
            "token": token, "capability": capability, "source_ip": source_ip,
        })
        return Introspection(**result)

    async def transfer_call(self, verb: str, **args) -> dict:
        return await self._call(verb, args)

    async def metered_call(self, verb: str, **args) -> dict:
        return await self._call(verb, args)

    async def system_state(self) -> str:
        return (await self._call("system_state", {}))["state"]


@dataclass(frozen=True)
class Account:
    auth_id: str
    execution_id: str
    wallet: str


async def make_account(auth: AuthService, wallet: str) -> Account:
    with transaction(auth.store.db) as db:
        account = create_account(db, created_by="OWNER")
        execution = create_execution(db, account_id=account, resource_id=RESOURCE)
    return Account(account, execution, wallet)


async def issue_token(auth: AuthService, cfg: Config, account: Account, capability: str) -> str:
    result = await auth.issue_token(context(cfg, Role.DASH), {
        "account_id": account.auth_id,
        "execution_id": account.execution_id,
        "bound_ip": IP,
        "capability": capability,
    })
    return result["token"]


async def grant(auth: AuthService, cfg: Config, account: Account, capability: str, **extra) -> None:
    await auth.create_grant(context(cfg, Role.DASH), {
        "account_id": account.auth_id, "capability": capability, "asset_code": ASSET, **extra,
    })


async def demo() -> None:
    print("PEER REVIVAL | Existence, Granted")
    print("Offline scripted demo. Internal units; synthetic inference.")
    print("Trusted Log service is not started; local audit delivery may remain pending.\n")
    with TemporaryDirectory(prefix="eg-peer-") as directory, ExitStack() as stack:
        root = Path(directory)
        paths = Paths(run_dir=root / "run", var_dir=root / "lib", storage_dir=root / "storage")
        paths.ensure()
        store = BalanceStore(root / "balance.db")
        stack.callback(store.close)
        pin = store.provision_gateway_ledger(OWNER)
        raw = yaml.safe_load((ROOT / "control-plane/policy/control_plane.yaml").read_text())
        raw["resources"] = {RESOURCE: {"type": "agent_host"}}
        raw["balance"] = {"account_transfers": True, "account_metered": True}
        raw["gateway"] = {"metered_inference": True, "balance_pin": pin}
        cfg = Config(mode=Mode.DEVELOPMENT, paths=paths,
                     service_uids={role: 25_000 + i for i, role in enumerate(Role)},
                     agent_source_ips=(IP,), raw=raw)
        auth = AuthService(cfg)
        stack.callback(auth.store.db.close)
        a = await make_account(auth, "wallet-a")
        b = await make_account(auth, "wallet-b")
        store.define_asset(OWNER, ASSET, precision=9)
        for account in (a, b):
            store.open_account(OWNER, account.wallet, asset_code=ASSET, owner_ref=account.auth_id)
        store.open_account(OWNER, REVENUE, asset_code=ASSET, owner_ref=SERVICE, kind="system")
        store.issue(FUNDER, "demo-endowment", asset_code=ASSET, amount=100 * UNIT,
                    to_account_id=a.wallet, funding_ref="demo-initial-endowment")
        await grant(auth, cfg, a, BALANCE_TRANSFER_CAPABILITY)
        await grant(auth, cfg, b, BALANCE_METERED_CAPABILITY, service_id=SERVICE)
        transfer_token = await issue_token(auth, cfg, a, BALANCE_TRANSFER_CAPABILITY)
        infer_token = await issue_token(auth, cfg, b, "infer")
        metered_token = await issue_token(auth, cfg, b, BALANCE_METERED_CAPABILITY)

        quote = InferenceQuote(
            quote_id="demo-quote", service_id=SERVICE, provider_id=PROVIDER,
            model_id=MODEL, max_input_tokens=64, max_output_tokens=16, price_version=PRICE,
            input_rate=INPUT_RATE, output_rate=OUTPUT_RATE, asset_code=ASSET,
            max_cost=MAX_COST, beneficiary_account_id=REVENUE,
        )
        define_quote(store, OWNER, quote.quote_id, service_id=SERVICE, asset_code=ASSET,
                     max_cost=quote.max_cost, beneficiary_account_id=REVENUE)
        provider = SyntheticInferenceProvider(
            provider_id=PROVIDER, model_id=MODEL, price_version=PRICE,
            input_rate=INPUT_RATE, output_rate=OUTPUT_RATE, telemetry_source=SOURCE,
        )
        balance_auth = LocalAuth(auth, context(cfg, Role.BALANCE))
        gateway_auth = LocalAuth(auth, context(cfg, Role.INFER))
        transfers = BalanceTransfers(store, cfg, authority=balance_auth)
        adapter = InferenceAdapter(
            root / "inference.db", cfg, quote=quote, provider=provider,
            authority=gateway_auth, trusted_sources=frozenset({SOURCE}),
        )
        stack.callback(adapter.close)
        provider.telemetry_sink = adapter.ingest_usage
        metered = BalanceMetered(store, cfg, authority=balance_auth, services={SERVICE: adapter})
        gateway = InferenceGateway(cfg, metered=metered, adapter=adapter, authority=gateway_auth)

        def available(wallet: str) -> int:
            return store.get_balance(AUDITOR, wallet)["available"]

        def balances() -> tuple[int, int]:
            return available(a.wallet), available(b.wallet)

        def show_balances() -> None:
            a_balance, b_balance = balances()
            print(f"Agent A: {money(a_balance)} units | Agent B: {money(b_balance)} units")

        request = {
            "infer_token": infer_token, "metered_token": metered_token,
            "request_id": "peer-revival-inference", "from_account_id": b.wallet,
            "request": {"model": MODEL, "input": PROMPT, "max_output_tokens": 8},
        }
        origin = RequestOrigin(source_ip=IP)

        require(balances() == (100 * UNIT, 0), "initial balances")
        show_balances()
        try:
            await gateway.infer(origin, request)
        except RpcError as error:
            require(error.code == "insufficient_funds", "expected insufficient funds")
            require(not provider.received, "unfunded request reached provider")
            print(f"Agent B inference: DENIED ({error.code})")
        else:
            raise RuntimeError("Unfunded inference was not denied")

        # The transfer is authorized through Auth and posted only by Balance.
        transfer = {
            "token": transfer_token, "source_ip": IP, "request_id": "peer-revival-transfer",
            "from_account_id": a.wallet, "to_account_id": b.wallet,
            "asset_code": ASSET, "amount": 10 * UNIT,
        }
        outcome = await transfers.transfer_submit(context(cfg, Role.DASH), transfer)
        require(outcome["state"] == "completed" and outcome["final"], "transfer did not settle")
        require(outcome["amount"] == 10 * UNIT, "incorrect transfer amount")
        require(balances() == (90 * UNIT, 10 * UNIT), "balances after transfer")
        print(f"\nAgent A transfers {money(outcome['amount'])} units to Agent B: {outcome['state'].upper()}")
        show_balances()
        require(await transfers.transfer_submit(context(cfg, Role.DASH), transfer) == outcome,
                "transfer replay returned a different result")
        require(balances() == (90 * UNIT, 10 * UNIT), "duplicate transfer changed balances")

        # The same request, with the same permissions, can now afford its hold.
        result = await gateway.infer(origin, request)
        charge = result["charge"]
        require(charge["state"] == "settled" and result["result"]["outcome"] == "succeeded",
                "synthetic inference did not complete")
        require(charge["settlement_basis"] == "usage_evidence", "unverified cost")
        require(charge["charged_amount"] == EXPECTED_COST, "wrong inference charge")
        require(charge["payer_account_id"] == b.wallet, "wrong payer")
        require(len(provider.executions) == 1, "provider execution count")
        require(balances() == (90 * UNIT, 10 * UNIT - EXPECTED_COST), "wrong final balances")
        require(available(REVENUE) == EXPECTED_COST, "provider revenue did not match charge")
        require(charge["released_amount"] == MAX_COST - EXPECTED_COST, "unused hold not released")
        print("\nAgent B inference: SUCCEEDED (synthetic provider)")
        print(f"Verified charge: {money(charge['charged_amount'])} units")
        show_balances()
        print(f"Provider revenue: {money(available(REVENUE))} units")
        require(await gateway.infer(origin, request) == result, "inference replay changed result")
        require(len(provider.executions) == 1, "duplicate provider execution")
        require(balances() == (90 * UNIT, 10 * UNIT - EXPECTED_COST), "duplicate inference charge")
        receipt = await gateway.receipt(origin, {
            "infer_token": infer_token, "metered_token": metered_token,
            "request_id": request["request_id"],
        })
        require(receipt["operation"]["amount"] == EXPECTED_COST, "receipt amount mismatch")
        for verification in (store.verify(), transfers.verify_transfers(), metered.verify_metered()):
            require(verification["ok"], "ledger verification failed")
        print("\nPASS: receipt, ledger and replay checks verified.")
        print("No live model or dormant runtime was activated.")


if __name__ == "__main__":
    asyncio.run(demo())
