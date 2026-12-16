"""Control-plane configuration and service identity resolution.

Two things live here that matter for security:

* **uid resolution.** Service roles map to unix users. In production an
  unresolvable user is fatal -- we will not start a service whose authorisation
  boundary we cannot establish. In development every role collapses to the
  current uid, which makes the peer-uid policy vacuous; that is why the
  adversarial suite tests `UidPolicy` directly with synthetic uids rather than
  relying on the running services to prove it.
* **path layout.** Sockets, databases and object storage roots, so no service
  invents its own.
"""

from __future__ import annotations

import logging
import os
import pwd
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

log = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parent.parent


class Mode(str, Enum):
    PRODUCTION = "production"
    DEVELOPMENT = "development"


class Role(str, Enum):
    LOG = "log"
    AUTH = "auth"
    INFER = "infer"
    TELEMETRY = "telemetry"
    FETCH = "fetch"
    PKG = "pkg"
    CAP = "cap"
    DASH = "dash"
    DELIVERY = "delivery"
    KILLSWITCH = "killswitch"
    #: Balance & Transactions as a Trusted Log producer. Optional: see
    #: OPTIONAL_ROLES.
    BALANCE = "balance"


#: Roles that exist only when `service_users` names a user for them
#: explicitly. They have no default user, so an existing configuration never
#: gains one (and with it a new log writer) silently. `Config.has_role` tells
#: whether one is configured; `Config.uid` raises KeyError if it is not.
OPTIONAL_ROLES: frozenset[Role] = frozenset({Role.BALANCE})

#: Default users of the always-present roles. Optional roles have none.
DEFAULT_SERVICE_USERS: dict[Role, str] = {
    Role.LOG: "cp-log",
    Role.AUTH: "cp-auth",
    Role.INFER: "cp-infer",
    Role.TELEMETRY: "cp-telemetry",
    Role.FETCH: "cp-fetch",
    Role.PKG: "cp-pkg",
    Role.CAP: "cp-cap",
    Role.DASH: "cp-dash",
    Role.DELIVERY: "cp-delivery",
    Role.KILLSWITCH: "cp-kill",
}


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Paths:
    run_dir: Path
    var_dir: Path
    storage_dir: Path

    @property
    def log_socket(self) -> Path:
        return self.run_dir / "log.sock"

    @property
    def auth_socket(self) -> Path:
        return self.run_dir / "auth.sock"

    @property
    def capability_socket(self) -> Path:
        return self.run_dir / "capability.sock"

    @property
    def delivery_socket(self) -> Path:
        return self.run_dir / "delivery.sock"

    @property
    def ledger_db(self) -> Path:
        return self.var_dir / "ledger.db"

    @property
    def auth_db(self) -> Path:
        return self.var_dir / "auth" / "auth.db"

    @property
    def capability_db(self) -> Path:
        return self.var_dir / "capability" / "capability.db"

    @property
    def bodies_dir(self) -> Path:
        return self.storage_dir / "fetch_bodies"

    @property
    def transcripts_dir(self) -> Path:
        return self.storage_dir / "inference_transcripts"

    @property
    def worm_dir(self) -> Path:
        return self.storage_dir / "worm_export"

    @property
    def packages_dir(self) -> Path:
        return self.storage_dir / "packages"

    @property
    def git_dir(self) -> Path:
        return self.var_dir / "git"

    @property
    def untrusted_dirs(self) -> tuple[Path, ...]:
        """Directories containing untrusted content.

        Agent-authored and externally fetched content must be
        treated as evidence, never as trusted instructions.
        """
        return (
            self.bodies_dir,        # every byte the research proxy fetched
            self.transcripts_dir,   # every inference request and response
            self.packages_dir,      # third-party artifacts from PyPI
            self.git_dir,           # the agent's own commits and commit messages
        )

    def ensure(self) -> None:
        self.var_dir.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True)
class Config:
    mode: Mode
    paths: Paths
    service_uids: dict[Role, int]
    agent_source_ips: tuple[str, ...]
    raw: dict[str, Any]

    @property
    def price_table_path(self) -> Path:
        """Protected config, not runtime state — it lives with the policy files,
        not under var/, and the agent has no path to either."""
        override = (self.raw.get("paths") or {}).get("price_table")
        return Path(override) if override else REPO_ROOT / "control-plane" / "policy" / "model_catalog.json"

    def uid(self, role: Role) -> int:
        return self.service_uids[role]

    def uids(self, *roles: Role) -> set[int]:
        return {self.service_uids[role] for role in roles}

    def has_role(self, role: Role) -> bool:
        """False for an optional role that is not configured."""
        return role in self.service_uids

    def roles_of_uid(self, uid: int) -> list[Role]:
        """Every configured role this uid belongs to."""
        return [role for role, value in self.service_uids.items() if value == uid]

    @property
    def is_production(self) -> bool:
        return self.mode is Mode.PRODUCTION

    def section(self, name: str) -> dict[str, Any]:
        value = self.raw.get(name) or {}
        if not isinstance(value, dict):
            raise ConfigError(f"config section '{name}' must be a mapping")
        return value


#: Where the Balance -> Trusted Log opt-in lives: `balance.trusted_log_delivery`.
BALANCE_SECTION = "balance"
BALANCE_DELIVERY_FLAG = "trusted_log_delivery"


def balance_log_delivery_enabled(config: Config) -> bool:
    """True only when Balance financial events may reach the Trusted Log.

    Both conditions are required: the optional Balance role is configured
    (`service_users.balance`), and `balance.trusted_log_delivery` is the
    boolean `true`. A missing section or flag, `false`, a non-boolean value
    ("true", 1, null) or a `balance` section that is not a mapping all answer
    False. Never raises: the Trusted Log uses this at its receiving boundary
    and must fail closed, not crash. The Balance delivery client uses the
    same predicate (plus stricter, explanatory checks of its own).
    """
    if not config.has_role(Role.BALANCE):
        return False
    section = config.raw.get(BALANCE_SECTION)
    if not isinstance(section, dict):
        return False
    return section.get(BALANCE_DELIVERY_FLAG) is True


#: Where the Balance account-read opt-in lives: `balance.account_reads`.
BALANCE_ACCOUNT_READS_FLAG = "account_reads"

#: The dedicated, read-only token capability for own-account Balance reads.
#: Owner-issued only, and only while account reads are enabled; never minted
#: by token refresh. See docs/balance-and-transactions.md.
BALANCE_READ_CAPABILITY = "balance_read"


def balance_account_reads_enabled(config: Config) -> bool:
    """True only when account-scoped Balance reads are switched on.

    Same shape as balance_log_delivery_enabled: the optional Balance role is
    configured (`service_users.balance`) and `balance.account_reads` is the
    boolean `true`. Anything else answers False. Never raises: Auth uses
    this to decide whether the Balance uid may call `introspect` and whether
    `balance_read` tokens may be issued, and must fail closed.
    """
    if not config.has_role(Role.BALANCE):
        return False
    section = config.raw.get(BALANCE_SECTION)
    if not isinstance(section, dict):
        return False
    return section.get(BALANCE_ACCOUNT_READS_FLAG) is True


#: Where the internal account-to-account transfer opt-in lives:
#: `balance.account_transfers`.
BALANCE_TRANSFERS_FLAG = "account_transfers"

#: The dedicated token capability for internal account-to-account transfers.
#: Owner-issued only, and only while transfers are enabled; never minted by
#: token refresh. Distinct from BALANCE_READ_CAPABILITY: a read token can never
#: move money. See docs/balance-and-transactions.md, "Internal transfers".
BALANCE_TRANSFER_CAPABILITY = "balance_transfer"


def balance_account_transfers_enabled(config: Config) -> bool:
    """True only when internal account-to-account transfers are switched on.

    Same shape as balance_account_reads_enabled: the optional Balance role is
    configured (`service_users.balance`) and `balance.account_transfers` is
    the boolean `true`. Anything else answers False. Never raises.
    """
    if not config.has_role(Role.BALANCE):
        return False
    section = config.raw.get(BALANCE_SECTION)
    if not isinstance(section, dict):
        return False
    return section.get(BALANCE_TRANSFERS_FLAG) is True


#: Where the fixed-price purchase opt-in lives: `balance.account_purchases`.
BALANCE_PURCHASES_FLAG = "account_purchases"

#: The dedicated token capability for fixed-price purchases from a trusted
#: internal service. Owner-issued only, and only while purchases are enabled;
#: never minted by token refresh. Distinct from BALANCE_READ_CAPABILITY and
#: BALANCE_TRANSFER_CAPABILITY: neither of those can buy anything, and a
#: purchase token can neither read balances nor transfer. See
#: docs/balance-and-transactions.md, "Fixed-price purchases".
BALANCE_PURCHASE_CAPABILITY = "balance_purchase"


def balance_account_purchases_enabled(config: Config) -> bool:
    """True only when fixed-price purchases are switched on.

    Same shape as balance_account_transfers_enabled: the optional Balance
    role is configured (`service_users.balance`) and
    `balance.account_purchases` is the boolean `true`. Anything else answers
    False. Never raises.
    """
    if not config.has_role(Role.BALANCE):
        return False
    section = config.raw.get(BALANCE_SECTION)
    if not isinstance(section, dict):
        return False
    return section.get(BALANCE_PURCHASES_FLAG) is True


#: Where the metered activity settlement opt-in lives: `balance.account_metered`.
BALANCE_METERED_FLAG = "account_metered"

#: The dedicated token capability for metered activity (resource consumption
#: charged at the verified, incurred cost up to an authorized maximum).
#: Owner-issued only, and only while metered settlement is enabled; never
#: minted by token refresh. Distinct from the read, transfer and purchase
#: capabilities: none of those can start metered work, and a metered token
#: can do nothing else. See docs/balance-and-transactions.md, "Metered
#: activity settlement".
BALANCE_METERED_CAPABILITY = "balance_metered"


def balance_account_metered_enabled(config: Config) -> bool:
    """True only when metered activity settlement is switched on.

    Same shape as balance_account_purchases_enabled: the optional Balance
    role is configured (`service_users.balance`) and `balance.account_metered`
    is the boolean `true`. Anything else answers False. Never raises.
    """
    if not config.has_role(Role.BALANCE):
        return False
    section = config.raw.get(BALANCE_SECTION)
    if not isinstance(section, dict):
        return False
    return section.get(BALANCE_METERED_FLAG) is True


def tls_options(config: Config, host: str) -> dict[str, Any]:
    tls = config.section("tls")
    credentials_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if credentials_dir:
        tls = {"certfile": str(Path(credentials_dir) / "tls-cert"), "keyfile": str(Path(credentials_dir) / "tls-key")}
    cert = tls.get("certfile")
    key = tls.get("keyfile")

    if cert and key:
        if not Path(cert).is_file() or not Path(key).is_file():
            raise ConfigError("TLS certificate or key not found")

        return {
            "ssl_certfile": cert,
            "ssl_keyfile": key,
        }

    if cert or key:
        raise ConfigError("Incomplete TLS configuration")

    if host not in ("127.0.0.1", "::1"):
        raise ConfigError("Non-loopback listener requires TLS")

    return {}
def _resolve_uid(role: Role, username: str, mode: Mode) -> int:
    try:
        return pwd.getpwnam(username).pw_uid
    except KeyError:
        if mode is Mode.PRODUCTION:
            raise ConfigError(
                f"service user '{username}' for role '{role.value}' does not exist. "
                "Refusing to start: the peer-uid authorisation boundary would be "
                "unenforceable. Run infrastructure/ansible to create service users."
            ) from None
        return os.getuid()


def load_config(path: str | Path | None = None) -> Config:
    config_path = Path(
        path
        or os.environ.get("CONTROL_PLANE_CONFIG")
        or REPO_ROOT / "control-plane" / "policy" / "control_plane.yaml"
    )
    if not config_path.exists():
        raise ConfigError(f"config not found: {config_path}")

    raw = yaml.safe_load(config_path.read_text()) or {}
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a mapping")

    mode = Mode(os.environ.get("CONTROL_PLANE_MODE") or raw.get("mode") or "development")

    path_cfg = raw.get("paths") or {}
    base = Path(path_cfg.get("base") or (REPO_ROOT / "var")).expanduser()
    paths = Paths(
        run_dir=Path(path_cfg.get("run_dir") or base / "run").expanduser(),
        var_dir=Path(path_cfg.get("var_dir") or base / "lib").expanduser(),
        storage_dir=Path(path_cfg.get("storage_dir") or base / "storage").expanduser(),
    )

    user_cfg = raw.get("service_users") or {}
    if not isinstance(user_cfg, dict):
        raise ConfigError("config section 'service_users' must be a mapping")
    service_uids: dict[Role, int] = {}
    for role in Role:
        if role in OPTIONAL_ROLES:
            if role.value not in user_cfg:
                continue  # not configured: the role does not exist
            username = user_cfg[role.value]
            if not isinstance(username, str) or not username.strip():
                raise ConfigError(
                    f"service_users.{role.value} must name a unix user; remove the "
                    "key to leave the role disabled"
                )
        else:
            username = user_cfg.get(role.value, DEFAULT_SERVICE_USERS[role])
        service_uids[role] = _resolve_uid(role, username, mode)

    if mode is Mode.DEVELOPMENT and len(set(service_uids.values())) == 1:
        log.warning(
            "DEVELOPMENT MODE: all service roles resolve to uid %s. The peer-uid "
            "authorisation boundary is NOT enforced between services in this "
            "configuration. Do not use for anything but local testing.",
            next(iter(service_uids.values())),
        )

    agent_cfg = raw.get("agent") or {}
    agent_ips = agent_cfg.get("source_ips") or []
    if isinstance(agent_ips, str):
        agent_ips = [agent_ips]

    return Config(
        mode=mode,
        paths=paths,
        service_uids=service_uids,
        agent_source_ips=tuple(agent_ips),
        raw=raw,
    )


_cached: Config | None = None


def get_config(reload: bool = False) -> Config:
    global _cached
    if _cached is None or reload:
        _cached = load_config()
    return _cached
