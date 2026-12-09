import os
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "control-plane"))

from common.config import Config, Mode, Paths, Role
from common import config as config_module


@pytest.fixture
def paths(tmp_path):
    p = Paths(
        run_dir=tmp_path / "run",
        var_dir=tmp_path / "lib",
        storage_dir=tmp_path / "storage",
    )
    p.ensure()
    return p


@pytest.fixture
def config(paths):
    raw = yaml.safe_load(
        (ROOT / "control-plane/policy/control_plane.yaml").read_text()
    )

    cfg = Config(
        mode=Mode.DEVELOPMENT,
        paths=paths,
        service_uids={role: os.getuid() for role in Role},
        agent_source_ips=("127.0.0.1",),
        raw=raw,
    )

    config_module._cached = cfg
    yield cfg
    config_module._cached = None
