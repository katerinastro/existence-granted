import pytest
import yaml

from common.config import Mode, load_config


@pytest.fixture
def config_file(config, tmp_path, monkeypatch):
    monkeypatch.delenv("CONTROL_PLANE_CONFIG", raising=False)
    monkeypatch.delenv("CONTROL_PLANE_MODE", raising=False)

    path = tmp_path / "config.yaml"
    raw = {**config.raw, "mode": "development"}
    path.write_text(yaml.safe_dump(raw))
    return path


def test_config_variable(config_file, monkeypatch):
    monkeypatch.setenv("CONTROL_PLANE_CONFIG", str(config_file))
    assert load_config().mode is Mode.DEVELOPMENT


def test_mode_override(config_file, monkeypatch):
    raw = yaml.safe_load(config_file.read_text())
    raw["mode"] = "production"
    config_file.write_text(yaml.safe_dump(raw))

    monkeypatch.setenv("CONTROL_PLANE_MODE", "development")
    assert load_config(config_file).mode is Mode.DEVELOPMENT


def test_explicit_config_path_has_priority(config_file, monkeypatch):
    monkeypatch.setenv("CONTROL_PLANE_CONFIG", "/nonexistent.yaml")
    assert load_config(config_file).mode is Mode.DEVELOPMENT
