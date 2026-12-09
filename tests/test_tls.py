import pytest

from common.config import ConfigError, tls_options


@pytest.mark.parametrize("host", ["0.0.0.0", "10.0.0.5", "::"])
def test_external_listener_requires_tls(config, monkeypatch, host):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    config.raw["tls"] = {}

    with pytest.raises(ConfigError, match="requires TLS"):
        tls_options(config, host)


def test_localhost_allows_http(config, monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    config.raw["tls"] = {}

    assert tls_options(config, "127.0.0.1") == {}


def test_incomplete_tls_rejected(config, monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    config.raw["tls"] = {"certfile": "cert.pem"}

    with pytest.raises(ConfigError, match="Incomplete TLS"):
        tls_options(config, "0.0.0.0")
