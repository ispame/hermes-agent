from gateway.platforms import base


_PROXY_ENV_KEYS = (
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
)


def _clear_proxy_env(monkeypatch):
    for key in _PROXY_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_resolve_proxy_url_can_ignore_macos_system_proxy(monkeypatch):
    _clear_proxy_env(monkeypatch)
    monkeypatch.setenv("HERMES_DISABLE_SYSTEM_PROXY", "true")
    monkeypatch.setattr(
        base,
        "_detect_macos_system_proxy",
        lambda: "http://127.0.0.1:7897",
    )

    assert base.resolve_proxy_url() is None


def test_resolve_proxy_url_keeps_explicit_proxy_when_system_proxy_disabled(monkeypatch):
    _clear_proxy_env(monkeypatch)
    monkeypatch.setenv("HERMES_DISABLE_SYSTEM_PROXY", "true")
    monkeypatch.setenv("BOSONRELAY_PROXY", "http://127.0.0.1:7897")
    monkeypatch.setattr(
        base,
        "_detect_macos_system_proxy",
        lambda: "http://127.0.0.1:7898",
    )

    assert base.resolve_proxy_url("BOSONRELAY_PROXY") == "http://127.0.0.1:7897"
