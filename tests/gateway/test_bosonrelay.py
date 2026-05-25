import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from gateway.config import GatewayConfig, Platform, PlatformConfig, _apply_env_overrides
from gateway.platforms.base import MessageType
from gateway.platforms.bosonrelay import (
    BosonRelayAdapter,
    DEFAULT_GATEWAY_URL,
    STATE_FILE_NAME,
    UNSUPPORTED_MEDIA_TEXT,
)
from gateway.session import SessionSource, build_session_key


class FakeWebSocket:
    def __init__(self):
        self.sent = []
        self.closed = False

    async def send_str(self, payload: str):
        self.sent.append(json.loads(payload))

    async def close(self):
        self.closed = True


def _make_adapter(extra=None):
    cfg_extra = {
        "gateway_url": "wss://router.example/ws",
        "label": "Test Relay",
        "token": "tok",
    }
    if extra:
        cfg_extra.update(extra)
    adapter = BosonRelayAdapter(PlatformConfig(enabled=True, extra=cfg_extra))
    adapter._ws = FakeWebSocket()
    adapter._backend_id = "bk_test"
    return adapter


@pytest.mark.asyncio
async def test_registered_frame_stores_backend_id_and_prints_pairing_uri():
    adapter = _make_adapter()
    adapter._backend_id = None
    adapter._registered_event = asyncio_event = asyncio.Event()

    with patch.object(adapter, "_display_pairing_qr") as display_qr:
        await adapter._handle_frame({
            "type": "backend_registered",
            "success": True,
            "backend_id": "bk_123",
            "token": "router_token",
        })

    assert adapter.backend_id == "bk_123"
    assert asyncio_event.is_set()
    display_qr.assert_called_once()
    assert adapter._ws.sent[-1] == {"type": "list_pairs"}
    assert adapter.pairing_uri is not None
    assert "backendId=bk_123" in adapter.pairing_uri
    assert "agentId=" not in adapter.pairing_uri
    assert "token=router_token" in adapter.pairing_uri
    assert "platform=hermes" in adapter.pairing_uri


@pytest.mark.asyncio
async def test_pair_request_auto_approves_router_pairing():
    adapter = _make_adapter()

    await adapter._handle_frame({
        "type": "pair_request",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "terminal_label": "Chao iPhone",
    })

    assert adapter._paired_accounts["acct_1"] == "Chao iPhone"
    assert adapter._ws.sent[-1] == {
        "type": "pair_response",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "approved": True,
        "backend_label": "Test Relay",
    }


@pytest.mark.asyncio
async def test_text_message_dispatches_dm_event_and_acks_seq():
    adapter = _make_adapter()
    adapter.handle_message = AsyncMock()

    await adapter._handle_frame({
        "type": "message",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "message_id": "msg_1",
        "content": "hello hermes",
        "content_type": "text",
        "client_message_id": "cm_1",
    })

    assert adapter._ws.sent[0] == {"type": "message_ack", "message_id": "msg_1"}
    adapter.handle_message.assert_awaited_once()
    event = adapter.handle_message.await_args.args[0]
    assert event.text == "hello hermes"
    assert event.message_type == MessageType.TEXT
    assert event.message_id == "cm_1"
    assert event.source.platform == Platform.BOSONRELAY
    assert event.source.chat_id == "acct_1"
    assert event.source.user_id == "acct_1"
    assert event.source.chat_type == "dm"


@pytest.mark.asyncio
async def test_command_message_uses_command_type():
    adapter = _make_adapter()
    adapter.handle_message = AsyncMock()

    await adapter._handle_frame({
        "type": "message",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "message_id": "msg_2",
        "content": "/new",
        "content_type": "text",
    })

    event = adapter.handle_message.await_args.args[0]
    assert event.message_type == MessageType.COMMAND


@pytest.mark.asyncio
async def test_audio_message_is_acknowledged_and_rejected_without_dispatch():
    adapter = _make_adapter()
    adapter.handle_message = AsyncMock()

    await adapter._handle_frame({
        "type": "message",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "message_id": "msg_audio",
        "content_type": "audio",
        "audio": {"base64": "abc"},
    })

    assert adapter._ws.sent[0] == {"type": "message_ack", "message_id": "msg_audio"}
    assert adapter._ws.sent[1]["type"] == "message"
    assert adapter._ws.sent[1]["account_id"] == "acct_1"
    assert adapter._ws.sent[1]["backend_id"] == "bk_test"
    assert adapter._ws.sent[1]["content"] == UNSUPPORTED_MEDIA_TEXT
    adapter.handle_message.assert_not_awaited()


@pytest.mark.asyncio
async def test_send_delivers_text_message_to_account_id():
    adapter = _make_adapter()

    result = await adapter.send("acct_1", "hi back")

    assert result.success is True
    sent = adapter._ws.sent[-1]
    assert sent["type"] == "message"
    assert sent["account_id"] == "acct_1"
    assert sent["backend_id"] == "bk_test"
    assert sent["message_id"] == result.message_id
    assert sent["content"] == "hi back"
    assert sent["content_type"] == "text"
    assert "device_id" not in sent
    assert "from" not in sent
    assert "to" not in sent


@pytest.mark.asyncio
async def test_history_request_returns_filtered_transcript_page():
    adapter = _make_adapter()
    source = adapter.build_source(
        chat_id="acct_1",
        chat_name="Chao iPhone",
        chat_type="dm",
        user_id="acct_1",
        user_name="Chao iPhone",
    )
    session_key = build_session_key(source)
    transcript = [
        {"role": "system", "content": "skip", "timestamp": "2026-05-01T00:00:00Z"},
        {"role": "user", "content": "one", "timestamp": "2026-05-01T00:00:01Z"},
        {"role": "assistant", "content": "two", "timestamp": "2026-05-01T00:00:02Z"},
        {"role": "user", "content": "three", "timestamp": "2026-05-01T00:00:03Z"},
    ]
    store = SimpleNamespace(
        _entries={session_key: SimpleNamespace(session_id="sess_1")},
        _ensure_loaded=lambda: None,
        load_transcript=lambda session_id: transcript,
    )
    adapter.set_session_store(store)

    await adapter._handle_frame({
        "type": "history_request",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "session_key": "app-session",
        "before_timestamp": "2026-05-01T00:00:03Z",
        "limit": 1,
    })

    sent = adapter._ws.sent[-1]
    assert sent["type"] == "history_response"
    assert sent["account_id"] == "acct_1"
    assert sent["backend_id"] == "bk_test"
    assert sent["session_key"] == "app-session"
    assert sent["messages"] == [
        {
            "role": "assistant",
            "content": "two",
            "timestamp": "2026-05-01T00:00:02Z",
            "message_id": "history-1",
        }
    ]
    assert sent["has_more"] is True
    assert sent["error"] is None


def test_register_frame_uses_router_v2_backend_register():
    adapter = _make_adapter({"backend_id": "bk_configured", "resume_id": "resume_1"})
    adapter._backend_id = "bk_configured"
    adapter._token = "tok"
    adapter._resume_id = "resume_1"

    assert adapter._register_frame() == {
        "type": "backend_register",
        "backend_id": "bk_configured",
        "backend_label": "Test Relay",
        "backend_token": "tok",
        "resume_id": "resume_1",
    }


@pytest.mark.asyncio
async def test_pairs_list_loads_account_labels():
    adapter = _make_adapter()

    await adapter._handle_frame({
        "type": "pairs_list",
        "pairs": [
            {
                "account_id": "acct_1",
                "terminal_label": "Chao iPhone",
                "backend_id": "bk_test",
            },
            {
                "account_id": "acct_2",
                "terminal_label": "iPad",
                "backend_id": "bk_other",
            },
        ],
    })

    assert adapter._paired_accounts == {"acct_1": "Chao iPhone"}


@pytest.mark.asyncio
async def test_pairs_list_accepts_canonical_backends_shape():
    adapter = _make_adapter()

    await adapter._handle_frame({
        "type": "pairs_list",
        "account_id": "acct_1",
        "terminal_label": "Chao iPhone",
        "backends": [
            {"backend_id": "bk_other", "backend_label": "Other"},
            {"backend_id": "bk_test", "backend_label": "Test Relay"},
        ],
    })

    assert adapter._paired_accounts == {"acct_1": "Chao iPhone"}


@pytest.mark.asyncio
async def test_account_session_frames_update_account_labels():
    adapter = _make_adapter()

    await adapter._handle_frame({
        "type": "account_session_active",
        "account_id": "acct_1",
        "terminal_label": "Chao iPhone",
    })
    assert adapter._paired_accounts["acct_1"] == "Chao iPhone"

    await adapter._handle_frame({
        "type": "unpaired",
        "account_id": "acct_1",
        "backend_id": "bk_test",
    })
    assert "acct_1" not in adapter._paired_accounts


def test_env_overrides_enable_bosonrelay(monkeypatch):
    monkeypatch.setenv("BOSONRELAY_GATEWAY_URL", "wss://relay.example/ws")
    monkeypatch.setenv("BOSONRELAY_LABEL", "Env Relay")
    monkeypatch.setenv("BOSONRELAY_TOKEN", "env-token")
    monkeypatch.setenv("BOSONRELAY_BACKEND_ID", "bk_env")
    monkeypatch.setenv("BOSONRELAY_HOME_CHANNEL", "phone_home")

    config = GatewayConfig()
    _apply_env_overrides(config)

    platform_config = config.platforms[Platform.BOSONRELAY]
    assert platform_config.enabled is True
    assert platform_config.token == "env-token"
    assert platform_config.extra["gateway_url"] == "wss://relay.example/ws"
    assert platform_config.extra["label"] == "Env Relay"
    assert platform_config.extra["backend_id"] == "bk_env"
    assert platform_config.home_channel.chat_id == "phone_home"
    assert Platform.BOSONRELAY in config.get_connected_platforms()


def test_configured_backend_id_is_used():
    adapter = _make_adapter({"backend_id": "bk_config"})

    assert adapter.settings.backend_id == "bk_config"


def test_generated_backend_id_is_persisted(tmp_path):
    cfg = PlatformConfig(
        enabled=True,
        extra={
            "gateway_url": "wss://router.example/ws",
            "label": "Test Relay",
            "token": "tok",
        },
    )

    with patch("gateway.platforms.bosonrelay.get_hermes_home", return_value=tmp_path):
        first = BosonRelayAdapter(cfg)
        second = BosonRelayAdapter(cfg)

    assert first.settings.backend_id.startswith("hermes-bosonrelay-")
    assert second.settings.backend_id == first.settings.backend_id
    state = json.loads((tmp_path / STATE_FILE_NAME).read_text(encoding="utf-8"))
    assert state["backend_id"] == first.settings.backend_id


def test_yaml_config_with_no_extra_uses_default_gateway():
    config = GatewayConfig(
        platforms={
            Platform.BOSONRELAY: PlatformConfig(enabled=True),
        },
    )
    adapter = BosonRelayAdapter(config.platforms[Platform.BOSONRELAY])

    assert Platform.BOSONRELAY in config.get_connected_platforms()
    assert adapter.settings.gateway_url == DEFAULT_GATEWAY_URL


def _make_runner_for_auth(pairing_approved=False):
    from gateway.run import GatewayRunner

    runner = object.__new__(GatewayRunner)
    runner.config = GatewayConfig()
    runner.pairing_store = MagicMock()
    runner.pairing_store.is_approved.return_value = pairing_approved
    return runner


def _boson_source(user_id="phone_1"):
    return SessionSource(
        platform=Platform.BOSONRELAY,
        chat_id=user_id,
        user_id=user_id,
        chat_type="dm",
    )


def test_bosonrelay_allowed_users_authorizes_device(monkeypatch):
    monkeypatch.delenv("GATEWAY_ALLOW_ALL_USERS", raising=False)
    monkeypatch.delenv("GATEWAY_ALLOWED_USERS", raising=False)
    monkeypatch.setenv("BOSONRELAY_ALLOWED_USERS", "phone_1,phone_2")

    runner = _make_runner_for_auth()

    assert runner._is_user_authorized(_boson_source("phone_1")) is True


def test_bosonrelay_allow_all_authorizes_device(monkeypatch):
    monkeypatch.delenv("GATEWAY_ALLOW_ALL_USERS", raising=False)
    monkeypatch.delenv("GATEWAY_ALLOWED_USERS", raising=False)
    monkeypatch.delenv("BOSONRELAY_ALLOWED_USERS", raising=False)
    monkeypatch.setenv("BOSONRELAY_ALLOW_ALL_USERS", "true")

    runner = _make_runner_for_auth()

    assert runner._is_user_authorized(_boson_source("phone_3")) is True


def test_bosonrelay_pairing_store_authorizes_device(monkeypatch):
    monkeypatch.delenv("GATEWAY_ALLOW_ALL_USERS", raising=False)
    monkeypatch.delenv("GATEWAY_ALLOWED_USERS", raising=False)
    monkeypatch.delenv("BOSONRELAY_ALLOWED_USERS", raising=False)
    monkeypatch.delenv("BOSONRELAY_ALLOW_ALL_USERS", raising=False)

    runner = _make_runner_for_auth(pairing_approved=True)

    assert runner._is_user_authorized(_boson_source("phone_4")) is True
    runner.pairing_store.is_approved.assert_called_with("bosonrelay", "phone_4")


def test_runner_factory_creates_bosonrelay_adapter():
    from gateway.run import GatewayRunner

    runner = object.__new__(GatewayRunner)
    runner.config = GatewayConfig()
    config = PlatformConfig(enabled=True, extra={"gateway_url": "wss://relay.example/ws"})

    with patch("gateway.platforms.bosonrelay.check_bosonrelay_requirements", return_value=True):
        adapter = runner._create_adapter(Platform.BOSONRELAY, config)

    assert isinstance(adapter, BosonRelayAdapter)
