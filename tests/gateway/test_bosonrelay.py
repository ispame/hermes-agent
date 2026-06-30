import asyncio
import base64
import hashlib
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from gateway.config import GatewayConfig, Platform, PlatformConfig, _apply_env_overrides
from gateway.platforms.base import MessageType
from gateway.platforms.bosonrelay import (
    BosonRelayAdapter,
    DEFAULT_GATEWAY_URL,
    RecordingCorrelation,
    STATE_FILE_NAME,
    UNSUPPORTED_MEDIA_TEXT,
    _build_recording_task_prompt,
    _normalize_recording_task_output,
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


class FakeSessionStore:
    def __init__(self):
        self._entries = {}
        self.transcripts = {}
        self.appended = []

    def _ensure_loaded(self):
        return None

    def get_or_create_session(self, source, force_new=False):
        session_key = build_session_key(source)
        entry = self._entries.get(session_key)
        if entry is None or force_new:
            entry = SimpleNamespace(
                session_key=session_key,
                session_id=f"sess_{len(self._entries) + 1}",
            )
            self._entries[session_key] = entry
            self.transcripts[entry.session_id] = []
        return entry

    def load_transcript(self, session_id):
        return list(self.transcripts.get(session_id, []))

    def load_merged_transcript(self, entry):
        return self.load_transcript(entry.session_id)

    def append_to_transcript(self, session_id, message, skip_db=False):
        self.appended.append((session_id, message, skip_db))
        self.transcripts.setdefault(session_id, []).append(message)


async def _wait_for(predicate, timeout=1.0):
    started = asyncio.get_running_loop().time()
    while True:
        if predicate():
            return
        if asyncio.get_running_loop().time() - started > timeout:
            raise AssertionError("timed out waiting for condition")
        await asyncio.sleep(0.01)


def _make_adapter(extra=None):
    cfg_extra = {
        "gateway_url": "wss://router.example/ws",
        "label": "Test Relay",
        "token": "tok",
        "send_confirm_timeout": 0.05,
    }
    if extra:
        cfg_extra.update(extra)
    adapter = BosonRelayAdapter(PlatformConfig(enabled=True, extra=cfg_extra))
    adapter._ws = FakeWebSocket()
    adapter._backend_id = "bk_test"
    return adapter


async def _wait_for_last_message_frame(adapter):
    await _wait_for(lambda: any(frame.get("type") == "message" for frame in adapter._ws.sent))
    return next(frame for frame in reversed(adapter._ws.sent) if frame.get("type") == "message")


def _load_ed25519_public_key(public_key_b64: str):
    public_key = serialization.load_der_public_key(base64.b64decode(public_key_b64))
    assert isinstance(public_key, ed25519.Ed25519PublicKey)
    return public_key


def test_register_frame_advertises_recording_execution_capability():
    adapter = _make_adapter()
    assert adapter._register_frame()["capabilities"] == {
        "recording_execution_v1": True,
        "recording_execution_v2": True,
    }


@pytest.mark.asyncio
async def test_recording_timeline_records_input_and_plan_without_main_agent_dispatch():
    adapter = _make_adapter()
    adapter.handle_message = AsyncMock()
    store = FakeSessionStore()
    adapter.set_session_store(store)
    planner = {
        "title": "Meeting execution",
        "tasks": [{
            "task_id": "write-notes",
            "title": "Write notes",
            "prompt": "Create meeting notes",
            "depends_on": [],
            "completion_criteria": ["Markdown exists"],
            "risk": "normal",
            "replay_safety": "safe",
        }],
    }
    isolated = AsyncMock(return_value={"final_response": json.dumps(planner)})
    adapter.set_isolated_task_handler(isolated)
    await adapter._handle_registered({
        "type": "backend_registered",
        "success": True,
        "backend_id": "bk_test",
        "capabilities": {"recording_execution_v1": True},
    })

    frame = {
        "type": "message",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "message_id": "msg_1",
        "client_message_id": "client_1",
        "content": "讨论发布计划",
        "content_type": "text",
        "timestamp": "2026-06-10T00:00:00Z",
        "asr": {
            "mode": "router",
            "intent": "recording",
            "recording_id": "recording-1",
            "recording_type": "meeting",
        },
    }

    await adapter._handle_frame(frame)
    await _wait_for(lambda: any(
        item[1].get("boson_timeline", {}).get("event_key") == "recording:recording-1:plan"
        for item in store.appended
    ))
    await adapter._handle_frame(frame)
    await _wait_for(lambda: isolated.await_count == 2)

    source = adapter.build_source(
        chat_id="acct_1",
        chat_name="acct_1",
        chat_type="dm",
        user_id="acct_1",
        user_name="acct_1",
    )
    session_id = store._entries[build_session_key(source)].session_id
    transcript = store.load_transcript(session_id)
    assert adapter.handle_message.await_count == 0
    assert [message["role"] for message in transcript] == ["user", "assistant"]
    assert transcript[0]["content"] == "讨论发布计划"
    assert transcript[0]["boson_timeline"] == {
        "recording_id": "recording-1",
        "workflow_id": "recording-recording-1",
        "stage": "input",
        "event_key": "recording:recording-1:input",
    }
    assert "Meeting execution" in transcript[1]["content"]
    assert "1 项" in transcript[1]["content"]
    assert transcript[1]["boson_timeline"]["event_key"] == "recording:recording-1:plan"


@pytest.mark.asyncio
async def test_recording_timeline_records_final_summary_in_primary_history():
    adapter = _make_adapter()
    store = FakeSessionStore()
    adapter.set_session_store(store)
    isolated = AsyncMock(return_value={"final_response": json.dumps({
        "summary": "All meeting work completed; meeting.md is available.",
        "evidence": [{
            "type": "workflow_summary",
            "description": "Summarized Router workflow snapshot",
        }],
        "artifacts": [{
            "artifact_id": "artifact-final",
            "filename": "meeting.md",
            "mime_type": "text/markdown",
            "backend_path": "/tmp/meeting.md",
            "sha256": "abc123",
        }],
    })})
    adapter.set_isolated_task_handler(isolated)

    await adapter._run_recording_execution_task({
        "type": "recording_task_dispatch",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "recording_id": "recording-1",
        "workflow_id": "workflow-1",
        "idempotency_key": "workflow-1:__boson_workflow_summary__:1",
        "heartbeat_interval_ms": 30_000,
        "timestamp": "2026-06-10T00:00:01Z",
        "task": {
            "task_id": "__boson_workflow_summary__",
            "workflow_id": "workflow-1",
            "system_kind": "summary",
            "title": "生成最终执行汇总",
            "prompt": "Summarize workflow",
            "depends_on": ["write-notes"],
            "completion_criteria": ["Final summary exists"],
            "risk": "normal",
            "replay_safety": "safe",
            "status": "running",
            "attempt": 1,
            "max_attempts": 3,
            "evidence": [],
            "artifacts": [],
            "created_at": "2026-06-10T00:00:01Z",
            "updated_at": "2026-06-10T00:00:01Z",
        },
        "workflow_context": {
            "title": "Meeting execution",
            "status": "running",
            "tasks": [],
        },
    }, "workflow-1:__boson_workflow_summary__:1")

    await adapter._handle_frame({
        "type": "history_request",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "session_key": "current",
        "limit": 10,
    })

    messages = adapter._ws.sent[-1]["messages"]
    assert any(
        message["role"] == "assistant"
        and "All meeting work completed" in message["content"]
        for message in messages
    )
    transcript_message = store.appended[-1][1]
    assert transcript_message["boson_timeline"]["event_key"] == "workflow:workflow-1:final-summary"
    assert transcript_message["boson_timeline"]["artifact_ids"] == ["artifact-final"]


def test_recording_task_output_keeps_unattested_external_source_succeeded():
    output = _normalize_recording_task_output({
        "summary": "SEC filing confirms the scheduled offering.",
        "evidence": [
            {
                "type": "external_receipt",
                "description": "SEC filing",
                "url": "https://www.sec.gov/example",
                "sha256": "a" * 64,
            },
        ],
        "artifacts": [],
    })

    assert output["status"] == "succeeded"
    assert output["summary"].startswith("SEC filing")
    assert output["evidence"] == [{
        "type": "external_source",
        "description": "SEC filing",
        "url": "https://www.sec.gov/example",
        "content_sha256": "a" * 64,
        "verified": False,
    }]
    assert "Evidence external_receipt is not runtime-attested" in output["warnings"]


def test_recording_task_output_degrades_unsupported_evidence_without_losing_summary():
    output = _normalize_recording_task_output({
        "summary": "SEC filing confirms the scheduled offering.",
        "evidence": [
            {
                "type": "external_receipt",
                "description": "SEC filing",
                "url": "https://www.sec.gov/example",
                "sha256": "a" * 64,
            },
            {
                "type": "task_outcome_breakdown",
                "description": "Helpful model-authored metadata",
            },
        ],
        "artifacts": [],
    })

    assert output["status"] == "degraded"
    assert output["summary"].startswith("SEC filing")
    assert output["evidence"] == [{
        "type": "external_source",
        "description": "SEC filing",
        "url": "https://www.sec.gov/example",
        "content_sha256": "a" * 64,
        "verified": False,
    }]
    assert "Evidence external_receipt is not runtime-attested" in output["warnings"]
    assert "Discarded unsupported evidence type task_outcome_breakdown" in output["warnings"]


def test_recording_task_output_does_not_trust_model_authored_receipts():
    output = _normalize_recording_task_output({
        "summary": "The source is useful but not runtime-attested.",
        "evidence": [{
            "type": "external_source",
            "description": "Source",
            "url": "https://example.com/report",
            "tool_receipt_id": "model-invented-receipt",
        }],
        "artifacts": [],
    })

    assert output["status"] == "succeeded"
    assert output["evidence"] == [{
        "type": "external_source",
        "description": "Source",
        "url": "https://example.com/report",
        "content_sha256": None,
        "verified": False,
    }]
    assert "Discarded model-authored receipt for external_source" in output["warnings"]


def test_recording_task_output_materializes_content_artifact(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    output = _normalize_recording_task_output({
        "summary": "Created meeting notes.",
        "evidence": [],
        "artifacts": [{
            "filename": "meeting.md",
            "mime_type": "text/markdown",
            "content": "# Meeting\n\nNotes",
        }],
    }, workflow_id="workflow-1", task_id="write-notes")

    artifact = output["artifacts"][0]
    expected_sha = hashlib.sha256(b"# Meeting\n\nNotes").hexdigest()
    assert output["status"] == "degraded"
    assert artifact["sha256"] == expected_sha
    assert artifact["size_bytes"] == len(b"# Meeting\n\nNotes")
    assert artifact["mime_type"] == "text/markdown"
    assert artifact["backend_path"].endswith("workflow-1/write-notes/meeting.md")
    assert output["evidence"] == [{
        "type": "file",
        "description": "Materialized artifact meeting.md",
        "path": artifact["backend_path"],
        "sha256": expected_sha,
        "size_bytes": len(b"# Meeting\n\nNotes"),
    }]
    assert (tmp_path / "recording-artifacts" / "workflow-1" / "write-notes" / "meeting.md").read_text() == "# Meeting\n\nNotes"


@pytest.mark.asyncio
async def test_recording_task_degrades_raw_markdown_with_runtime_evidence():
    adapter = _make_adapter()
    isolated = AsyncMock(side_effect=[
        {"final_response": "# Notes\n\nCaptured a usable summary."},
        {"final_response": "still not json"},
    ])
    adapter.set_isolated_task_handler(isolated)

    await adapter._run_recording_execution_task({
        "type": "recording_task_dispatch",
        "account_id": "acct_1",
        "workflow_id": "workflow-1",
        "idempotency_key": "workflow-1:task-1:1",
        "heartbeat_interval_ms": 30_000,
        "task": {
            "task_id": "task-1",
            "title": "Write notes",
            "prompt": "Write notes",
            "completion_criteria": ["Notes exist"],
            "attempt": 1,
        },
    }, "workflow-1:task-1:1")

    result = adapter._ws.sent[-1]
    assert result["type"] == "recording_task_result"
    assert result["status"] == "degraded"
    assert result["summary"] == "# Notes\n\nCaptured a usable summary."
    assert result["evidence"][0]["type"] == "test"
    assert result["evidence"][0]["passed"] is True
    assert result["evidence"][0]["stdout_sha256"] == hashlib.sha256(
        b"# Notes\n\nCaptured a usable summary."
    ).hexdigest()
    assert result["artifacts"] == []


@pytest.mark.asyncio
async def test_recording_task_failure_includes_runtime_evidence():
    adapter = _make_adapter()
    isolated = AsyncMock(side_effect=RuntimeError("model API failed"))
    adapter.set_isolated_task_handler(isolated)

    await adapter._run_recording_execution_task({
        "type": "recording_task_dispatch",
        "account_id": "acct_1",
        "workflow_id": "workflow-1",
        "idempotency_key": "workflow-1:task-1:1",
        "heartbeat_interval_ms": 30_000,
        "task": {
            "task_id": "task-1",
            "title": "Research",
            "prompt": "Research",
            "completion_criteria": ["Return result"],
            "attempt": 1,
        },
    }, "workflow-1:task-1:1")

    result = adapter._ws.sent[-1]
    assert result["type"] == "recording_task_result"
    assert result["status"] == "failed"
    assert result["error"] == "model API failed"
    assert result["evidence"] == [{
        "type": "test",
        "description": "BosonRelay isolated Agent execution failed",
        "passed": False,
        "stdout_sha256": hashlib.sha256(b"model API failed").hexdigest(),
    }]
    assert result["artifacts"] == []


@pytest.mark.asyncio
async def test_recording_task_runs_one_schema_repair_pass_before_failing():
    adapter = _make_adapter()
    isolated = AsyncMock(side_effect=[
        {"final_response": "not-json"},
        {"final_response": json.dumps({
            "summary": "Recovered output",
            "evidence": [{
                "type": "test",
                "description": "Schema repaired",
                "passed": True,
            }],
            "artifacts": [],
        })},
    ])
    adapter.set_isolated_task_handler(isolated)
    frame = {
        "type": "recording_task_dispatch",
        "account_id": "acct_1",
        "workflow_id": "workflow-1",
        "idempotency_key": "workflow-1:task-1:1",
        "heartbeat_interval_ms": 30_000,
        "task": {
            "task_id": "task-1",
            "title": "Research",
            "prompt": "Research the premise",
            "completion_criteria": ["Return sources"],
            "executor_hint": "hermes",
            "model_hint": "research-model",
            "source_constraints": ["official", "primary"],
            "attempt": 1,
        },
    }

    await adapter._run_recording_execution_task(frame, "workflow-1:task-1:1")

    assert isolated.await_count == 2
    assert "执行器偏好：hermes" in isolated.await_args_list[0].args[0]
    assert "模型偏好：research-model" in isolated.await_args_list[0].args[0]
    assert "来源约束：official、primary" in isolated.await_args_list[0].args[0]
    assert "格式修复" in isolated.await_args_list[1].args[0]
    result = adapter._ws.sent[-1]
    assert result["type"] == "recording_task_result"
    assert result["status"] == "succeeded"
    assert result["summary"] == "Recovered output"


def test_recording_execution_summary_prompt_uses_router_snapshot():
    prompt = _build_recording_task_prompt({
        "task": {
            "task_id": "__boson_workflow_summary__",
            "system_kind": "summary",
            "title": "生成最终执行汇总",
        },
        "workflow_context": {
            "title": "Meeting execution",
            "tasks": [{
                "task_id": "write-notes",
                "title": "Write notes",
                "status": "succeeded",
                "attempt": 1,
                "result_summary": "Created notes",
                "evidence": [{"type": "file", "description": "notes"}],
                "artifacts": [{"filename": "meeting.md"}],
            }],
        },
    })

    assert "Created notes" in prompt
    assert "meeting.md" in prompt
    assert "不得执行新的外部操作" in prompt


@pytest.mark.asyncio
async def test_recording_execution_rejected_plan_emits_error_event():
    adapter = _make_adapter()
    adapter._recording_plan_correlations["workflow-1"] = (
        "acct_1",
        RecordingCorrelation(
            recording_id="recording-1",
            client_message_id="client-1",
            recording_type="meeting",
        ),
    )

    await adapter._handle_frame({
        "type": "recording_plan_ack",
        "workflow_id": "workflow-1",
        "recording_id": "recording-1",
        "accepted": False,
        "error_code": "INVALID_PLAN",
        "error": "Task graph is invalid",
    })

    event = adapter._ws.sent[-1]
    assert event["type"] == "recording_event"
    assert event["kind"] == "error"
    assert "Task graph is invalid" in event["content"]


@pytest.mark.asyncio
async def test_recording_execution_plans_and_runs_isolated_tasks():
    adapter = _make_adapter()
    planner = {
        "title": "Meeting execution",
        "tasks": [{
            "task_id": "write-notes",
            "title": "Write notes",
            "prompt": "Create meeting notes",
            "depends_on": [],
            "completion_criteria": ["Markdown exists"],
            "risk": "normal",
            "replay_safety": "safe",
        }],
    }
    task_output = {
        "summary": "Created notes",
        "evidence": [{
            "type": "file",
            "description": "Meeting notes",
            "path": "/tmp/meeting.md",
            "sha256": "abc123",
        }],
        "artifacts": [{
            "filename": "meeting.md",
            "mime_type": "text/markdown",
            "backend_path": "/tmp/meeting.md",
            "sha256": "abc123",
        }],
    }
    isolated = AsyncMock(side_effect=[
        {"final_response": json.dumps(planner)},
        {"final_response": json.dumps(task_output)},
    ])
    adapter.set_isolated_task_handler(isolated)
    await adapter._handle_registered({
        "type": "backend_registered",
        "success": True,
        "backend_id": "bk_test",
        "capabilities": {"recording_execution_v1": True},
    })

    await adapter._handle_frame({
        "type": "message",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "message_id": "msg_1",
        "client_message_id": "client_1",
        "content": "讨论发布计划",
        "content_type": "text",
        "timestamp": "2026-06-10T00:00:00Z",
        "asr": {
            "mode": "router",
            "intent": "recording",
            "recording_id": "recording-1",
            "recording_type": "meeting",
        },
    })
    await _wait_for(lambda: any(
        frame.get("type") == "recording_plan_submit"
        for frame in adapter._ws.sent
    ))
    plan_frame = next(
        frame for frame in adapter._ws.sent
        if frame.get("type") == "recording_plan_submit"
    )

    await adapter._handle_frame({
        "type": "recording_task_dispatch",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "recording_id": "recording-1",
        "workflow_id": plan_frame["workflow_id"],
        "idempotency_key": f'{plan_frame["workflow_id"]}:write-notes:1',
        "heartbeat_interval_ms": 30_000,
        "timestamp": "2026-06-10T00:00:01Z",
        "task": {
            **planner["tasks"][0],
            "workflow_id": plan_frame["workflow_id"],
            "status": "running",
            "attempt": 1,
            "max_attempts": 3,
            "evidence": [],
            "artifacts": [],
            "created_at": "2026-06-10T00:00:01Z",
            "updated_at": "2026-06-10T00:00:01Z",
        },
    })
    await _wait_for(lambda: any(
        frame.get("type") == "recording_task_result"
        for frame in adapter._ws.sent
    ))
    result = next(
        frame for frame in adapter._ws.sent
        if frame.get("type") == "recording_task_result"
    )
    assert result["status"] == "succeeded"
    assert result["evidence"][0]["path"] == "/tmp/meeting.md"
    assert isolated.await_count == 2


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
async def test_idea_recording_runs_background_report_worker_and_emits_artifact():
    adapter = _make_adapter()
    adapter.handle_message = AsyncMock()
    report = "\n".join([
        "# 灵感研究报告",
        "",
        "## 摘要",
        "这段灵感要把录音导出从浅层摘要升级为后台研究型报告。",
        "",
        "## 问题/机会",
        "普通对话回复会压缩输出，无法稳定生成可导出的 Markdown artifact。",
        "",
        "## 核心洞察",
        "报告工作应该与即时聊天回复分离，由后台 worker 产出完整报告。",
        "",
        "## 方案",
        "先发送处理中状态，再让后台 Agent 输出 Markdown，最后由 BosonRelay 生成 artifact 事件。",
        "",
        "## 风险",
        "后台任务失败时要发送 error 事件，避免录音一直显示处理中。",
        "",
        "## 行动项",
        "实现 Hermes 和 OpenClaw 的 idea report worker，并保留其他录音类型的原有路径。",
        "",
        "报告还需要补充背景、约束、推理过程、落地步骤和验收标准，确保导出文件可直接阅读。",
    ])
    handler = AsyncMock(return_value=report)
    adapter.set_message_handler(handler)

    await adapter._handle_frame({
        "type": "message",
        "account_id": "acct_idea",
        "backend_id": "bk_test",
        "message_id": "msg_idea",
        "client_message_id": "cm_idea",
        "content": "请生成研究型灵感报告\n\n录音文本：\n导出的报告太浅，需要后台 Agent 产出完整报告。",
        "content_type": "text",
        "asr": {
            "intent": "recording",
            "recording_id": "recording_idea",
            "recording_type": "idea",
            "source": "phone",
            "agent_prompt": "请生成研究型灵感报告",
        },
    })

    adapter.handle_message.assert_not_awaited()
    await _wait_for(lambda: any(frame["type"] == "recording_event" and frame["kind"] == "artifact" for frame in adapter._ws.sent))
    handler.assert_awaited_once()
    assert "研究型灵感报告" in handler.await_args.args[0].text
    assert "导出的报告太浅" in handler.await_args.args[0].text

    events = [frame for frame in adapter._ws.sent if frame["type"] == "recording_event"]
    assert events[0]["kind"] == "status"
    assert events[0]["title"] == "研究型报告生成中"
    assert events[0]["status"] == "running"
    assert events[0]["data"]["report_type"] == "idea_research"
    assert events[0]["data"]["worker"] == "hermes"
    artifact = next(frame for frame in events if frame["kind"] == "artifact")
    assert artifact["title"] == "灵感研究报告"
    assert artifact["content"] == "idea-report-recording_idea.md"
    assert artifact["status"] == "completed"
    assert artifact["data"]["quality_pass"] is True
    assert artifact["data"]["artifact"]["filename"] == "idea-report-recording_idea.md"
    assert artifact["data"]["artifact"]["content"] == report
    reply = next(frame for frame in events if frame["kind"] == "agent_reply")
    assert reply["title"] == "研究型报告已完成"
    message = adapter._ws.sent[-1]
    assert message["type"] == "message"
    assert "研究型报告已完成" in message["content"]
    assert "## 核心洞察" not in message["content"]


@pytest.mark.asyncio
async def test_idea_recording_report_worker_failure_emits_error_without_dispatching_regular_message():
    adapter = _make_adapter()
    adapter.handle_message = AsyncMock()
    handler = AsyncMock(side_effect=RuntimeError("provider unavailable"))
    adapter.set_message_handler(handler)

    await adapter._handle_frame({
        "type": "message",
        "account_id": "acct_idea",
        "backend_id": "bk_test",
        "message_id": "msg_idea_error",
        "client_message_id": "cm_idea_error",
        "content": "请生成研究型灵感报告\n\n录音文本：\n导出的报告太浅。",
        "content_type": "text",
        "asr": {
            "intent": "recording",
            "recording_id": "recording_idea_error",
            "recording_type": "idea",
            "source": "phone",
            "agent_prompt": "请生成研究型灵感报告",
        },
    })

    adapter.handle_message.assert_not_awaited()
    await _wait_for(lambda: any(frame["type"] == "recording_event" and frame["kind"] == "error" for frame in adapter._ws.sent))
    error = next(frame for frame in adapter._ws.sent if frame["type"] == "recording_event" and frame["kind"] == "error")
    assert error["title"] == "研究型报告生成失败"
    assert error["status"] == "failed"
    assert "provider unavailable" in error["content"]
    assert error["data"]["report_type"] == "idea_research"
    assert error["data"]["worker"] == "hermes"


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
async def test_send_waits_for_router_ack_before_success():
    adapter = _make_adapter({"send_confirm_timeout": 1.0})

    send_task = asyncio.create_task(adapter.send("acct_1", "hi back"))
    sent = await _wait_for_last_message_frame(adapter)
    await asyncio.sleep(0)

    assert send_task.done() is False

    await adapter._handle_frame({
        "type": "message_ack",
        "message_id": sent["message_id"],
    })
    result = await asyncio.wait_for(send_task, timeout=0.2)

    assert result.success is True
    assert result.message_id == sent["message_id"]


@pytest.mark.asyncio
async def test_send_returns_failure_when_router_reports_not_paired_without_message_id():
    adapter = _make_adapter({"send_confirm_timeout": 1.0})

    send_task = asyncio.create_task(adapter.send("device_5B11F72B", "hi back"))
    sent = await _wait_for_last_message_frame(adapter)
    await asyncio.sleep(0)

    assert send_task.done() is False
    assert sent["account_id"] == "device_5B11F72B"

    await adapter._handle_frame({
        "type": "error",
        "code": "NOT_PAIRED",
        "message": "App not paired with this backend",
    })
    result = await asyncio.wait_for(send_task, timeout=0.2)

    assert result.success is False
    assert result.retryable is False
    assert result.message_id == sent["message_id"]
    assert "NOT_PAIRED" in result.error
    assert "App not paired" in result.error


@pytest.mark.asyncio
async def test_concurrent_sends_are_serialized_for_untagged_router_errors():
    adapter = _make_adapter({"send_confirm_timeout": 1.0})

    first_task = asyncio.create_task(adapter.send("acct_1", "first"))
    second_task = asyncio.create_task(adapter.send("device_5B11F72B", "second"))
    first_sent = await _wait_for_last_message_frame(adapter)
    await asyncio.sleep(0.05)

    assert [frame for frame in adapter._ws.sent if frame.get("type") == "message"] == [first_sent]

    await adapter._handle_frame({
        "type": "message_ack",
        "message_id": first_sent["message_id"],
    })
    first_result = await asyncio.wait_for(first_task, timeout=0.2)

    assert first_result.success is True

    await _wait_for(lambda: len([frame for frame in adapter._ws.sent if frame.get("type") == "message"]) == 2)
    second_sent = [frame for frame in adapter._ws.sent if frame.get("type") == "message"][-1]
    assert second_sent["account_id"] == "device_5B11F72B"

    await adapter._handle_frame({
        "type": "error",
        "code": "NOT_PAIRED",
        "message": "App not paired with this backend",
    })
    second_result = await asyncio.wait_for(second_task, timeout=0.2)

    assert second_result.success is False
    assert second_result.retryable is False
    assert second_result.message_id == second_sent["message_id"]
    assert "NOT_PAIRED" in second_result.error


@pytest.mark.asyncio
async def test_recording_reply_emits_events_and_strips_structured_blocks():
    adapter = _make_adapter()
    adapter.handle_message = AsyncMock()

    await adapter._handle_frame({
        "type": "message",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "message_id": "msg_recording",
        "client_message_id": "cm_recording",
        "content": "请整理会议\n\n录音文本：\n今天讨论了路线图",
        "content_type": "text",
        "asr": {
            "intent": "recording",
            "recording_id": "recording_1",
            "recording_type": "meeting",
            "source": "phone",
        },
    })

    reply = "\n".join([
        "会议纪要已经整理完成。",
        "```boson-recording-event",
        json.dumps({
            "kind": "artifact",
            "title": "会议纪要文件",
            "content": "meeting.md",
            "status": "completed",
            "data": {
                "artifact": {
                    "filename": "meeting.md",
                    "mime_type": "text/markdown",
                    "encoding": "utf8",
                    "content": "# 会议纪要\n\n今天讨论了路线图。",
                    "backend_path": "docs/meeting.md",
                }
            },
        }, ensure_ascii=False),
        "```",
    ])
    result = await adapter.send("acct_1", reply)

    assert result.success is True
    events = [frame for frame in adapter._ws.sent if frame["type"] == "recording_event"]
    assert events == [
        {
            "type": "recording_event",
            "account_id": "acct_1",
            "backend_id": "bk_test",
            "recording_id": "recording_1",
            "client_message_id": "cm_recording",
            "event_id": events[0]["event_id"],
            "kind": "artifact",
            "title": "会议纪要文件",
            "content": "meeting.md",
            "status": "completed",
            "timestamp": events[0]["timestamp"],
            "data": {
                "artifact": {
                    "filename": "meeting.md",
                    "mime_type": "text/markdown",
                    "encoding": "utf8",
                    "content": "# 会议纪要\n\n今天讨论了路线图。",
                    "backend_path": "docs/meeting.md",
                }
            },
        },
        {
            "type": "recording_event",
            "account_id": "acct_1",
            "backend_id": "bk_test",
            "recording_id": "recording_1",
            "client_message_id": "cm_recording",
            "event_id": events[1]["event_id"],
            "kind": "agent_reply",
            "title": "Agent 回复",
            "content": "会议纪要已经整理完成。",
            "status": "completed",
            "timestamp": events[1]["timestamp"],
        },
    ]
    message = adapter._ws.sent[-1]
    assert message["type"] == "message"
    assert message["content"] == "会议纪要已经整理完成。"
    assert "boson-recording-event" not in message["content"]


@pytest.mark.asyncio
async def test_recording_reply_parses_legacy_malformed_event_blocks():
    adapter = _make_adapter()
    adapter.handle_message = AsyncMock()

    await adapter._handle_frame({
        "type": "message",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "message_id": "msg_recording",
        "client_message_id": "cm_recording",
        "content": "请整理会议\n\n录音文本：\n今天讨论了索引架构",
        "content_type": "text",
        "asr": {
            "intent": "recording",
            "recording_id": "recording_1",
            "recording_type": "meeting",
            "source": "phone",
        },
    })

    reply = "\n".join([
        "# 会议纪要",
        "",
        "## 会议核心结论",
        "索引架构需要对 LLM 更友好。",
        "",
        "```boson-recording-event",
        "{\"kind\":\"subtask\",\"title\":\"调研 Loose Index / 轻量化索引技术方案\",\"content\":\"搜集轻量化索引方案、开源项目、技术论文，输出调研报告\",\"status\":\"pending\",\"data\":{\"owner\":\"agent\",\"next_action\":\"开始调研并补充文档\"}}",
        "{\"boson-recording-event\":{\"kind\":\"subtask\",\"title\":\"调研 LLM-Friendly 索引设计\",\"content\":\"了解业界如何在索引层面优化大模型检索效果\",\"status\":\"pending\",\"data\":{\"owner\":\"agent\"}}}",
        "{\"boson-recording-event\":{\"kind\":\"subtask\",\"title\":\"Lucene vs 新方案技术对比\",\"content\":\"输出技术对比报告\",\"status\":\"pending\",\"data\":{\"owner\":\"agent\"}}}",
        "{\"boson-recording-event\":{\"kind\":\"subtask\",\"title\":\"补充业务背景信息\",\"content\":\"需要用户确认：业务场景、数据规模、查询场景\",\"status\":\"pending\",\"data\":{\"owner\":\"user\",\"needs_user_input\":true}}}",
        "{\"boson-recording-event\":{\"kind\":\"artifact\",\"data\":{\"artifact\":{\"filename\":\"meeting.md\",\"mime_type\":\"text/markdown\",\"encoding\":\"utf8\",\"content\":\"# 会议纪要\\n\\n索引架构需要对 LLM 更友好。\"}}}}",
        "```",
    ])

    result = await adapter.send("acct_1", reply)

    assert result.success is True
    events = [frame for frame in adapter._ws.sent if frame["type"] == "recording_event"]
    subtask_titles = [frame["title"] for frame in events if frame["kind"] == "subtask"]
    assert subtask_titles == [
        "调研 Loose Index / 轻量化索引技术方案",
        "调研 LLM-Friendly 索引设计",
        "Lucene vs 新方案技术对比",
        "补充业务背景信息",
    ]
    assert events[0]["data"]["owner"] == "agent"
    user_task = next(frame for frame in events if frame["title"] == "补充业务背景信息")
    assert user_task["data"] == {"owner": "user", "needs_user_input": True}
    artifact = next(frame for frame in events if frame["kind"] == "artifact")
    assert artifact["title"] == "meeting.md"
    assert artifact["content"] == "meeting.md"
    assert artifact["data"]["artifact"]["filename"] == "meeting.md"
    message = adapter._ws.sent[-1]
    assert message["type"] == "message"
    assert "boson-recording-event" not in message["content"]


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
            "content_type": "text",
            "timestamp": "2026-05-01T00:00:02Z",
            "message_id": "history-1",
        }
    ]
    assert sent["has_more"] is True
    assert sent["error"] is None


@pytest.mark.asyncio
async def test_history_request_preserves_db_metadata_for_cursor_paging():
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
        {
            "role": "user",
            "content": "one",
            "timestamp": "2026-05-01T00:00:01.125000Z",
            "message_id": "db:1",
        },
        {
            "role": "assistant",
            "content": "two",
            "timestamp": "2026-05-01T00:00:02.250000Z",
            "message_id": "db:2",
        },
        {
            "role": "user",
            "content": "three",
            "timestamp": "2026-05-01T00:00:03.375000Z",
            "message_id": "db:3",
        },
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
        "before_timestamp": "2026-05-01T00:00:03.375000Z",
        "limit": 1,
    })

    sent = adapter._ws.sent[-1]
    assert sent["messages"] == [
        {
            "role": "assistant",
            "content": "two",
            "content_type": "text",
            "timestamp": "2026-05-01T00:00:02.250000Z",
            "message_id": "db:2",
        }
    ]
    assert sent["has_more"] is True


@pytest.mark.asyncio
async def test_history_request_uses_message_id_to_break_timestamp_ties():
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
        {
            "role": "user",
            "content": "one",
            "timestamp": "2026-05-01T00:00:01Z",
            "message_id": "db:1",
        },
        {
            "role": "assistant",
            "content": "two",
            "timestamp": "2026-05-01T00:00:02Z",
            "message_id": "db:2",
        },
        {
            "role": "user",
            "content": "three",
            "timestamp": "2026-05-01T00:00:03Z",
            "message_id": "db:3",
        },
        {
            "role": "assistant",
            "content": "four",
            "timestamp": "2026-05-01T00:00:03Z",
            "message_id": "db:4",
        },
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
        "before_message_id": "db:4",
        "limit": 2,
    })

    sent = adapter._ws.sent[-1]
    assert sent["messages"] == [
        {
            "role": "assistant",
            "content": "two",
            "content_type": "text",
            "timestamp": "2026-05-01T00:00:02Z",
            "message_id": "db:2",
        },
        {
            "role": "user",
            "content": "three",
            "content_type": "text",
            "timestamp": "2026-05-01T00:00:03Z",
            "message_id": "db:3",
        },
    ]
    assert sent["has_more"] is True


@pytest.mark.asyncio
async def test_history_request_attaches_execution_trace_to_assistant_reply():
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
        {"role": "user", "content": "check disk", "timestamp": "2026-05-01T00:00:01Z"},
        {
            "role": "assistant",
            "content": "",
            "reasoning": "Need to inspect disk usage.",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "shell", "arguments": "{\"cmd\":\"df -h\"}"},
                }
            ],
            "timestamp": "2026-05-01T00:00:02Z",
        },
        {
            "role": "tool",
            "tool_call_id": "call_1",
            "content": "{\"output\":\"/dev/disk3s1 90%\"}",
            "timestamp": "2026-05-01T00:00:03Z",
        },
        {
            "role": "assistant",
            "content": "系统盘使用率 90%。",
            "reasoning": "Summarize the disk finding.",
            "timestamp": "2026-05-01T00:00:04Z",
        },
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
        "limit": 10,
    })

    sent = adapter._ws.sent[-1]
    assert [message["content"] for message in sent["messages"]] == [
        "check disk",
        "系统盘使用率 90%。",
    ]
    assistant = sent["messages"][1]
    assert assistant["content_type"] == "text"
    assert [item["kind"] for item in assistant["trace"]] == [
        "reasoning",
        "tool_call",
        "tool_result",
        "reasoning",
    ]
    assert assistant["trace"][1]["title"] == "Tool call: shell"
    assert "df -h" in assistant["trace"][1]["content"]
    assert "/dev/disk3s1" in assistant["trace"][2]["content"]


@pytest.mark.asyncio
async def test_task_list_request_maps_cron_jobs_to_agent_tasks():
    adapter = _make_adapter()
    job = {
        "id": "c560d21532b9",
        "name": "美股早报（纳斯达克+标普+涨幅榜）",
        "prompt": "summarize market",
        "schedule": {"kind": "cron", "expr": "0 8 * * *", "display": "0 8 * * *"},
        "schedule_display": "0 8 * * *",
        "enabled": True,
        "state": "scheduled",
        "next_run_at": "2026-05-26T08:00:00+08:00",
        "last_run_at": "2026-05-25T08:25:33.813127+08:00",
        "last_status": "ok",
        "last_error": None,
        "created_at": "2026-05-09T08:43:50+08:00",
    }

    with patch("gateway.platforms.bosonrelay._CRON_AVAILABLE", True), patch(
        "gateway.platforms.bosonrelay._cron_list_jobs",
        return_value=[job],
    ) as list_jobs:
        await adapter._handle_frame({
            "type": "task_list_request",
            "request_id": "tasks-1",
            "account_id": "acct_1",
            "backend_id": "bk_test",
            "include_disabled": True,
        })

    list_jobs.assert_called_once_with(include_disabled=True)
    assert adapter._ws.sent[-1] == {
        "type": "task_list_response",
        "request_id": "tasks-1",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "tasks": [
            {
                "task_id": "c560d21532b9",
                "backend_id": "bk_test",
                "title": "美股早报（纳斯达克+标普+涨幅榜）",
                "prompt": "summarize market",
                "schedule": "0 8 * * *",
                "schedule_display": "0 8 * * *",
                "enabled": True,
                "state": "scheduled",
                "next_run_at": "2026-05-26T08:00:00+08:00",
                "last_run_at": "2026-05-25T08:25:33.813127+08:00",
                "last_status": "ok",
                "last_error": None,
                "source": "hermes",
                "updated_at": "2026-05-09T08:43:50+08:00",
            }
        ],
        "error": None,
    }


@pytest.mark.asyncio
async def test_task_create_without_schedule_dispatches_confirmation_message():
    adapter = _make_adapter()
    adapter.handle_message = AsyncMock()

    await adapter._handle_frame({
        "type": "task_create_request",
        "request_id": "create-1",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "title": "早报",
        "prompt": "每天总结市场",
    })

    sent = adapter._ws.sent[-1]
    assert sent["type"] == "task_create_response"
    assert sent["request_id"] == "create-1"
    assert sent["accepted"] is True
    assert sent["requires_agent_confirmation"] is True
    assert sent["error"] is None
    adapter.handle_message.assert_awaited_once()
    event = adapter.handle_message.await_args.args[0]
    assert "早报" in event.text
    assert "执行频率" in event.text


@pytest.mark.asyncio
async def test_task_update_and_delete_call_cron_management_functions():
    adapter = _make_adapter()
    updated_job = {
        "id": "8208a0430b2d",
        "name": "杭州早安天气",
        "prompt": "weather",
        "schedule": {"kind": "cron", "expr": "55 7 * * *", "display": "55 7 * * *"},
        "enabled": False,
        "state": "paused",
        "created_at": "2026-05-24T08:07:40+08:00",
    }

    with patch("gateway.platforms.bosonrelay._CRON_AVAILABLE", True), patch(
        "gateway.platforms.bosonrelay._cron_update_job",
        return_value=updated_job,
    ) as update_job, patch(
        "gateway.platforms.bosonrelay._cron_pause_job",
        return_value=updated_job,
    ) as pause_job:
        await adapter._handle_frame({
            "type": "task_update_request",
            "request_id": "update-1",
            "account_id": "acct_1",
            "backend_id": "bk_test",
            "task_id": "8208a0430b2d",
            "title": "杭州早安天气",
            "prompt": "weather",
            "schedule": "55 7 * * *",
            "enabled": False,
        })

    update_job.assert_called_once_with(
        "8208a0430b2d",
        {"name": "杭州早安天气", "prompt": "weather", "schedule": "55 7 * * *"},
    )
    pause_job.assert_called_once_with("8208a0430b2d")
    update_response = adapter._ws.sent[-1]
    assert update_response["type"] == "task_update_response"
    assert update_response["task"]["task_id"] == "8208a0430b2d"
    assert update_response["task"]["enabled"] is False
    assert update_response["accepted"] is True
    assert update_response["error"] is None

    with patch("gateway.platforms.bosonrelay._CRON_AVAILABLE", True), patch(
        "gateway.platforms.bosonrelay._cron_remove_job",
        return_value=True,
    ) as remove_job:
        await adapter._handle_frame({
            "type": "task_delete_request",
            "request_id": "delete-1",
            "account_id": "acct_1",
            "backend_id": "bk_test",
            "task_id": "8208a0430b2d",
        })

    remove_job.assert_called_once_with("8208a0430b2d")
    assert adapter._ws.sent[-1] == {
        "type": "task_delete_response",
        "request_id": "delete-1",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "task_id": "8208a0430b2d",
        "deleted": True,
        "accepted": True,
        "error": None,
    }


@pytest.mark.asyncio
async def test_approval_history_request_returns_empty_supported_response():
    adapter = _make_adapter()

    await adapter._handle_frame({
        "type": "approval_history_request",
        "request_id": "approvals-1",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "limit": 20,
    })

    assert adapter._ws.sent[-1] == {
        "type": "approval_history_response",
        "request_id": "approvals-1",
        "account_id": "acct_1",
        "backend_id": "bk_test",
        "approvals": [],
        "error": None,
    }


def test_register_frame_uses_router_v2_backend_register(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "gateway.platforms.bosonrelay._state_path",
        lambda: tmp_path / STATE_FILE_NAME,
    )
    adapter = _make_adapter({"backend_id": "bk_configured", "resume_id": "resume_1"})
    adapter._backend_id = "bk_configured"
    adapter._token = "tok"
    adapter._resume_id = "resume_1"

    frame = adapter._register_frame()

    assert {
        key: frame[key]
        for key in ("type", "backend_id", "backend_label", "backend_token", "resume_id")
    } == {
        "type": "backend_register",
        "backend_id": "bk_configured",
        "backend_label": "Test Relay",
        "backend_token": "tok",
        "resume_id": "resume_1",
    }
    _load_ed25519_public_key(frame["publicKey"])
    assert adapter._register_frame()["publicKey"] == frame["publicKey"]


@pytest.mark.asyncio
async def test_challenge_frame_sends_signed_nonce_response(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "gateway.platforms.bosonrelay._state_path",
        lambda: tmp_path / STATE_FILE_NAME,
    )
    adapter = _make_adapter({"backend_id": "bk_configured", "resume_id": "resume_1"})
    adapter._backend_id = "bk_configured"
    public_key = _load_ed25519_public_key(adapter._register_frame()["publicKey"])
    nonce_bytes = b"router-issued-nonce"
    nonce = base64.b64encode(nonce_bytes).decode("ascii")

    await adapter._handle_frame({"type": "challenge", "nonce": nonce, "ts": 123})

    response = adapter._ws.sent[-1]
    assert response["type"] == "challenge_response"
    assert response["nonce"] == nonce
    public_key.verify(base64.b64decode(response["signature"]), nonce_bytes)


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
