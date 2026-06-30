"""BosonRelay gateway platform adapter.

BosonRelay connects Hermes to the public Boson Router WebSocket used by the
OpenClaw Remote app. Router V2 supports account-scoped text DMs only.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import mimetypes
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlencode, urlsplit, urlunsplit

try:
    import aiohttp
except ImportError:  # pragma: no cover - exercised by requirement checks
    aiohttp = None  # type: ignore[assignment]

try:
    import qrcode
except ImportError:  # pragma: no cover - optional QR rendering
    qrcode = None  # type: ignore[assignment]

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

try:
    from cron.jobs import (
        create_job as _cron_create_job,
        list_jobs as _cron_list_jobs,
        pause_job as _cron_pause_job,
        remove_job as _cron_remove_job,
        resume_job as _cron_resume_job,
        update_job as _cron_update_job,
    )
    _CRON_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised when cron module is absent
    _CRON_AVAILABLE = False

    def _cron_create_job(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("Cron module not available")

    def _cron_list_jobs(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
        raise RuntimeError("Cron module not available")

    def _cron_pause_job(*_args: Any, **_kwargs: Any) -> Optional[dict[str, Any]]:
        raise RuntimeError("Cron module not available")

    def _cron_remove_job(*_args: Any, **_kwargs: Any) -> bool:
        raise RuntimeError("Cron module not available")

    def _cron_resume_job(*_args: Any, **_kwargs: Any) -> Optional[dict[str, Any]]:
        raise RuntimeError("Cron module not available")

    def _cron_update_job(*_args: Any, **_kwargs: Any) -> Optional[dict[str, Any]]:
        raise RuntimeError("Cron module not available")

from gateway.config import Platform, PlatformConfig
from gateway.session import build_session_key
from gateway.platforms.base import (
    BasePlatformAdapter,
    MessageEvent,
    MessageType,
    SendResult,
    proxy_kwargs_for_aiohttp,
    resolve_proxy_url,
)
from hermes_constants import get_hermes_home
from utils import is_truthy_value

logger = logging.getLogger(__name__)


BOSONRELAY_AVAILABLE = aiohttp is not None
DEFAULT_GATEWAY_URL = "wss://boson-tech.top/ws"
DEFAULT_LABEL = "Hermes BosonRelay"
DEFAULT_HEARTBEAT_INTERVAL = 30.0
DEFAULT_RECONNECT_INTERVAL = 5.0
DEFAULT_SEND_CONFIRM_TIMEOUT = 3.0
DEFAULT_HISTORY_LIMIT = 30
MAX_HISTORY_LIMIT = 100
STATE_FILE_NAME = "bosonrelay_state.json"
STATE_PRIVATE_KEY_NAME = "ed25519_private_key_pem"
UNSUPPORTED_MEDIA_TEXT = (
    "BosonRelay for Hermes currently supports text messages only. "
    "Audio, images, files, and other media are not supported yet."
)
NON_RETRYABLE_SEND_ERROR_CODES = frozenset({
    "AUTH_FAILED",
    "CLIENT_NOT_REGISTERED",
    "FORBIDDEN",
    "INVALID_CLIENT_TYPE",
    "INVALID_FRAME",
    "NOT_PAIRED",
    "UNAUTHORIZED",
})


def _preview_text(value: str, limit: int = 120) -> str:
    first_line = next((line.strip() for line in value.splitlines() if line.strip()), "")
    if not first_line:
        first_line = "打开 Boson Relay 查看详情"
    if len(first_line) <= limit:
        return first_line
    return first_line[: max(0, limit - 3)] + "..."


def _notification_from_metadata(metadata: Optional[dict[str, Any]], content: str) -> Optional[dict[str, str]]:
    if not metadata:
        return None
    raw = metadata.get("notification")
    if not isinstance(raw, dict):
        return None
    title = str(raw.get("title") or "Boson Relay 新消息").strip()
    body = str(raw.get("body") or _preview_text(content)).strip()
    source = str(raw.get("source") or "message").strip()
    if not title or not body:
        return None
    notification = {
        "title": title,
        "body": _preview_text(body),
        "source": source or "message",
    }
    deep_link = str(raw.get("deep_link") or "").strip()
    if deep_link:
        notification["deep_link"] = deep_link
    return notification


def check_bosonrelay_requirements() -> bool:
    """Return True when the adapter's runtime dependencies are available."""
    return BOSONRELAY_AVAILABLE


def _coerce_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off"):
            return False
        return default
    return is_truthy_value(value, default=default)


def _coerce_float(value: Any, default: float) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _state_path() -> Any:
    return get_hermes_home() / STATE_FILE_NAME


def _load_state() -> dict[str, Any]:
    try:
        path = _state_path()
        if not path.exists():
            return {}
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except Exception:
        logger.debug("[BosonRelay] Failed to read state file", exc_info=True)
        return {}


def _save_state(state: dict[str, Any]) -> None:
    try:
        path = _state_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        path.chmod(0o600)
    except Exception:
        logger.debug("[BosonRelay] Failed to write state file", exc_info=True)


def _load_or_create_private_key() -> ed25519.Ed25519PrivateKey:
    state = _load_state()
    persisted = str(state.get(STATE_PRIVATE_KEY_NAME) or "").strip()
    if persisted:
        try:
            loaded = serialization.load_pem_private_key(
                persisted.encode("utf-8"),
                password=None,
            )
            if isinstance(loaded, ed25519.Ed25519PrivateKey):
                return loaded
            logger.warning("[BosonRelay] Ignoring non-Ed25519 persisted identity key")
        except Exception:
            logger.warning("[BosonRelay] Failed to load persisted identity key", exc_info=True)

    private_key = ed25519.Ed25519PrivateKey.generate()
    state[STATE_PRIVATE_KEY_NAME] = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    _save_state(state)
    return private_key


def _public_key_b64(private_key: ed25519.Ed25519PrivateKey) -> str:
    public_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(public_der).decode("ascii")


def _resolve_resume_id(configured_resume_id: Any) -> str:
    configured = str(configured_resume_id or "").strip()
    if configured:
        return configured
    state = _load_state()
    persisted = str(state.get("resume_id") or "").strip()
    if persisted:
        return persisted
    generated = f"hermes:bosonrelay:{secrets.token_hex(8)}"
    state["resume_id"] = generated
    _save_state(state)
    return generated


def _persist_resume_id(resume_id: str) -> None:
    resume_id = resume_id.strip()
    if not resume_id:
        return
    state = _load_state()
    if state.get("resume_id") == resume_id:
        return
    state["resume_id"] = resume_id
    _save_state(state)


def _resolve_backend_id(configured_backend_id: Any) -> str:
    configured = str(configured_backend_id or "").strip()
    if configured:
        return configured
    state = _load_state()
    persisted = str(state.get("backend_id") or "").strip()
    if persisted:
        return persisted
    generated = f"hermes-bosonrelay-{secrets.token_hex(4)}"
    state["backend_id"] = generated
    _save_state(state)
    return generated


def _persist_backend_id(backend_id: str) -> None:
    backend_id = backend_id.strip()
    if not backend_id:
        return
    state = _load_state()
    if state.get("backend_id") == backend_id:
        return
    state["backend_id"] = backend_id
    _save_state(state)


def _normalize_gateway_url(value: str) -> str:
    raw = (value or DEFAULT_GATEWAY_URL).strip()
    if not raw:
        raw = DEFAULT_GATEWAY_URL
    if "://" not in raw:
        raw = f"wss://{raw}"

    parts = urlsplit(raw)
    scheme = parts.scheme
    if scheme == "http":
        scheme = "ws"
    elif scheme == "https":
        scheme = "wss"

    path = parts.path or ""
    if path in ("", "/"):
        path = "/ws"

    return urlunsplit((scheme, parts.netloc, path, parts.query, parts.fragment))


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: Any) -> float:
    if not value:
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return 0.0
    try:
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return 0.0


def _history_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        parts: list[str] = []
        for part in value:
            if isinstance(part, dict):
                text = part.get("text") or part.get("content") or ""
                if text:
                    parts.append(str(text))
            elif part:
                parts.append(str(part))
        return "\n".join(parts)
    if isinstance(value, (dict, tuple)):
        return json.dumps(value, ensure_ascii=False, indent=2)
    return str(value)


def _pretty_json(value: Any) -> str:
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return ""
        try:
            return json.dumps(json.loads(stripped), ensure_ascii=False, indent=2)
        except (TypeError, ValueError, json.JSONDecodeError):
            return stripped
    return json.dumps(value, ensure_ascii=False, indent=2)


@dataclass(frozen=True)
class RecordingCorrelation:
    recording_id: Optional[str]
    client_message_id: Optional[str]
    recording_type: Optional[str]


@dataclass(frozen=True)
class RecordingReplyParseResult:
    display_text: str
    events: list[dict[str, Any]]


@dataclass(frozen=True)
class IdeaResearchReportQuality:
    passed: bool
    missing_sections: list[str]
    char_count: int


_RECORDING_EVENT_BLOCK_RE = re.compile(
    r"```boson-recording-event\s*([\s\S]*?)```",
    re.MULTILINE,
)


def _recording_correlation_from_frame(frame: dict[str, Any]) -> Optional[RecordingCorrelation]:
    asr = frame.get("asr")
    if not isinstance(asr, dict) or asr.get("intent") != "recording":
        return None
    return RecordingCorrelation(
        recording_id=str(asr.get("recording_id") or "").strip() or None,
        client_message_id=str(frame.get("client_message_id") or "").strip() or None,
        recording_type=str(asr.get("recording_type") or "").strip() or None,
    )


def _normalize_recording_event(value: Any) -> Optional[dict[str, Any]]:
    if not isinstance(value, dict):
        return None
    data = value.get("data")
    artifact = data.get("artifact") if isinstance(data, dict) else None
    artifact_filename = ""
    if isinstance(artifact, dict):
        artifact_filename = str(artifact.get("filename") or "").strip()
    title = str(value.get("title") or artifact_filename or "").strip()
    content = str(value.get("content") or artifact_filename or "").strip()
    if not title and not content and not artifact:
        return None
    kind = str(value.get("kind") or ("artifact" if artifact else "subtask")).strip() or "subtask"
    event: dict[str, Any] = {
        "kind": kind,
        "title": title or "录音子任务",
        "content": content,
    }
    status = str(value.get("status") or "").strip()
    if status:
        event["status"] = status
    if isinstance(data, dict):
        event["data"] = data
    return event


def _recording_event_values_from_parsed(value: Any) -> list[Any]:
    if isinstance(value, list):
        values: list[Any] = []
        for item in value:
            values.extend(_recording_event_values_from_parsed(item))
        return values
    if isinstance(value, dict) and "boson-recording-event" in value:
        return _recording_event_values_from_parsed(value["boson-recording-event"])
    return [value]


def _parse_recording_event_block_body(raw_body: str) -> list[Any]:
    body = raw_body.strip()
    if not body:
        return []
    try:
        return _recording_event_values_from_parsed(json.loads(body))
    except (TypeError, ValueError, json.JSONDecodeError):
        values: list[Any] = []
        for line in body.splitlines():
            candidate = line.strip()
            if not candidate:
                continue
            try:
                values.extend(_recording_event_values_from_parsed(json.loads(candidate)))
            except (TypeError, ValueError, json.JSONDecodeError):
                return []
        return values


def _extract_recording_events_from_reply(text: str) -> RecordingReplyParseResult:
    events: list[dict[str, Any]] = []

    def replace_block(match: re.Match[str]) -> str:
        values = _parse_recording_event_block_body(match.group(1))
        if not values:
            return match.group(0)
        for value in values:
            event = _normalize_recording_event(value)
            if event:
                events.append(event)
        return ""

    display_text = _RECORDING_EVENT_BLOCK_RE.sub(replace_block, text).strip()
    return RecordingReplyParseResult(display_text=display_text, events=events)


def _is_idea_recording(correlation: Optional[RecordingCorrelation]) -> bool:
    return correlation is not None and correlation.recording_type == "idea"


def _recording_transcript_from_content(content: str) -> str:
    marker = "录音文本："
    if marker in content:
        return content.split(marker, 1)[1].strip()
    return content.strip()


def _parse_json_object(text: str) -> Optional[dict[str, Any]]:
    candidate = text.strip()
    candidate = re.sub(r"^```(?:json)?\s*", "", candidate, flags=re.IGNORECASE)
    candidate = re.sub(r"\s*```$", "", candidate).strip()
    try:
        value = json.loads(candidate)
        return value if isinstance(value, dict) else None
    except (TypeError, ValueError, json.JSONDecodeError):
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            value = json.loads(candidate[start:end + 1])
            return value if isinstance(value, dict) else None
        except (TypeError, ValueError, json.JSONDecodeError):
            return None


def _normalize_recording_plan(value: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if not value or not isinstance(value.get("title"), str):
        return None
    raw_tasks = value.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        return None
    tasks: list[dict[str, Any]] = []
    for raw in raw_tasks:
        if not isinstance(raw, dict):
            return None
        if not all(isinstance(raw.get(key), str) and raw.get(key) for key in ("task_id", "title", "prompt")):
            return None
        dependencies = raw.get("depends_on")
        criteria = raw.get("completion_criteria")
        risk = raw.get("risk")
        replay_safety = raw.get("replay_safety")
        if (
            not isinstance(dependencies, list)
            or not all(isinstance(item, str) for item in dependencies)
            or not isinstance(criteria, list)
            or not all(isinstance(item, str) for item in criteria)
            or risk not in ("normal", "approval_required")
            or replay_safety not in ("safe", "idempotent", "non_idempotent")
        ):
            return None
        task = {
            "task_id": raw["task_id"],
            "title": raw["title"],
            "prompt": raw["prompt"],
            "depends_on": dependencies,
            "completion_criteria": criteria,
            "risk": risk,
            "replay_safety": replay_safety,
        }
        if isinstance(raw.get("risk_reason"), str):
            task["risk_reason"] = raw["risk_reason"]
        task["criticality"] = (
            raw.get("criticality")
            if raw.get("criticality") in ("critical", "supporting", "optional")
            else "supporting"
        )
        task["dependency_policy"] = (
            raw.get("dependency_policy")
            if raw.get("dependency_policy") in ("requires_success", "requires_terminal")
            else "requires_terminal"
        )
        task["failure_policy"] = (
            raw.get("failure_policy")
            if raw.get("failure_policy") in ("retry", "degrade", "pause")
            else "degrade"
        )
        if isinstance(raw.get("executor_hint"), str):
            task["executor_hint"] = raw["executor_hint"]
        if isinstance(raw.get("model_hint"), str):
            task["model_hint"] = raw["model_hint"]
        if isinstance(raw.get("source_constraints"), list):
            task["source_constraints"] = [
                item for item in raw["source_constraints"]
                if isinstance(item, str)
            ]
        tasks.append(task)
    return {"title": value["title"], "tasks": tasks[:8]}


def _build_recording_planner_prompt(frame: dict[str, Any], transcript: str) -> str:
    asr = frame.get("asr") if isinstance(frame.get("asr"), dict) else {}
    parts = [
        "你是会议录音执行规划 Agent。只输出一个合法 JSON 对象，不要 Markdown、解释或事件块。",
        "把录音中 Agent 可以完成的工作拆成最多 8 项 DAG，关键路径最多 4 层。研究、整理、文件生成和常规操作应自动执行。",
        "付费、删除或覆盖、权限和安全变更、不可逆外部操作必须 risk=approval_required；其他任务 risk=normal。",
        "replay_safety 只能是 safe、idempotent、non_idempotent。",
        '输出格式：{"title":"工作流标题","tasks":[{"task_id":"稳定短ID","title":"标题","prompt":"完整执行指令","depends_on":[],"completion_criteria":["可检查完成标准"],"risk":"normal","risk_reason":"可选","replay_safety":"safe","criticality":"supporting","dependency_policy":"requires_terminal","failure_policy":"degrade","executor_hint":"可选执行器","model_hint":"可选模型","source_constraints":["official","primary"]}]}',
    ]
    if str(asr.get("agent_prompt") or "").strip():
        parts.append(f'用户要求：{str(asr["agent_prompt"]).strip()}')
    parts.append(f"录音文本：\n{transcript}")
    return "\n\n".join(parts)


def _build_recording_task_prompt(frame: dict[str, Any]) -> str:
    task = frame.get("task") if isinstance(frame.get("task"), dict) else {}
    if task.get("system_kind") == "summary":
        workflow = (
            frame.get("workflow_context")
            if isinstance(frame.get("workflow_context"), dict)
            else {}
        )
        workflow_tasks = (
            workflow.get("tasks")
            if isinstance(workflow.get("tasks"), list)
            else []
        )
        results = [
            {
                "task_id": item.get("task_id"),
                "title": item.get("title"),
                "status": item.get("status"),
                "attempts": item.get("attempt"),
                "result_summary": item.get("result_summary"),
                "error": item.get("last_error"),
                "evidence": item.get("evidence") or [],
                "artifacts": item.get("artifacts") or [],
            }
            for item in workflow_tasks
            if isinstance(item, dict) and item.get("system_kind") != "summary"
        ]
        return "\n\n".join([
            "你是 Boson 录音工作流的最终汇总 Agent。不得执行新的外部操作，也不得调用 delegate_task 或递归委派。",
            f'工作流：{workflow.get("title") or task.get("title") or "录音执行工作流"}',
            "权威任务快照：\n" + json.dumps(results, ensure_ascii=False),
            "生成最终摘要、产物清单、失败或阻塞项，以及仍需人工处理的事项。",
            '完成后只输出 JSON：{"summary":"完整最终汇总","evidence":[{"type":"workflow_summary","description":"已基于 Router 权威任务快照完成汇总"}],"artifacts":[]}',
        ])
    criteria = task.get("completion_criteria") if isinstance(task.get("completion_criteria"), list) else []
    parts = [
        "你是 Boson 录音工作流的隔离执行 Agent。只执行这一项任务，不得调用 delegate_task 或递归委派。",
        f'任务：{task.get("title") or task.get("task_id") or "未命名任务"}',
        str(task.get("prompt") or ""),
    ]
    if str(task.get("executor_hint") or "").strip():
        parts.append(f'执行器偏好：{str(task["executor_hint"]).strip()}')
    if str(task.get("model_hint") or "").strip():
        parts.append(f'模型偏好：{str(task["model_hint"]).strip()}')
    sources = task.get("source_constraints")
    if isinstance(sources, list) and sources:
        parts.append("来源约束：" + "、".join(
            str(item) for item in sources if str(item).strip()
        ))
    parts.extend([
        "完成标准：\n" + "\n".join(f"- {item}" for item in criteria),
        '完成后只输出 JSON：{"summary":"结果摘要","evidence":[{"type":"file|command|test|external_source","description":"说明","path":"文件路径","sha256":"文件哈希","exit_code":0,"passed":true,"url":"来源URL","content_sha256":"内容哈希"}],"artifacts":[{"filename":"文件名","mime_type":"类型","backend_path":"Agent侧路径","sha256":"哈希","size_bytes":123,"retrieval_ref":"可选"}]}',
        "成功尽量包含可检查 evidence。外部来源必须提供 URL；运行时会追加可信凭据。无法验证时保留正文并明确不确定性，不要伪造 receipt。",
    ])
    return "\n\n".join(parts)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_recording_artifact_segment(value: str, fallback: str) -> str:
    segment = re.sub(r"[^a-zA-Z0-9._-]+", "-", value).strip(".-")
    return segment or fallback


def _recording_artifact_dir(workflow_id: Optional[str], task_id: Optional[str]) -> Path:
    workflow_segment = _safe_recording_artifact_segment(str(workflow_id or "workflow"), "workflow")
    task_segment = _safe_recording_artifact_segment(str(task_id or "task"), "task")
    return get_hermes_home() / "recording-artifacts" / workflow_segment / task_segment


def _runtime_output_evidence(raw_output: str, description: str, *, passed: bool) -> dict[str, Any]:
    return {
        "type": "test",
        "description": description,
        "passed": passed,
        "stdout_sha256": _sha256_bytes(raw_output.encode("utf-8", errors="replace")),
    }


def _materialize_recording_artifact(
    artifact: dict[str, Any],
    *,
    workflow_id: Optional[str],
    task_id: Optional[str],
) -> tuple[Optional[dict[str, Any]], Optional[dict[str, Any]], Optional[str]]:
    filename = artifact.get("filename")
    if not isinstance(filename, str) or not filename.strip():
        return None, None, "Discarded artifact without filename"
    safe_filename = Path(filename.strip()).name
    if not safe_filename or safe_filename in (".", ".."):
        return None, None, f"Discarded invalid artifact {filename}"

    normalized = dict(artifact)
    content = artifact.get("content")
    if isinstance(content, str):
        data = content.encode("utf-8")
        artifact_dir = _recording_artifact_dir(workflow_id, task_id)
        artifact_dir.mkdir(parents=True, exist_ok=True)
        artifact_path = artifact_dir / safe_filename
        artifact_path.write_bytes(data)
        mime_type = (
            artifact.get("mime_type")
            if isinstance(artifact.get("mime_type"), str)
            else mimetypes.guess_type(safe_filename)[0]
            or "application/octet-stream"
        )
        sha256 = _sha256_bytes(data)
        normalized.update({
            "filename": safe_filename,
            "mime_type": mime_type,
            "backend_path": str(artifact_path),
            "sha256": sha256,
            "size_bytes": len(data),
        })
        normalized.pop("content", None)
        evidence = {
            "type": "file",
            "description": f"Materialized artifact {safe_filename}",
            "path": str(artifact_path),
            "sha256": sha256,
            "size_bytes": len(data),
        }
        return normalized, evidence, "Added runtime evidence for materialized artifact"

    if (
        isinstance(normalized.get("sha256"), str)
        and (
            isinstance(normalized.get("backend_path"), str)
            or isinstance(normalized.get("retrieval_ref"), str)
            or isinstance(normalized.get("download_url"), str)
        )
    ):
        if not isinstance(normalized.get("mime_type"), str):
            normalized["mime_type"] = mimetypes.guess_type(safe_filename)[0] or "application/octet-stream"
        return normalized, None, None
    return None, None, f"Discarded invalid artifact {safe_filename}"


def _normalize_recording_task_output(
    value: Optional[dict[str, Any]],
    *,
    allow_workflow_summary: bool = False,
    workflow_id: Optional[str] = None,
    task_id: Optional[str] = None,
    raw_output: Optional[str] = None,
) -> Optional[dict[str, Any]]:
    if not value or not isinstance(value.get("summary"), str):
        return None
    summary = value["summary"].strip()
    if not summary:
        return None
    evidence = value.get("evidence")
    if not isinstance(evidence, list):
        return None
    warnings: list[str] = []
    valid_evidence: list[dict[str, Any]] = []
    degrading_evidence_problem = False
    for item in evidence:
        if not isinstance(item, dict):
            warnings.append("Discarded non-object evidence")
            degrading_evidence_problem = True
            continue
        if not isinstance(item.get("type"), str) or not isinstance(item.get("description"), str):
            warnings.append("Discarded evidence without type and description")
            degrading_evidence_problem = True
            continue
        evidence_type = item["type"]
        if evidence_type == "file":
            if isinstance(item.get("path"), str) and isinstance(item.get("sha256"), str):
                valid_evidence.append(item)
            else:
                warnings.append("Discarded invalid file evidence")
                degrading_evidence_problem = True
            continue
        if evidence_type == "command":
            if isinstance(item.get("exit_code"), int) and item["exit_code"] == 0:
                valid_evidence.append(item)
            else:
                warnings.append("Discarded invalid command evidence")
                degrading_evidence_problem = True
            continue
        if evidence_type == "test":
            if item.get("passed") is True:
                valid_evidence.append(item)
            else:
                warnings.append("Discarded invalid test evidence")
                degrading_evidence_problem = True
            continue
        if evidence_type in ("external_receipt", "external_source"):
            data = item.get("data") if isinstance(item.get("data"), dict) else {}
            url = item.get("url") if isinstance(item.get("url"), str) else data.get("url")
            if not isinstance(url, str):
                warnings.append(f"Discarded {evidence_type} evidence without URL")
                degrading_evidence_problem = True
                continue
            model_claimed_receipt = (
                isinstance(item.get("tool_receipt_id"), str)
                or isinstance(item.get("receipt_id"), str)
            )
            content_sha = (
                item.get("content_sha256")
                if isinstance(item.get("content_sha256"), str)
                else item.get("sha256")
                if isinstance(item.get("sha256"), str)
                else data.get("sha256")
                if isinstance(data.get("sha256"), str)
                else None
            )
            valid_evidence.append({
                "type": "external_source",
                "description": item["description"],
                "url": url,
                "content_sha256": content_sha,
                "verified": False,
            })
            warnings.append(
                f"Discarded model-authored receipt for {evidence_type}"
                if model_claimed_receipt
                else f"Evidence {evidence_type} is not runtime-attested"
            )
            continue
        if allow_workflow_summary and evidence_type == "workflow_summary":
            valid_evidence.append(item)
            continue
        warnings.append(f"Discarded unsupported evidence type {evidence_type}")
        degrading_evidence_problem = True
    artifacts = value.get("artifacts")
    valid_artifacts: list[dict[str, Any]] = []
    runtime_evidence_added = False
    if isinstance(artifacts, list):
        for item in artifacts:
            if not isinstance(item, dict):
                warnings.append("Discarded non-object artifact")
                degrading_evidence_problem = True
                continue
            normalized_artifact, artifact_evidence, artifact_warning = _materialize_recording_artifact(
                item,
                workflow_id=workflow_id,
                task_id=task_id,
            )
            if artifact_warning:
                warnings.append(artifact_warning)
                degrading_evidence_problem = True
            if normalized_artifact:
                valid_artifacts.append(normalized_artifact)
            if artifact_evidence:
                valid_evidence.append(artifact_evidence)
                runtime_evidence_added = True
    if not valid_evidence:
        valid_evidence.append(_runtime_output_evidence(
            raw_output if raw_output is not None else summary,
            "BosonRelay parsed isolated Agent final_response",
            passed=True,
        ))
        runtime_evidence_added = True
        warnings.append("Added runtime evidence because task output did not include verifiable evidence")
    return {
        "summary": summary,
        "evidence": valid_evidence,
        "artifacts": valid_artifacts,
        "status": "degraded" if degrading_evidence_problem or runtime_evidence_added else "succeeded",
        "warnings": warnings,
    }


def _build_idea_research_report_prompt(
    *,
    transcript: str,
    agent_prompt: str = "",
    recording_id: Optional[str] = None,
    source: str = "",
) -> str:
    parts = [
        "你是一个后台 Agent，正在为 BosonRelay 的“灵感记录”生成研究型灵感报告。",
        "任务目标：基于录音转写，输出一份完整、高质量、可直接导出的 Markdown 研究报告。",
        "只输出 Markdown 报告正文；不要输出 boson-recording-event 事件块，不要解释协议，不要输出聊天式寒暄。",
        "",
        "报告必须使用以下结构：",
        "# 灵感研究报告",
        "## 摘要",
        "## 问题/机会",
        "## 核心洞察",
        "## 方案",
        "## 风险",
        "## 行动项",
        "",
        "写作要求：",
        "- 不只总结原文，要补充推理、背景、约束、可行路径和取舍。",
        "- 对不确定信息写明假设，并基于合理假设继续推进。",
        "- 行动项要可执行，区分 Agent 可做和需要用户确认的事项。",
        "- 如果录音信息很少，也要把潜在问题、机会、下一步验证方案写清楚。",
    ]
    if agent_prompt.strip():
        parts.extend(["", f"原始录音 Prompt：\n{agent_prompt.strip()}"])
    if recording_id:
        parts.append(f"Recording ID：{recording_id}")
    if source.strip():
        parts.append(f"录音来源：{source.strip()}")
    parts.extend(["", f"录音文本：\n{transcript}"])
    return "\n".join(parts)


def _build_idea_research_report_rewrite_prompt(
    *,
    original_prompt: str,
    previous_report: str,
    quality: IdeaResearchReportQuality,
) -> str:
    missing = "、".join(quality.missing_sections) if quality.missing_sections else "无"
    return "\n".join([
        original_prompt,
        "",
        "上一次报告没有达到质量门槛，请重写并扩展。",
        f"缺失章节：{missing}",
        f"当前有效字符数：{quality.char_count}",
        "请补足分析深度、推理、方案、风险和行动项，只输出改写后的完整 Markdown 报告。",
        "",
        "上一次报告：",
        previous_report,
    ])


def _stripped_markdown_length(markdown: str) -> int:
    without_code = re.sub(r"```[\s\S]*?```", "", markdown)
    compact = re.sub(r"[#*_`>\-\[\]()]|\d+\.", "", without_code)
    compact = re.sub(r"\s+", "", compact)
    return len(compact)


def _assess_idea_research_report(markdown: str, transcript: str) -> IdeaResearchReportQuality:
    required_sections = ["摘要", "问题/机会", "核心洞察", "方案", "风险", "行动项"]
    missing = [
        section for section in required_sections
        if not re.search(rf"(^|\n)#{{1,3}}\s*{re.escape(section)}", markdown)
    ]
    char_count = _stripped_markdown_length(markdown)
    min_chars = 1200 if len(transcript.strip()) >= 1000 else 260
    return IdeaResearchReportQuality(
        passed="# 灵感研究报告" in markdown and not missing and char_count >= min_chars,
        missing_sections=missing,
        char_count=char_count,
    )


def _idea_report_filename(correlation: Optional[RecordingCorrelation]) -> str:
    raw_id = (
        (correlation.recording_id if correlation else None)
        or (correlation.client_message_id if correlation else None)
        or f"report-{int(time.time() * 1000)}"
    )
    safe = re.sub(r"[^a-zA-Z0-9._-]+", "-", raw_id).strip("-") or "recording"
    return f"idea-report-{safe}.md"


def _summarize_idea_research_report(markdown: str) -> str:
    match = re.search(r"(^|\n)##\s*摘要\s*\n([\s\S]*?)(?=\n##\s+|\s*$)", markdown)
    source = match.group(2) if match else markdown
    lines = []
    for raw_line in re.sub(r"```[\s\S]*?```", "", source).splitlines():
        line = re.sub(r"^#+\s*", "", raw_line).strip()
        line = re.sub(r"^[-*]\s*", "", line).strip()
        if line:
            lines.append(line)
        if len(lines) >= 4:
            break
    compact = "\n".join(lines).strip()
    if len(compact) > 700:
        compact = compact[:700] + "..."
    return f"研究型报告已完成。\n\n{compact}".strip()


@dataclass(frozen=True)
class BosonRelaySettings:
    gateway_url: str
    label: str
    token: str
    backend_id: str
    resume_id: str
    auto_approve_pairs: bool
    heartbeat_interval: float
    reconnect_interval: float
    send_confirm_timeout: float

    @classmethod
    def from_config(cls, config: PlatformConfig) -> "BosonRelaySettings":
        extra = config.extra if isinstance(config.extra, dict) else {}
        token = (
            str(extra.get("token") or "").strip()
            or str(config.token or "").strip()
            or os.getenv("BOSONRELAY_TOKEN", "").strip()
        )
        if not token:
            token = secrets.token_hex(16)

        auto_approve = _coerce_bool(
            extra.get(
                "auto_approve_pairs",
                os.getenv("BOSONRELAY_AUTO_APPROVE_PAIRS"),
            ),
            True,
        )

        return cls(
            gateway_url=_normalize_gateway_url(
                str(
                    extra.get("gateway_url")
                    or os.getenv("BOSONRELAY_GATEWAY_URL")
                    or DEFAULT_GATEWAY_URL
                )
            ),
            label=str(
                extra.get("label")
                or os.getenv("BOSONRELAY_LABEL")
                or DEFAULT_LABEL
            ).strip() or DEFAULT_LABEL,
            backend_id=_resolve_backend_id(
                extra.get("backend_id")
                or os.getenv("BOSONRELAY_BACKEND_ID")
            ),
            token=token,
            resume_id=_resolve_resume_id(
                extra.get("resume_id")
                or os.getenv("BOSONRELAY_RESUME_ID")
            ),
            auto_approve_pairs=auto_approve,
            heartbeat_interval=_coerce_float(
                extra.get("heartbeat_interval")
                or os.getenv("BOSONRELAY_HEARTBEAT_INTERVAL"),
                DEFAULT_HEARTBEAT_INTERVAL,
            ),
            reconnect_interval=_coerce_float(
                extra.get("reconnect_interval")
                or os.getenv("BOSONRELAY_RECONNECT_INTERVAL"),
                DEFAULT_RECONNECT_INTERVAL,
            ),
            send_confirm_timeout=_coerce_float(
                extra.get("send_confirm_timeout")
                or os.getenv("BOSONRELAY_SEND_CONFIRM_TIMEOUT"),
                DEFAULT_SEND_CONFIRM_TIMEOUT,
            ),
        )


class BosonRelayAdapter(BasePlatformAdapter):
    """Hermes adapter for the Boson Router WebSocket protocol."""

    MAX_MESSAGE_LENGTH = 8000
    SUPPORTS_MESSAGE_EDITING = False

    def __init__(self, config: PlatformConfig):
        super().__init__(config, Platform.BOSONRELAY)
        self.settings = BosonRelaySettings.from_config(config)
        self._session: Any = None
        self._ws: Any = None
        self._reader_task: Optional[asyncio.Task] = None
        self._heartbeat_task: Optional[asyncio.Task] = None
        self._reconnect_task: Optional[asyncio.Task] = None
        self._registered_event: Optional[asyncio.Event] = None
        self._registration_error: Optional[str] = None
        self._backend_id: Optional[str] = self.settings.backend_id
        self._token = self.settings.token
        self._resume_id = self.settings.resume_id
        self._paired_accounts: dict[str, str] = {}
        self._recording_correlations: dict[str, RecordingCorrelation] = {}
        self._qr_printed_backend_id: Optional[str] = None
        self._closing = False
        self._want_connection = False
        self._ever_connected = False
        self._send_lock = asyncio.Lock()
        self._send_confirm_lock = asyncio.Lock()
        self._pending_sends: dict[str, asyncio.Future[SendResult]] = {}
        self._identity_key: Optional[ed25519.Ed25519PrivateKey] = None
        self._recording_execution_supported = False
        self._recording_execution_tasks: dict[str, asyncio.Task] = {}
        self._recording_plan_correlations: dict[str, tuple[str, RecordingCorrelation]] = {}

    @property
    def backend_id(self) -> Optional[str]:
        return self._backend_id

    @property
    def pairing_uri(self) -> Optional[str]:
        if not self._backend_id:
            return None
        return self._build_pairing_uri()

    async def connect(self) -> bool:
        if aiohttp is None:
            self._set_fatal_error(
                "missing_dependency",
                "BosonRelay requires aiohttp. Install Hermes with messaging dependencies.",
                retryable=False,
            )
            return False

        if not self._acquire_platform_lock(
            "bosonrelay-gateway-url",
            self.settings.gateway_url,
            "BosonRelay gateway connection",
        ):
            return False

        self._closing = False
        self._want_connection = True
        opened = await self._open_connection()
        if not opened:
            self._release_platform_lock()
        return opened

    async def disconnect(self) -> None:
        self._closing = True
        self._want_connection = False

        tasks = [
            task for task in (
                self._reconnect_task,
                self._heartbeat_task,
                self._reader_task,
            )
            if task is not None and not task.done()
        ]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

        await self._close_socket()
        self._release_platform_lock()
        self._mark_disconnected()

    async def send(
        self,
        chat_id: str,
        content: str,
        reply_to: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> SendResult:
        del reply_to
        if not self._backend_id:
            return SendResult(
                success=False,
                error="BosonRelay is not registered with the router yet",
                retryable=True,
            )
        if not self._is_ws_open():
            return SendResult(
                success=False,
                error="BosonRelay WebSocket is not connected",
                retryable=True,
            )

        target = str(chat_id)
        if metadata:
            target = str(
                metadata.get("account_id")
                or metadata.get("device_id")
                or target
            )

        correlation = self._recording_correlations.get(target)
        parsed_reply = (
            _extract_recording_events_from_reply(content)
            if correlation
            else RecordingReplyParseResult(display_text=content, events=[])
        )
        for event in parsed_reply.events:
            await self._send_recording_event(target, correlation, event)
        if correlation and parsed_reply.display_text:
            await self._send_recording_event(target, correlation, {
                "kind": "agent_reply",
                "title": "Agent 回复",
                "content": parsed_reply.display_text,
                "status": "completed",
            })
        content = parsed_reply.display_text if correlation else content

        async with self._send_confirm_lock:
            message_id = f"hermes-{int(time.time() * 1000)}-{secrets.token_hex(4)}"
            frame = {
                "type": "message",
                "account_id": target,
                "backend_id": self._backend_id,
                "message_id": message_id,
                "content": content,
                "content_type": "text",
                "timestamp": _utc_timestamp(),
                "client_message_id": message_id,
            }
            notification = _notification_from_metadata(metadata, content)
            if notification:
                notification.setdefault("deep_link", f"openclaw://chat?{urlencode({'backend_id': self._backend_id})}")
                frame["notification"] = notification

            loop = asyncio.get_running_loop()
            pending: asyncio.Future[SendResult] = loop.create_future()
            self._pending_sends[message_id] = pending
            try:
                await self._send_json(frame)
                try:
                    return await asyncio.wait_for(
                        pending,
                        timeout=self.settings.send_confirm_timeout,
                    )
                except asyncio.TimeoutError:
                    logger.debug(
                        "[BosonRelay] No router send confirmation for message_id=%s within %.1fs; treating as submitted",
                        message_id,
                        self.settings.send_confirm_timeout,
                    )
                    return SendResult(success=True, message_id=message_id, raw_response=frame)
            except Exception as exc:
                return SendResult(success=False, error=str(exc), retryable=True)
            finally:
                self._pending_sends.pop(message_id, None)

    async def get_chat_info(self, chat_id: str) -> dict[str, Any]:
        return {
            "id": chat_id,
            "name": self._paired_accounts.get(str(chat_id), str(chat_id)),
            "type": "dm",
        }

    async def send_typing(self, chat_id: str, metadata: Optional[dict[str, Any]] = None) -> None:
        del chat_id, metadata
        return None

    async def _open_connection(self) -> bool:
        if aiohttp is None:
            return False

        await self._close_socket()
        self._registered_event = asyncio.Event()
        self._registration_error = None

        proxy_url = resolve_proxy_url("BOSONRELAY_PROXY")
        session_kwargs, request_kwargs = proxy_kwargs_for_aiohttp(proxy_url)
        session_kwargs.setdefault("timeout", aiohttp.ClientTimeout(total=30))

        try:
            self._session = aiohttp.ClientSession(**session_kwargs)
            self._ws = await self._session.ws_connect(
                self.settings.gateway_url,
                **request_kwargs,
            )
            await self._send_json(self._register_frame())
            self._reader_task = asyncio.create_task(self._reader_loop())
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())
            await asyncio.wait_for(self._registered_event.wait(), timeout=10)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self._close_socket()
            self._set_fatal_error(
                "connect_failed",
                f"Failed to connect to BosonRelay router: {exc}",
                retryable=True,
            )
            return False

        if self._registration_error:
            await self._close_socket()
            self._set_fatal_error(
                "register_failed",
                self._registration_error,
                retryable=True,
            )
            return False
        if not self._backend_id:
            await self._close_socket()
            self._set_fatal_error(
                "register_failed",
                "BosonRelay router did not assign a backend id",
                retryable=True,
            )
            return False

        self._mark_connected()
        self._ever_connected = True
        return True

    def _register_frame(self) -> dict[str, Any]:
        frame: dict[str, Any] = {
            "type": "backend_register",
            "backend_id": self._backend_id or self.settings.backend_id,
            "backend_label": self.settings.label,
            "publicKey": _public_key_b64(self._get_identity_key()),
        }
        if self._token:
            frame["backend_token"] = self._token
        if self._resume_id:
            frame["resume_id"] = self._resume_id
        frame["capabilities"] = {
            "recording_execution_v1": True,
            "recording_execution_v2": True,
        }
        return frame

    def _get_identity_key(self) -> ed25519.Ed25519PrivateKey:
        if self._identity_key is None:
            self._identity_key = _load_or_create_private_key()
        return self._identity_key

    async def _reader_loop(self) -> None:
        try:
            async for msg in self._ws:
                if aiohttp is not None and msg.type == aiohttp.WSMsgType.TEXT:
                    await self._handle_raw_message(msg.data)
                elif aiohttp is not None and msg.type == aiohttp.WSMsgType.ERROR:
                    logger.warning("[BosonRelay] WebSocket error: %s", self._ws.exception())
                    break
                elif aiohttp is not None and msg.type in (
                    aiohttp.WSMsgType.CLOSED,
                    aiohttp.WSMsgType.CLOSE,
                    aiohttp.WSMsgType.CLOSING,
                ):
                    break
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[BosonRelay] Reader failed: %s", exc)
        finally:
            if not self._closing and self._want_connection and self._ever_connected:
                self._mark_disconnected()
                await self._close_socket(close_reader=False)
                self._schedule_reconnect()

    async def _heartbeat_loop(self) -> None:
        try:
            while not self._closing and self._want_connection:
                await asyncio.sleep(self.settings.heartbeat_interval)
                if self._is_ws_open():
                    await self._send_json({"type": "ping", "timestamp": _utc_timestamp()})
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug("[BosonRelay] Heartbeat stopped: %s", exc)

    def _schedule_reconnect(self) -> None:
        if self._reconnect_task and not self._reconnect_task.done():
            return
        self._reconnect_task = asyncio.create_task(self._reconnect_loop())

    async def _reconnect_loop(self) -> None:
        while not self._closing and self._want_connection:
            await asyncio.sleep(self.settings.reconnect_interval)
            logger.info("[BosonRelay] Reconnecting to %s", self.settings.gateway_url)
            opened = await self._open_connection()
            if opened:
                logger.info("[BosonRelay] Reconnected as backend %s", self._backend_id)
                return

    async def _close_socket(self, close_reader: bool = True) -> None:
        current = asyncio.current_task()
        self._fail_all_pending_sends(
            "BosonRelay WebSocket disconnected before router confirmation",
            retryable=True,
        )

        if self._heartbeat_task and self._heartbeat_task is not current and not self._heartbeat_task.done():
            self._heartbeat_task.cancel()
            await asyncio.gather(self._heartbeat_task, return_exceptions=True)
        self._heartbeat_task = None

        if close_reader and self._reader_task and self._reader_task is not current and not self._reader_task.done():
            self._reader_task.cancel()
            await asyncio.gather(self._reader_task, return_exceptions=True)
        if close_reader:
            self._reader_task = None

        ws = self._ws
        self._ws = None
        if ws is not None and not getattr(ws, "closed", True):
            try:
                await ws.close()
            except Exception:
                pass

        session = self._session
        self._session = None
        if session is not None and not getattr(session, "closed", True):
            try:
                await session.close()
            except Exception:
                pass

    async def _handle_raw_message(self, payload: Any) -> None:
        try:
            frame = json.loads(payload)
        except (TypeError, json.JSONDecodeError):
            logger.warning("[BosonRelay] Ignoring invalid JSON frame")
            return
        if not isinstance(frame, dict):
            logger.warning("[BosonRelay] Ignoring non-object frame")
            return
        await self._handle_frame(frame)

    def _pending_send_message_id(self, frame: dict[str, Any]) -> Optional[str]:
        message_id = (
            frame.get("message_id")
            or frame.get("client_message_id")
            or frame.get("seq")
        )
        if message_id:
            return str(message_id)
        if len(self._pending_sends) == 1:
            return next(iter(self._pending_sends))
        return None

    def _resolve_pending_send_success(self, frame: dict[str, Any]) -> bool:
        message_id = self._pending_send_message_id(frame)
        if not message_id:
            return False
        pending = self._pending_sends.get(message_id)
        if pending is None or pending.done():
            return False
        status = str(frame.get("delivery_status") or "acked").strip().lower()
        if status == "failed":
            pending.set_result(SendResult(
                success=False,
                message_id=message_id,
                error=self._send_error_text(frame, "BosonRelay message delivery failed"),
                raw_response=frame,
                retryable=True,
            ))
            return True
        pending.set_result(SendResult(
            success=True,
            message_id=message_id,
            raw_response=frame,
        ))
        return True

    def _send_error_text(self, frame: dict[str, Any], fallback: str) -> str:
        code = str(frame.get("code") or "").strip()
        message = str(
            frame.get("message")
            or frame.get("reason")
            or frame.get("error")
            or fallback
        ).strip()
        if code and message:
            return f"{code}: {message}"
        return code or message or fallback

    def _resolve_pending_send_failure(
        self,
        frame: dict[str, Any],
        *,
        fallback: str,
        retryable: bool,
    ) -> bool:
        message_id = self._pending_send_message_id(frame)
        if not message_id:
            return False
        pending = self._pending_sends.get(message_id)
        if pending is None or pending.done():
            return False
        pending.set_result(SendResult(
            success=False,
            message_id=message_id,
            error=self._send_error_text(frame, fallback),
            raw_response=frame,
            retryable=retryable,
        ))
        return True

    def _router_error_retryable(self, frame: dict[str, Any]) -> bool:
        code = str(frame.get("code") or "").strip().upper()
        if not code:
            return True
        return code not in NON_RETRYABLE_SEND_ERROR_CODES

    def _fail_all_pending_sends(self, error: str, *, retryable: bool) -> None:
        pending_sends = list(self._pending_sends.items())
        self._pending_sends.clear()
        for message_id, pending in pending_sends:
            if pending.done():
                continue
            pending.set_result(SendResult(
                success=False,
                message_id=message_id,
                error=error,
                retryable=retryable,
            ))

    async def _handle_frame(self, frame: dict[str, Any]) -> None:
        frame_type = str(frame.get("type") or "")

        if frame_type in ("backend_registered", "registered"):
            await self._handle_registered(frame)
        elif frame_type == "challenge":
            await self._handle_challenge(frame)
        elif frame_type == "pair_request":
            await self._handle_pair_request(frame)
        elif frame_type in ("account_session_active", "device_connected"):
            self._handle_account_session_active(frame)
        elif frame_type in ("account_session_inactive", "device_disconnected"):
            self._handle_account_session_inactive(frame)
        elif frame_type == "message":
            await self._handle_message_frame(frame)
        elif frame_type == "recording_task_dispatch":
            self._start_recording_execution_task(frame)
        elif frame_type == "recording_plan_ack":
            await self._handle_recording_plan_ack(frame)
        elif frame_type == "recording_task_cancel":
            await self._cancel_recording_execution_task(frame)
        elif frame_type == "history_request":
            await self._handle_history_request(frame)
        elif frame_type == "task_list_request":
            await self._handle_task_list_request(frame)
        elif frame_type == "task_create_request":
            await self._handle_task_create_request(frame)
        elif frame_type == "task_update_request":
            await self._handle_task_update_request(frame)
        elif frame_type == "task_delete_request":
            await self._handle_task_delete_request(frame)
        elif frame_type == "approval_history_request":
            await self._handle_approval_history_request(frame)
        elif frame_type == "ping":
            await self._send_json({"type": "pong", "timestamp": _utc_timestamp()})
        elif frame_type == "pong":
            logger.debug("[BosonRelay] Received pong")
        elif frame_type in ("message_ack", "ack"):
            self._resolve_pending_send_success(frame)
            logger.debug(
                "[BosonRelay] Received message ack for message_id=%s status=%s",
                frame.get("message_id") or frame.get("seq"),
                frame.get("delivery_status") or "acked",
            )
        elif frame_type in ("message_delivery_failed", "delivery_failed"):
            self._resolve_pending_send_failure(
                frame,
                fallback="BosonRelay message delivery failed",
                retryable=True,
            )
            logger.warning(
                "[BosonRelay] Delivery failed for message_id=%s reason=%s",
                frame.get("message_id") or frame.get("seq"),
                frame.get("reason"),
            )
        elif frame_type in ("unpair", "unpaired"):
            account_id = self._extract_account_id(frame)
            if account_id:
                self._paired_accounts.pop(account_id, None)
                logger.info("[BosonRelay] Account unpaired: %s", account_id)
        elif frame_type == "pairs_list":
            self._handle_pairs_list(frame)
        elif frame_type == "error":
            self._resolve_pending_send_failure(
                frame,
                fallback="BosonRelay router error",
                retryable=self._router_error_retryable(frame),
            )
            logger.warning(
                "[BosonRelay] Router error %s: %s",
                frame.get("code") or "unknown",
                frame.get("message") or frame,
            )
        else:
            logger.debug("[BosonRelay] Ignoring frame type %s", frame_type)

    async def _handle_challenge(self, frame: dict[str, Any]) -> None:
        nonce_b64 = str(frame.get("nonce") or "").strip()
        if not nonce_b64:
            logger.warning("[BosonRelay] Router challenge missing nonce")
            return
        try:
            nonce = base64.b64decode(nonce_b64, validate=True)
        except (binascii.Error, ValueError):
            logger.warning("[BosonRelay] Router challenge nonce is not valid base64")
            return
        signature = self._get_identity_key().sign(nonce)
        await self._send_json({
            "type": "challenge_response",
            "nonce": nonce_b64,
            "signature": base64.b64encode(signature).decode("ascii"),
        })

    async def _handle_registered(self, frame: dict[str, Any]) -> None:
        if frame.get("success") is False:
            self._registration_error = str(frame.get("error") or "registration rejected")
        else:
            self._backend_id = str(
                frame.get("backend_id")
                or frame.get("client_id")
                or self._backend_id
                or self.settings.backend_id
            )
            if self._backend_id:
                _persist_backend_id(self._backend_id)
            token = str(frame.get("token") or "").strip()
            if token:
                self._token = token
            resume_id = str(frame.get("resume_id") or "").strip()
            if resume_id:
                self._resume_id = resume_id
                _persist_resume_id(resume_id)
            if self._backend_id:
                logger.info("[BosonRelay] Registered as backend %s", self._backend_id)
                self._display_pairing_qr()
            capabilities = frame.get("capabilities")
            self._recording_execution_supported = (
                isinstance(capabilities, dict)
                and (
                    capabilities.get("recording_execution_v1") is True
                    or capabilities.get("recording_execution_v2") is True
                )
            )
        if self._registered_event:
            self._registered_event.set()
        if self._backend_id and not self._registration_error:
            try:
                await self._send_json({"type": "list_pairs"})
            except Exception as exc:
                logger.debug("[BosonRelay] Failed to request pair list: %s", exc)

    async def _handle_pair_request(self, frame: dict[str, Any]) -> None:
        account_id = self._extract_account_id(frame)
        account_label = str(
            frame.get("terminal_label")
            or frame.get("from_app_label")
            or frame.get("label")
            or account_id
            or "Boson account"
        )
        if not account_id:
            logger.warning("[BosonRelay] Pair request missing account id")
            return

        self._paired_accounts[account_id] = account_label
        approve = bool(self.settings.auto_approve_pairs)
        logger.info(
            "[BosonRelay] %s Router pair request from %s (%s)",
            "Approving" if approve else "Rejecting",
            account_label,
            account_id,
        )
        await self._send_json({
            "type": "pair_response",
            "account_id": account_id,
            "backend_id": self._backend_id or "",
            "approved": approve,
            "backend_label": self.settings.label,
        })

    def _handle_account_session_active(self, frame: dict[str, Any]) -> None:
        account_id = self._extract_account_id(frame)
        if not account_id:
            return
        label = str(
            frame.get("terminal_label")
            or frame.get("label")
            or frame.get("app_label")
            or account_id
        )
        self._paired_accounts[account_id] = label
        logger.info("[BosonRelay] Account session active: %s (%s)", label, account_id)

    def _handle_account_session_inactive(self, frame: dict[str, Any]) -> None:
        account_id = self._extract_account_id(frame)
        if account_id:
            logger.info("[BosonRelay] Account session inactive: %s", account_id)

    def _start_recording_report_task(
        self,
        *,
        account_id: str,
        content: str,
        correlation: RecordingCorrelation,
        source: Any,
        frame: dict[str, Any],
    ) -> None:
        task = asyncio.create_task(
            self._run_recording_report_task(
                account_id=account_id,
                content=content,
                correlation=correlation,
                source=source,
                frame=frame,
            )
        )
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def _run_recording_report_task(
        self,
        *,
        account_id: str,
        content: str,
        correlation: RecordingCorrelation,
        source: Any,
        frame: dict[str, Any],
    ) -> None:
        report_job_id = f"idea-report-{int(time.time() * 1000)}-{secrets.token_hex(4)}"
        report_data = {
            "report_job_id": report_job_id,
            "report_type": "idea_research",
            "worker": "hermes",
        }
        await self._send_recording_event(account_id, correlation, {
            "kind": "status",
            "title": "研究型报告生成中",
            "content": "后台 Agent 正在生成完整 Markdown 研究报告。",
            "status": "running",
            "data": report_data,
        })

        try:
            if self._message_handler is None:
                raise RuntimeError("Hermes message handler is not configured")
            asr = frame.get("asr") if isinstance(frame.get("asr"), dict) else {}
            transcript = _recording_transcript_from_content(content)
            prompt = _build_idea_research_report_prompt(
                transcript=transcript,
                agent_prompt=str(asr.get("agent_prompt") or ""),
                recording_id=correlation.recording_id,
                source=str(asr.get("source") or ""),
            )
            report_event = MessageEvent(
                text=prompt,
                message_type=MessageType.TEXT,
                source=source,
                raw_message={
                    **frame,
                    "type": "recording_report_request",
                    "report_job_id": report_job_id,
                    "report_type": "idea_research",
                },
                message_id=f"{correlation.client_message_id or frame.get('message_id') or report_job_id}:report",
                timestamp=datetime.now(),
            )
            report = str(await self._message_handler(report_event) or "").strip()
            quality = _assess_idea_research_report(report, transcript)
            if not quality.passed:
                rewrite_event = MessageEvent(
                    text=_build_idea_research_report_rewrite_prompt(
                        original_prompt=prompt,
                        previous_report=report,
                        quality=quality,
                    ),
                    message_type=MessageType.TEXT,
                    source=source,
                    raw_message={
                        **frame,
                        "type": "recording_report_rewrite_request",
                        "report_job_id": report_job_id,
                        "report_type": "idea_research",
                    },
                    message_id=f"{correlation.client_message_id or frame.get('message_id') or report_job_id}:rewrite",
                    timestamp=datetime.now(),
                )
                rewritten = str(await self._message_handler(rewrite_event) or "").strip()
                if rewritten:
                    report = rewritten
                    quality = _assess_idea_research_report(report, transcript)
            if not report:
                raise RuntimeError("report worker returned empty Markdown")

            filename = _idea_report_filename(correlation)
            await self._send_recording_event(account_id, correlation, {
                "kind": "artifact",
                "title": "灵感研究报告",
                "content": filename,
                "status": "completed",
                "data": {
                    **report_data,
                    "quality_pass": quality.passed,
                    "missing_sections": quality.missing_sections,
                    "char_count": quality.char_count,
                    "artifact": {
                        "filename": filename,
                        "mime_type": "text/markdown",
                        "encoding": "utf8",
                        "content": report,
                    },
                },
            })
            summary = _summarize_idea_research_report(report)
            await self._send_recording_event(account_id, correlation, {
                "kind": "agent_reply",
                "title": "研究型报告已完成",
                "content": summary,
                "status": "completed",
                "data": {
                    **report_data,
                    "quality_pass": quality.passed,
                },
            })
            await self._send_text_message(account_id, summary)
        except Exception as exc:
            message = str(exc)
            logger.exception("[BosonRelay] Idea research report worker failed")
            await self._send_recording_event(account_id, correlation, {
                "kind": "error",
                "title": "研究型报告生成失败",
                "content": message,
                "status": "failed",
                "data": report_data,
            })

    async def _send_text_message(self, account_id: str, content: str) -> None:
        message_id = f"hermes-{int(time.time() * 1000)}-{secrets.token_hex(4)}"
        await self._send_json({
            "type": "message",
            "account_id": account_id,
            "backend_id": self._backend_id or "",
            "message_id": message_id,
            "content": content,
            "content_type": "text",
            "timestamp": _utc_timestamp(),
            "client_message_id": message_id,
        })

    def _record_recording_timeline_entry(
        self,
        *,
        account_id: str,
        role: str,
        content: str,
        recording_id: Optional[str],
        workflow_id: Optional[str],
        stage: str,
        event_key: str,
        timestamp: Optional[str],
        task_id: Optional[str] = None,
        artifact_ids: Optional[list[str]] = None,
    ) -> None:
        if role not in ("user", "assistant") or not content.strip():
            return
        session_store = getattr(self, "_session_store", None)
        if session_store is None:
            return
        try:
            label = self._paired_accounts.get(account_id, account_id)
            source = self.build_source(
                chat_id=account_id,
                chat_name=label,
                chat_type="dm",
                user_id=account_id,
                user_name=label,
            )
            get_or_create = getattr(session_store, "get_or_create_session", None)
            if callable(get_or_create):
                entry = get_or_create(source)
            else:
                ensure_loaded = getattr(session_store, "_ensure_loaded", None)
                if callable(ensure_loaded):
                    ensure_loaded()
                session_key = build_session_key(
                    source,
                    group_sessions_per_user=bool(
                        getattr(self.config, "extra", {}).get("group_sessions_per_user", True)
                    ),
                    thread_sessions_per_user=bool(
                        getattr(self.config, "extra", {}).get("thread_sessions_per_user", False)
                    ),
                )
                entry = getattr(session_store, "_entries", {}).get(session_key)
            if entry is None:
                return
            session_id = getattr(entry, "session_id", None)
            if not session_id:
                return

            load_transcript = getattr(session_store, "load_transcript", None)
            transcript = load_transcript(session_id) if callable(load_transcript) else []
            for message in transcript:
                if not isinstance(message, dict):
                    continue
                timeline = message.get("boson_timeline")
                if not isinstance(timeline, dict):
                    metadata = message.get("metadata")
                    if isinstance(metadata, dict):
                        timeline = metadata.get("boson_timeline")
                if isinstance(timeline, dict) and timeline.get("event_key") == event_key:
                    return

            timeline: dict[str, Any] = {
                "stage": stage,
                "event_key": event_key,
            }
            if recording_id:
                timeline["recording_id"] = recording_id
            if workflow_id:
                timeline["workflow_id"] = workflow_id
            if task_id:
                timeline["task_id"] = task_id
            if artifact_ids:
                timeline["artifact_ids"] = artifact_ids

            safe_key = re.sub(r"[^a-zA-Z0-9._-]+", "-", event_key).strip("-")
            append = getattr(session_store, "append_to_transcript", None)
            if not callable(append):
                return
            append(
                session_id,
                {
                    "role": role,
                    "content": content.strip(),
                    "timestamp": timestamp or _utc_timestamp(),
                    "message_id": f"boson-timeline-{safe_key or secrets.token_hex(4)}",
                    "boson_timeline": timeline,
                },
            )
        except Exception:
            logger.exception("[BosonRelay] Failed to persist recording timeline entry")

    def _start_recording_plan_task(
        self,
        *,
        account_id: str,
        content: str,
        correlation: RecordingCorrelation,
        source: Any,
        frame: dict[str, Any],
    ) -> None:
        task = asyncio.create_task(self._run_recording_plan_task(
            account_id=account_id,
            content=content,
            correlation=correlation,
            source=source,
            frame=frame,
        ))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def _run_recording_plan_task(
        self,
        *,
        account_id: str,
        content: str,
        correlation: RecordingCorrelation,
        source: Any,
        frame: dict[str, Any],
    ) -> None:
        recording_id = (
            correlation.recording_id
            or correlation.client_message_id
            or str(frame.get("message_id") or "")
        )
        safe_recording_id = re.sub(r"[^a-zA-Z0-9._-]+", "-", recording_id)
        workflow_id = f"recording-{safe_recording_id}"
        transcript = _recording_transcript_from_content(content)
        self._record_recording_timeline_entry(
            account_id=account_id,
            role="user",
            content=transcript,
            recording_id=recording_id,
            workflow_id=workflow_id,
            stage="input",
            event_key=f"recording:{recording_id}:input",
            timestamp=str(frame.get("timestamp") or "") or None,
        )
        try:
            if self._isolated_task_handler is None:
                raise RuntimeError("Hermes isolated task handler is not configured")
            result = await self._isolated_task_handler(
                _build_recording_planner_prompt(
                    frame,
                    transcript,
                ),
                source,
                f"{workflow_id}-planner",
            )
            plan = _normalize_recording_plan(_parse_json_object(
                str(result.get("final_response") or "")
            ))
            if plan is None:
                raise RuntimeError("Planner did not return a valid recording task DAG")
            self._record_recording_timeline_entry(
                account_id=account_id,
                role="assistant",
                content=(
                    f"录音工作流计划已生成：{plan['title']}\n\n"
                    f"共 {len(plan['tasks'])} 项可执行任务。"
                ),
                recording_id=recording_id,
                workflow_id=workflow_id,
                stage="plan",
                event_key=f"recording:{recording_id}:plan",
                timestamp=_utc_timestamp(),
            )
            self._recording_plan_correlations[workflow_id] = (account_id, correlation)
            await self._send_json({
                "type": "recording_plan_submit",
                "account_id": account_id,
                "backend_id": self._backend_id or "",
                "recording_id": recording_id,
                "workflow_id": workflow_id,
                "title": plan["title"],
                "tasks": plan["tasks"],
                "timestamp": _utc_timestamp(),
            })
            await self._send_recording_event(account_id, correlation, {
                "kind": "status",
                "title": "Agent 执行计划已提交",
                "content": f'已生成 {len(plan["tasks"])} 项可执行任务，等待 Router 调度。',
                "status": "completed",
                "data": {
                    "workflow_id": workflow_id,
                    "task_count": len(plan["tasks"]),
                },
            })
        except Exception as exc:
            logger.exception("[BosonRelay] Recording planner failed")
            self._record_recording_timeline_entry(
                account_id=account_id,
                role="assistant",
                content=f"录音工作流计划生成失败：{exc}",
                recording_id=recording_id,
                workflow_id=workflow_id,
                stage="failed",
                event_key=f"recording:{recording_id}:planner-failed",
                timestamp=_utc_timestamp(),
            )
            await self._send_recording_event(account_id, correlation, {
                "kind": "error",
                "title": "Agent 执行计划生成失败",
                "content": str(exc),
                "status": "failed",
            })

    async def _handle_recording_plan_ack(self, frame: dict[str, Any]) -> None:
        workflow_id = str(frame.get("workflow_id") or "")
        pending = self._recording_plan_correlations.pop(workflow_id, None)
        if not pending or frame.get("accepted") is True:
            return
        account_id, correlation = pending
        recording_id = str(
            frame.get("recording_id")
            or correlation.recording_id
            or correlation.client_message_id
            or ""
        )
        message = str(
            frame.get("error")
            or frame.get("error_code")
            or "Router 拒绝了录音执行计划。"
        )
        self._record_recording_timeline_entry(
            account_id=account_id,
            role="assistant",
            content=f"录音工作流计划未被接受：{message}",
            recording_id=recording_id,
            workflow_id=workflow_id,
            stage="rejected",
            event_key=f"workflow:{workflow_id}:rejected",
            timestamp=str(frame.get("timestamp") or "") or None,
        )
        await self._send_recording_event(account_id, correlation, {
            "kind": "error",
            "title": "Agent 执行计划未被接受",
            "content": message,
            "status": "failed",
            "data": {
                "workflow_id": workflow_id,
                "error_code": frame.get("error_code"),
            },
        })

    def _start_recording_execution_task(self, frame: dict[str, Any]) -> None:
        task = frame.get("task") if isinstance(frame.get("task"), dict) else {}
        key = f'{frame.get("workflow_id")}:{task.get("task_id")}:{task.get("attempt")}'
        if key in self._recording_execution_tasks:
            return
        execution = asyncio.create_task(self._run_recording_execution_task(frame, key))
        self._recording_execution_tasks[key] = execution
        self._background_tasks.add(execution)
        execution.add_done_callback(self._background_tasks.discard)
        execution.add_done_callback(lambda _task: self._recording_execution_tasks.pop(key, None))

    async def _run_recording_execution_task(self, frame: dict[str, Any], key: str) -> None:
        task = frame.get("task") if isinstance(frame.get("task"), dict) else {}
        account_id = str(frame.get("account_id") or "")
        label = self._paired_accounts.get(account_id, account_id)
        source = self.build_source(
            chat_id=account_id,
            chat_name=label,
            chat_type="dm",
            user_id=account_id,
            user_name=label,
        )
        executor_ref = str(frame.get("idempotency_key") or key)
        heartbeat_interval = max(
            5.0,
            float(frame.get("heartbeat_interval_ms") or 30000) / 1000.0,
        )

        async def heartbeat() -> None:
            while True:
                await asyncio.sleep(heartbeat_interval)
                await self._send_json({
                    "type": "recording_task_heartbeat",
                    "workflow_id": frame.get("workflow_id"),
                    "task_id": task.get("task_id"),
                    "attempt": task.get("attempt"),
                    "executor_ref": executor_ref,
                    "timestamp": _utc_timestamp(),
                })

        heartbeat_task = asyncio.create_task(heartbeat())
        try:
            if self._isolated_task_handler is None:
                raise RuntimeError("Hermes isolated task handler is not configured")
            workflow_id = str(frame.get("workflow_id") or "")
            task_id = str(task.get("task_id") or "")
            result = await self._isolated_task_handler(
                _build_recording_task_prompt(frame),
                source,
                executor_ref,
            )
            raw_output = str(result.get("final_response") or "")
            original_raw_output = raw_output
            output = _normalize_recording_task_output(
                _parse_json_object(raw_output),
                allow_workflow_summary=task.get("system_kind") == "summary",
                workflow_id=workflow_id,
                task_id=task_id,
                raw_output=raw_output,
            )
            if output is None:
                repaired = await self._isolated_task_handler(
                    "\n\n".join([
                        "你正在执行 Boson 录音任务结果的格式修复。",
                        "不得重新研究或执行外部操作，只修复下面输出的 JSON 结构。",
                        "必须返回包含 summary、evidence、artifacts 的单个 JSON 对象。",
                        "evidence 可以为空；无法验证的内容在 summary 中明确说明。",
                        f"原始输出：\n{raw_output}",
                    ]),
                    source,
                    f"{executor_ref}:schema-repair",
                )
                raw_output = str(repaired.get("final_response") or "")
                output = _normalize_recording_task_output(
                    _parse_json_object(raw_output),
                    allow_workflow_summary=task.get("system_kind") == "summary",
                    workflow_id=workflow_id,
                    task_id=task_id,
                    raw_output=raw_output,
                )
            if output is None:
                preserved_output = original_raw_output.strip() or raw_output.strip()
                if not preserved_output:
                    raise RuntimeError("Isolated Agent did not return a repairable structured result")
                output = {
                    "summary": preserved_output,
                    "evidence": [_runtime_output_evidence(
                        preserved_output,
                        "BosonRelay parsed isolated Agent final_response",
                        passed=True,
                    )],
                    "artifacts": [],
                    "status": "degraded",
                    "warnings": ["Isolated Agent returned non-JSON output; preserved raw response"],
                }
            if task.get("system_kind") == "summary":
                artifact_ids = [
                    str(artifact.get("artifact_id") or artifact.get("filename") or "").strip()
                    for artifact in output["artifacts"]
                    if isinstance(artifact, dict)
                ]
                artifact_ids = [item for item in artifact_ids if item]
                artifact_lines = [
                    f"- {artifact.get('filename') or artifact.get('artifact_id')}"
                    for artifact in output["artifacts"]
                    if isinstance(artifact, dict)
                    and (artifact.get("filename") or artifact.get("artifact_id"))
                ]
                content = output["summary"]
                if artifact_lines:
                    content = f"{content}\n\nArtifacts:\n" + "\n".join(artifact_lines)
                self._record_recording_timeline_entry(
                    account_id=account_id,
                    role="assistant",
                    content=content,
                    recording_id=str(frame.get("recording_id") or "") or None,
                    workflow_id=workflow_id,
                    stage="final-summary",
                    event_key=f"workflow:{workflow_id}:final-summary",
                    timestamp=_utc_timestamp(),
                    task_id=task_id or None,
                    artifact_ids=artifact_ids,
                )
            await self._send_json({
                "type": "recording_task_result",
                "workflow_id": frame.get("workflow_id"),
                "task_id": task.get("task_id"),
                "attempt": task.get("attempt"),
                "status": output["status"],
                "summary": output["summary"],
                "evidence": output["evidence"],
                "artifacts": output["artifacts"],
                "warnings": output["warnings"],
                "confidence": 1.0 if output["status"] == "succeeded" else 0.6,
                "executor_ref": executor_ref,
                "timestamp": _utc_timestamp(),
            })
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            workflow_id = str(frame.get("workflow_id") or "")
            task_id = str(task.get("task_id") or "")
            self._record_recording_timeline_entry(
                account_id=account_id,
                role="assistant",
                content=f"录音工作流任务失败：{task.get('title') or task_id}\n\n{exc}",
                recording_id=str(frame.get("recording_id") or "") or None,
                workflow_id=workflow_id,
                stage="failed",
                event_key=f"workflow:{workflow_id}:task:{task_id}:failed",
                timestamp=_utc_timestamp(),
                task_id=task_id or None,
            )
            await self._send_json({
                "type": "recording_task_result",
                "workflow_id": frame.get("workflow_id"),
                "task_id": task.get("task_id"),
                "attempt": task.get("attempt"),
                "status": "failed",
                "summary": "Task execution failed",
                "error": str(exc),
                "evidence": [_runtime_output_evidence(
                    str(exc),
                    "BosonRelay isolated Agent execution failed",
                    passed=False,
                )],
                "artifacts": [],
                "warnings": [str(exc)],
                "confidence": 0.0,
                "executor_ref": executor_ref,
                "timestamp": _utc_timestamp(),
            })
        finally:
            heartbeat_task.cancel()
            await asyncio.gather(heartbeat_task, return_exceptions=True)

    async def _cancel_recording_execution_task(self, frame: dict[str, Any]) -> None:
        key = f'{frame.get("workflow_id")}:{frame.get("task_id")}:{frame.get("attempt")}'
        task = self._recording_execution_tasks.get(key)
        executor_ref = key
        if task:
            if self._isolated_task_cancel_handler is not None:
                await self._isolated_task_cancel_handler(executor_ref)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            self._recording_execution_tasks.pop(key, None)
        workflow_id = str(frame.get("workflow_id") or "")
        task_id = str(frame.get("task_id") or "")
        account_id = str(frame.get("account_id") or "")
        if account_id:
            self._record_recording_timeline_entry(
                account_id=account_id,
                role="assistant",
                content=f"录音工作流任务已取消：{task_id}",
                recording_id=str(frame.get("recording_id") or "") or None,
                workflow_id=workflow_id,
                stage="cancelled",
                event_key=f"workflow:{workflow_id}:task:{task_id}:cancelled",
                timestamp=str(frame.get("timestamp") or "") or None,
                task_id=task_id or None,
            )

    async def _handle_message_frame(self, frame: dict[str, Any]) -> None:
        message_id = str(frame.get("message_id") or frame.get("seq") or "").strip()
        if message_id:
            await self._send_json({"type": "message_ack", "message_id": message_id})

        account_id = self._extract_account_id(frame)
        if not account_id:
            logger.warning("[BosonRelay] Message frame missing account id")
            return

        content_type = str(frame.get("content_type") or "text").lower()
        if content_type != "text" or frame.get("audio") or frame.get("media"):
            await self.send(account_id, UNSUPPORTED_MEDIA_TEXT)
            return

        content = str(frame.get("content") or "")
        if not content.strip():
            return

        recording_correlation = _recording_correlation_from_frame(frame)
        if recording_correlation:
            self._recording_correlations[account_id] = recording_correlation
        else:
            self._recording_correlations.pop(account_id, None)

        label = self._paired_accounts.get(account_id, account_id)
        source = self.build_source(
            chat_id=account_id,
            chat_name=label,
            chat_type="dm",
            user_id=account_id,
            user_name=label,
        )
        message_type = MessageType.COMMAND if content.startswith("/") else MessageType.TEXT
        message_id = str(
            frame.get("client_message_id")
            or frame.get("message_id")
            or frame.get("seq")
            or frame.get("timestamp")
            or ""
        ) or None

        if recording_correlation and self._recording_execution_supported:
            self._start_recording_plan_task(
                account_id=account_id,
                content=content,
                correlation=recording_correlation,
                source=source,
                frame=frame,
            )
            return

        if _is_idea_recording(recording_correlation):
            self._start_recording_report_task(
                account_id=account_id,
                content=content,
                correlation=recording_correlation,
                source=source,
                frame=frame,
            )
            return

        event = MessageEvent(
            text=content,
            message_type=message_type,
            source=source,
            raw_message=frame,
            message_id=message_id,
            timestamp=datetime.now(),
        )
        await self.handle_message(event)

    async def _handle_history_request(self, frame: dict[str, Any]) -> None:
        account_id = self._extract_account_id(frame)
        session_key = str(frame.get("session_key") or "")
        if not account_id:
            logger.warning("[BosonRelay] History request missing account id")
            return

        messages: list[dict[str, str]] = []
        has_more = False
        error: Optional[str] = None

        try:
            messages, has_more = self._load_history_for_device(account_id, frame)
        except Exception as exc:
            logger.warning("[BosonRelay] Failed to load history for %s: %s", account_id, exc)
            error = str(exc)

        await self._send_json({
            "type": "history_response",
            "account_id": account_id,
            "backend_id": self._backend_id or "",
            "session_key": session_key,
            "messages": messages,
            "has_more": has_more,
            "error": error,
        })

    async def _handle_task_list_request(self, frame: dict[str, Any]) -> None:
        request_id = str(frame.get("request_id") or "")
        account_id = self._extract_account_id(frame)
        response = self._task_response_base("task_list_response", request_id, account_id)
        try:
            self._ensure_cron_available()
            include_disabled = _coerce_bool(frame.get("include_disabled"), True)
            jobs = _cron_list_jobs(include_disabled=include_disabled)
            response.update({
                "tasks": [self._map_cron_job_to_task(job) for job in jobs],
                "error": None,
            })
        except Exception as exc:
            response.update({"tasks": [], "error": str(exc)})
        await self._send_json(response)

    async def _handle_task_create_request(self, frame: dict[str, Any]) -> None:
        request_id = str(frame.get("request_id") or "")
        account_id = self._extract_account_id(frame)
        title = str(frame.get("title") or "Hermes task").strip() or "Hermes task"
        prompt = str(frame.get("prompt") or "").strip()
        schedule = str(frame.get("schedule") or "").strip()
        response = self._task_response_base("task_create_response", request_id, account_id)

        if not schedule:
            await self._dispatch_task_confirmation_message(account_id, title, prompt)
            response.update({
                "accepted": True,
                "requires_agent_confirmation": True,
                "message": "已发送给 Hermes Agent，请在对话中补充执行频率/时间。",
                "error": None,
            })
            await self._send_json(response)
            return

        try:
            self._ensure_cron_available()
            job = _cron_create_job(
                prompt=prompt,
                schedule=schedule,
                name=title,
                deliver="origin" if account_id else "local",
                origin=self._origin_for_account(account_id) if account_id else None,
            )
            if frame.get("enabled") is False:
                job = _cron_pause_job(str(job.get("id") or job.get("job_id") or "")) or job
            response.update({
                "task": self._map_cron_job_to_task(job),
                "accepted": True,
                "error": None,
            })
        except Exception as exc:
            response.update({"accepted": False, "error": str(exc)})
        await self._send_json(response)

    async def _handle_task_update_request(self, frame: dict[str, Any]) -> None:
        request_id = str(frame.get("request_id") or "")
        account_id = self._extract_account_id(frame)
        task_id = str(frame.get("task_id") or "").strip()
        response = self._task_response_base("task_update_response", request_id, account_id)

        try:
            self._ensure_cron_available()
            if not task_id:
                raise ValueError("task_id is required")

            updates: dict[str, Any] = {}
            if "title" in frame:
                updates["name"] = str(frame.get("title") or "").strip()
            if "prompt" in frame:
                updates["prompt"] = str(frame.get("prompt") or "")
            if "schedule" in frame:
                updates["schedule"] = str(frame.get("schedule") or "").strip()

            job: Optional[dict[str, Any]] = None
            if updates:
                job = _cron_update_job(task_id, updates)
                if job is None:
                    raise ValueError("Job not found")
            if "enabled" in frame:
                job = (
                    _cron_resume_job(task_id)
                    if bool(frame.get("enabled"))
                    else _cron_pause_job(task_id)
                )
                if job is None:
                    raise ValueError("Job not found")
            if job is None:
                job = _cron_update_job(task_id, {})
                if job is None:
                    raise ValueError("No valid fields to update")

            response.update({
                "task": self._map_cron_job_to_task(job),
                "accepted": True,
                "error": None,
            })
        except Exception as exc:
            response.update({"accepted": False, "error": str(exc)})
        await self._send_json(response)

    async def _handle_task_delete_request(self, frame: dict[str, Any]) -> None:
        request_id = str(frame.get("request_id") or "")
        account_id = self._extract_account_id(frame)
        task_id = str(frame.get("task_id") or "").strip()
        response = self._task_response_base("task_delete_response", request_id, account_id)
        response["task_id"] = task_id

        try:
            self._ensure_cron_available()
            if not task_id:
                raise ValueError("task_id is required")
            deleted = bool(_cron_remove_job(task_id))
            response.update({
                "deleted": deleted,
                "accepted": deleted,
                "error": None if deleted else "Job not found",
            })
        except Exception as exc:
            response.update({"deleted": False, "accepted": False, "error": str(exc)})
        await self._send_json(response)

    async def _handle_approval_history_request(self, frame: dict[str, Any]) -> None:
        request_id = str(frame.get("request_id") or "")
        account_id = self._extract_account_id(frame)
        response = self._task_response_base("approval_history_response", request_id, account_id)
        response.update({"approvals": [], "error": None})
        await self._send_json(response)

    def _ensure_cron_available(self) -> None:
        if not _CRON_AVAILABLE:
            raise RuntimeError("Cron module not available")

    def _task_response_base(
        self,
        frame_type: str,
        request_id: str,
        account_id: str,
    ) -> dict[str, Any]:
        response = {
            "type": frame_type,
            "request_id": request_id,
            "backend_id": self._backend_id or "",
        }
        if account_id:
            response["account_id"] = account_id
        return response

    def _map_cron_job_to_task(self, job: dict[str, Any]) -> dict[str, Any]:
        schedule = job.get("schedule")
        schedule_value = self._schedule_value(schedule, job)
        return {
            "task_id": str(job.get("id") or job.get("job_id") or ""),
            "backend_id": self._backend_id or "",
            "title": str(job.get("name") or job.get("title") or "Untitled task"),
            "prompt": str(job.get("prompt") or job.get("description") or ""),
            "schedule": schedule_value,
            "schedule_display": self._schedule_display(schedule, job, schedule_value),
            "enabled": bool(job.get("enabled", job.get("state") != "paused")),
            "state": str(job.get("state") or ("paused" if job.get("enabled") is False else "scheduled")),
            "next_run_at": job.get("next_run_at"),
            "last_run_at": job.get("last_run_at"),
            "last_status": job.get("last_status"),
            "last_error": job.get("last_error"),
            "source": "hermes",
            "updated_at": job.get("updated_at") or job.get("created_at"),
        }

    def _schedule_value(self, schedule: Any, job: dict[str, Any]) -> str:
        if isinstance(schedule, str):
            return schedule
        if isinstance(schedule, dict):
            return str(
                schedule.get("expr")
                or schedule.get("cron")
                or schedule.get("display")
                or ""
            )
        return str(job.get("schedule_display") or "")

    def _schedule_display(self, schedule: Any, job: dict[str, Any], fallback: str) -> str:
        if isinstance(schedule, dict) and schedule.get("display"):
            return str(schedule.get("display"))
        return str(job.get("schedule_display") or fallback)

    async def _dispatch_task_confirmation_message(
        self,
        account_id: str,
        title: str,
        prompt: str,
    ) -> None:
        if not account_id:
            return
        content = "\n".join([
            "请帮我创建一个定时任务，并确认执行频率/执行时间。",
            f"任务标题：{title}",
            f"任务目标：{prompt}",
        ])
        label = self._paired_accounts.get(account_id, account_id)
        source = self.build_source(
            chat_id=account_id,
            chat_name=label,
            chat_type="dm",
            user_id=account_id,
            user_name=label,
        )
        event = MessageEvent(
            text=content,
            message_type=MessageType.TEXT,
            source=source,
            raw_message={
                "type": "task_create_request",
                "account_id": account_id,
                "title": title,
                "prompt": prompt,
            },
            message_id=f"task-create-{int(time.time() * 1000)}",
            timestamp=datetime.now(),
        )
        await self.handle_message(event)

    def _origin_for_account(self, account_id: str) -> dict[str, Any]:
        label = self._paired_accounts.get(account_id, account_id)
        return {
            "platform": "bosonrelay",
            "chat_id": account_id,
            "chat_name": label,
            "user_id": account_id,
            "user_name": label,
        }

    def _load_history_for_device(
        self,
        account_id: str,
        frame: dict[str, Any],
    ) -> tuple[list[dict[str, str]], bool]:
        session_store = getattr(self, "_session_store", None)
        if session_store is None:
            return [], False

        source = self.build_source(
            chat_id=account_id,
            chat_name=self._paired_accounts.get(account_id, account_id),
            chat_type="dm",
            user_id=account_id,
            user_name=self._paired_accounts.get(account_id, account_id),
        )
        session_key = build_session_key(
            source,
            group_sessions_per_user=bool(
                getattr(self.config, "extra", {}).get("group_sessions_per_user", True)
            ),
            thread_sessions_per_user=bool(
                getattr(self.config, "extra", {}).get("thread_sessions_per_user", False)
            ),
        )

        ensure_loaded = getattr(session_store, "_ensure_loaded", None)
        if ensure_loaded:
            ensure_loaded()
        entry = getattr(session_store, "_entries", {}).get(session_key)
        if entry is None:
            return [], False

        load_merged = getattr(session_store, "load_merged_transcript", None)
        if callable(load_merged):
            transcript = load_merged(entry)
        else:
            transcript = session_store.load_transcript(entry.session_id)
        history = self._transcript_to_history_items(transcript)
        before_ts = _parse_timestamp(frame.get("before_timestamp"))
        before_message_id = str(frame.get("before_message_id") or "").strip()
        if before_message_id:
            cursor_index = next(
                (
                    index
                    for index, item in enumerate(history)
                    if str(item.get("message_id") or "") == before_message_id
                    and (not before_ts or _parse_timestamp(item.get("timestamp")) == before_ts)
                ),
                None,
            )
            if cursor_index is not None:
                history = history[:cursor_index]
            elif before_ts:
                history = [
                    item for item in history
                    if _parse_timestamp(item.get("timestamp")) < before_ts
                ]
        elif before_ts:
            history = [
                item for item in history
                if _parse_timestamp(item.get("timestamp")) < before_ts
            ]

        limit = DEFAULT_HISTORY_LIMIT
        try:
            limit = int(frame.get("limit") or DEFAULT_HISTORY_LIMIT)
        except (TypeError, ValueError):
            limit = DEFAULT_HISTORY_LIMIT
        limit = max(1, min(limit, MAX_HISTORY_LIMIT))

        has_more = len(history) > limit
        return history[-limit:], has_more

    def _transcript_to_history_items(self, transcript: list[dict[str, Any]]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        pending_trace: list[dict[str, str]] = []

        for msg in transcript:
            role = str(msg.get("role") or "").lower()
            timestamp = str(
                msg.get("timestamp")
                or msg.get("created_at")
                or msg.get("time")
                or _utc_timestamp()
            )

            if role in ("tool", "system"):
                trace = self._trace_item_for_message(msg, len(pending_trace))
                if trace:
                    pending_trace.append(trace)
                continue

            if role == "session_meta":
                continue

            current_trace = self._trace_items_for_assistant(msg, timestamp)

            if role not in ("user", "assistant"):
                pending_trace.extend(current_trace)
                continue

            text = _history_text(msg.get("content"))
            if not text:
                pending_trace.extend(current_trace)
                continue

            if role == "user" and pending_trace and items:
                items[-1].setdefault("trace", []).extend(pending_trace)
                pending_trace = []

            message_id = str(
                msg.get("message_id")
                or msg.get("id")
                or f"history-{len(items)}"
            )
            item: dict[str, Any] = {
                "role": role,
                "content": text,
                "content_type": "text",
                "timestamp": timestamp,
                "message_id": message_id,
            }
            trace = pending_trace + current_trace
            if trace:
                item["trace"] = trace
                pending_trace = []
            items.append(item)

        if pending_trace and items:
            items[-1].setdefault("trace", []).extend(pending_trace)

        items.sort(key=lambda item: _parse_timestamp(item.get("timestamp")))
        return items

    def _trace_items_for_assistant(
        self,
        msg: dict[str, Any],
        timestamp: str,
    ) -> list[dict[str, str]]:
        trace: list[dict[str, str]] = []
        reasoning = self._reasoning_text(msg)
        if reasoning:
            trace.append({
                "trace_id": self._trace_id(msg, "reasoning", len(trace)),
                "kind": "reasoning",
                "title": "Reasoning",
                "content": reasoning,
                "timestamp": timestamp,
            })

        tool_calls = msg.get("tool_calls")
        if isinstance(tool_calls, list):
            for call in tool_calls:
                if not isinstance(call, dict):
                    continue
                trace.append({
                    "trace_id": self._trace_id(msg, "tool-call", len(trace), call),
                    "kind": "tool_call",
                    "title": f"Tool call: {self._tool_call_name(call)}",
                    "content": _pretty_json(call),
                    "timestamp": timestamp,
                })
        elif tool_calls:
            trace.append({
                "trace_id": self._trace_id(msg, "tool-call", len(trace)),
                "kind": "tool_call",
                "title": "Tool call",
                "content": _pretty_json(tool_calls),
                "timestamp": timestamp,
            })
        return trace

    def _trace_item_for_message(
        self,
        msg: dict[str, Any],
        index: int,
    ) -> Optional[dict[str, str]]:
        role = str(msg.get("role") or "").lower()
        timestamp = str(
            msg.get("timestamp")
            or msg.get("created_at")
            or msg.get("time")
            or _utc_timestamp()
        )
        content = _history_text(msg.get("content"))
        if role == "tool":
            if not content:
                content = _pretty_json({k: v for k, v in msg.items() if k != "role"})
            return {
                "trace_id": self._trace_id(msg, "tool-result", index),
                "kind": "tool_result",
                "title": str(msg.get("tool_name") or msg.get("name") or "Tool result"),
                "content": _pretty_json(content),
                "timestamp": timestamp,
            }
        if role == "system" and content:
            return {
                "trace_id": self._trace_id(msg, "system", index),
                "kind": "system",
                "title": "System",
                "content": content,
                "timestamp": timestamp,
            }
        return None

    def _reasoning_text(self, msg: dict[str, Any]) -> str:
        if msg.get("reasoning"):
            return _history_text(msg.get("reasoning"))
        if msg.get("reasoning_details"):
            return _pretty_json(msg.get("reasoning_details"))
        if msg.get("codex_reasoning_items"):
            return _pretty_json(msg.get("codex_reasoning_items"))
        return ""

    def _trace_id(
        self,
        msg: dict[str, Any],
        kind: str,
        index: int,
        detail: Optional[dict[str, Any]] = None,
    ) -> str:
        base = str(
            (detail or {}).get("id")
            or msg.get("tool_call_id")
            or msg.get("message_id")
            or msg.get("id")
            or msg.get("timestamp")
            or len(str(msg))
        )
        return f"{kind}-{base}-{index}"

    def _tool_call_name(self, call: dict[str, Any]) -> str:
        function = call.get("function")
        if isinstance(function, dict):
            name = function.get("name")
            if name:
                return str(name)
        return str(call.get("name") or call.get("tool_name") or call.get("type") or "tool")

    def _handle_pairs_list(self, frame: dict[str, Any]) -> None:
        pairs = frame.get("pairs")
        if not isinstance(pairs, list):
            backends = frame.get("backends") or []
            account_id = self._extract_account_id(frame)
            if isinstance(backends, list) and account_id:
                for backend in backends:
                    if not isinstance(backend, dict):
                        continue
                    if str(backend.get("backend_id") or "") != (self._backend_id or ""):
                        continue
                    self._paired_accounts[account_id] = str(
                        frame.get("terminal_label")
                        or backend.get("backend_label")
                        or account_id
                    )
            logger.info("[BosonRelay] Loaded %d paired account(s)", len(self._paired_accounts))
            return
        for pair in pairs:
            if not isinstance(pair, dict):
                continue
            if str(pair.get("backend_id") or self._backend_id or "") != (self._backend_id or ""):
                continue
            account_id = self._extract_account_id(pair)
            if not account_id:
                continue
            self._paired_accounts[account_id] = str(
                pair.get("terminal_label")
                or pair.get("app_label")
                or account_id
            )
        logger.info("[BosonRelay] Loaded %d paired account(s)", len(self._paired_accounts))

    def _extract_account_id(self, frame: dict[str, Any]) -> str:
        return str(
            frame.get("account_id")
            or frame.get("device_id")
            or frame.get("app_id")
            or frame.get("from_app_id")
            or frame.get("target_app_id")
            or frame.get("target_id")
            or frame.get("from")
            or ""
        )

    async def _send_recording_event(
        self,
        account_id: str,
        correlation: Optional[RecordingCorrelation],
        event: dict[str, Any],
    ) -> None:
        if correlation is None:
            return
        frame: dict[str, Any] = {
            "type": "recording_event",
            "account_id": account_id,
            "backend_id": self._backend_id or "",
            "recording_id": correlation.recording_id,
            "client_message_id": correlation.client_message_id,
            "event_id": f"recording-event-{secrets.token_hex(8)}",
            "kind": str(event.get("kind") or "subtask"),
            "title": str(event.get("title") or "录音子任务"),
            "content": str(event.get("content") or ""),
            "timestamp": _utc_timestamp(),
        }
        status = str(event.get("status") or "").strip()
        if status:
            frame["status"] = status
        data = event.get("data")
        if isinstance(data, dict):
            frame["data"] = data
        await self._send_json(frame)

    async def _send_json(self, frame: dict[str, Any]) -> None:
        ws = self._ws
        if ws is None or getattr(ws, "closed", False):
            raise RuntimeError("BosonRelay WebSocket is not connected")
        payload = json.dumps(frame, ensure_ascii=False, separators=(",", ":"))
        async with self._send_lock:
            await ws.send_str(payload)

    def _is_ws_open(self) -> bool:
        return self._ws is not None and not getattr(self._ws, "closed", False)

    def _build_pairing_uri(self) -> str:
        return "openclaw://connect?" + urlencode({
            "gateway": self.settings.gateway_url,
            "backendId": self._backend_id or "",
            "token": self._token,
            "platform": "hermes",
            "label": self.settings.label,
        })

    def _display_pairing_qr(self) -> None:
        if not self._backend_id or self._qr_printed_backend_id == self._backend_id:
            return
        self._qr_printed_backend_id = self._backend_id
        uri = self._build_pairing_uri()
        print()
        print("BosonRelay pairing URI:")
        print(uri)
        print()
        if qrcode is not None:
            try:
                qr = qrcode.QRCode(border=1)
                qr.add_data(uri)
                qr.make(fit=True)
                qr.print_ascii(invert=True)
                print()
            except Exception:
                logger.debug("[BosonRelay] Failed to render terminal QR", exc_info=True)
        logger.info("[BosonRelay] Pairing URI ready for backend %s", self._backend_id)
