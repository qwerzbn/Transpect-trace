"""Reviewed Python inputs shared by the two local content policy engines."""
from pathlib import Path


LOCAL_HOOK_BOUNDARY = (False, "本地 Hook 仅检查已接入的请求，工具运行后的网络出口未独立验收")


_SHARED = {
    "guard": ("policy_sources", "atomic_json", "clients", "claude_adapt",
              "desktop_service", "desktop_upload", "hub", "pipe",
              "policy", "detection", "wire", "codex_history_wire"),
    "protect": (
        "agent_policy", "archive", "archive_extract", "claude_wire", "codex_hook_gate", "collection", "content_dlp",
        "decision_policy", "desktop_bridge", "desktop_registration", "detection",
        "file_extract", "file_limits", "file_worker", "hook_forms", "large_file", "local_ocr", "models",
        "multi_wire", "native_collection", "record_evidence", "redact",
        "request_budget", "semantic", "semantic_index",
        "semantic_registry", "semantic_runtime", "semantic_verifier", "session_state",
        "text_extract", "tool_exec", "tool_policy", "tool_upload", "window_cache", "wire_items",
        "zh_business", "zh_quantity",
    ),
    "observe": ("models", "protocol", "semantics"),
}
_CLIENT = {
    "claude": ("guard/claude_service", "protect/claude_policy", "protect/claude_precheck"),
    "desktop": ("guard/desktop_adapt", "guard/desktop", "guard/native"),
    "agent": ("guard/agent_adapt", "guard/agent_service", "guard/native"),
}


def policy_sources(root: Path, client: str) -> list[Path]:
    """An explicit allowlist prevents local modules from silently joining a release."""
    package = root / "src" / "transpect_trace"
    shared = [package / folder / f"{module}.py"
              for folder, names in _SHARED.items() for module in names]
    return [*shared, *(package / f"{name}.py" for name in _CLIENT[client])]
