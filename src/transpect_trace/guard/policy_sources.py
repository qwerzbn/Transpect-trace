"""Reviewed Python inputs shared by the two local content policy engines."""
from pathlib import Path


_SHARED = {
    "guard": ("policy_sources", "atomic_json", "claude_adapt", "desktop_service", "hub", "pipe",
              "policy", "detection", "wire", "codex_history_wire"),
    "protect": (
        "archive", "claude_wire", "codex_hook_gate", "collection", "content_dlp",
        "decision_policy", "desktop_bridge", "desktop_registration", "detection",
        "file_extract", "models", "native_collection", "record_evidence", "redact",
        "request_budget", "review_override", "semantic", "semantic_index",
        "semantic_registry", "semantic_runtime", "semantic_verifier", "session_state",
        "tool_policy", "window_cache", "wire_items", "zh_business", "zh_quantity",
    ),
    "observe": ("models", "protocol", "semantics"),
}
_CLIENT = {
    "claude": ("guard/claude_service", "protect/claude_policy"),
    "desktop": ("guard/desktop_adapt", "guard/desktop", "guard/native"),
}


def policy_sources(root: Path, client: str) -> list[Path]:
    """An explicit allowlist prevents local modules from silently joining a release."""
    package = root / "src" / "transpect_trace"
    shared = [package / folder / f"{module}.py"
              for folder, names in _SHARED.items() for module in names]
    return [*shared, *(package / f"{name}.py" for name in _CLIENT[client])]
