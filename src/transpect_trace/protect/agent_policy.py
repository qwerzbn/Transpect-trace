"""Shared local DLP policy engine factory for multi-provider native AI agents."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Iterable

from ..guard.clients import MULTI_PROVIDER_FORMATS

if TYPE_CHECKING:
    from .native_collection import NativeCollectionEngine
    from .semantic_runtime import SemanticRuntime


def _env_path(names: tuple[str, ...]) -> Path | None:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return Path(value)
    return None


def _env_str(names: tuple[str, ...]) -> str:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def create_agent_engine(
    client_name: str,
    run_dir: Path,
    *,
    allowed_formats: frozenset[str] | None = None,
    content_index_file: Path | None = None,
    semantic_index_directory: Path | None = None,
    semantic_mode: str | None = None,
    semantic_enforced_scopes: Iterable[str] | None = None,
    semantic_model_dir: Path | None = None,
    semantic_backend: str | None = None,
    semantic_thresholds_file: Path | None = None,
    semantic_runtime: SemanticRuntime | None = None,
    enable_window_cache: bool = True,
    plaintext_archive: bool = False,
) -> NativeCollectionEngine:
    """Create one local enforce-mode DLP engine for any registered AI client."""
    from .codex_hook_gate import GateConfig
    from .native_collection import NativeCollectionEngine
    from .request_budget import CLAUDE_REQUEST_LIMITS

    prefix = f"TRANSPECT_{client_name.upper().replace('-', '_')}"
    resolved_content_index = (
        content_index_file
        if content_index_file is not None
        else _env_path((f"{prefix}_CONTENT_INDEX", "TRANSPECT_AGENT_CONTENT_INDEX"))
    )
    resolved_semantic_dir = (
        semantic_index_directory
        if semantic_index_directory is not None
        else _env_path((f"{prefix}_SEMANTIC_INDEX_DIR", "TRANSPECT_AGENT_SEMANTIC_INDEX_DIR"))
    )
    resolved_semantic_mode = (
        semantic_mode
        if semantic_mode is not None
        else (_env_str((f"{prefix}_SEMANTIC_MODE", "TRANSPECT_AGENT_SEMANTIC_MODE"))
              or (semantic_runtime.mode if semantic_runtime is not None else "off"))
    )
    resolved_model_dir = (
        semantic_model_dir
        if semantic_model_dir is not None
        else _env_path((f"{prefix}_SEMANTIC_MODEL_DIR", "TRANSPECT_AGENT_SEMANTIC_MODEL_DIR"))
    )
    if semantic_enforced_scopes is None:
        scope_value = _env_str((f"{prefix}_SEMANTIC_ENFORCED_SCOPES",
                                "TRANSPECT_AGENT_SEMANTIC_ENFORCED_SCOPES"))
        if scope_value:
            resolved_scopes = GateConfig._names(json.loads(scope_value), ())
        else:
            resolved_scopes = (semantic_runtime.enforced_scopes
                               if semantic_runtime is not None else frozenset())
    else:
        if isinstance(semantic_enforced_scopes, str):
            raise ValueError("semantic_enforced_scopes must be an iterable of scope names")
        resolved_scopes = frozenset(semantic_enforced_scopes)
    resolved_thresholds = (
        semantic_thresholds_file
        if semantic_thresholds_file is not None
        else _env_path((f"{prefix}_SEMANTIC_THRESHOLDS_FILE", "TRANSPECT_AGENT_SEMANTIC_THRESHOLDS_FILE"))
    )
    resolved_backend = (
        semantic_backend
        if semantic_backend is not None
        else _env_str((f"{prefix}_SEMANTIC_BACKEND", "TRANSPECT_AGENT_SEMANTIC_BACKEND"))
        or "onnxruntime"
    )

    config = GateConfig(
        mode="enforce",
        archive_directory=run_dir / "archive",
        audit_file=run_dir / "audit.jsonl",
        registration_directory=None,
        review_override_ttl_seconds=0,
        collection_file=run_dir / "collection.jsonl",
        redact_on_block=False,
        content_index_file=resolved_content_index,
        semantic_index_directory=resolved_semantic_dir,
        semantic_mode=resolved_semantic_mode,
        semantic_enforced_scopes=frozenset(resolved_scopes),
        semantic_model_dir=resolved_model_dir,
        semantic_backend=resolved_backend,
        semantic_thresholds_file=resolved_thresholds,
        enable_window_cache=enable_window_cache,
        plaintext_archive=plaintext_archive,
    )
    engine = NativeCollectionEngine(
        config,
        request_limits=CLAUDE_REQUEST_LIMITS,
        archive_full_body=True,
        shared_request_archive=True,
        allowed_formats=MULTI_PROVIDER_FORMATS if allowed_formats is None else allowed_formats,
        scrub_denied_history=True,
        semantic_runtime=semantic_runtime if resolved_semantic_mode != "off" else None,
    )
    engine.concurrent_safe = True
    return engine
