"""Explicit registration manifest for protected internal documents.

Only documents explicitly registered by the user/controller enter the semantic
reference corpus. Arbitrary workspace directories are never scanned or treated
as confidential by default.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from .archive import MAX_SNAPSHOT_BYTES

REGISTRY_SCHEMA = "transpect.protect.semantic-registry/1.0"
_DOC_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}\Z")
_SCOPE_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,64}\Z")
_SENSITIVITIES = frozenset(("INTERNAL", "CONFIDENTIAL", "SECRET"))


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate registry JSON key: {key}")
        result[key] = value
    return result


def _private_file(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise ValueError("registered document path must be a relative path")
    target = (root / relative).resolve(strict=True)
    if not target.is_relative_to(root):
        raise ValueError("registered document path escapes registry root")
    if not target.is_file() or target.stat().st_size > MAX_SNAPSHOT_BYTES:
        raise ValueError("registered document is missing or exceeds size limit")
    return target


@dataclass(frozen=True)
class SemanticDocumentSpec:
    """Explicit registration metadata for one protected internal document."""

    doc_id: str
    version: str
    sensitivity: str
    scope: tuple[str, ...]
    path: str
    source_sha256: str


@dataclass(frozen=True)
class SemanticRegistryManifest:
    """Validated snapshot of explicitly registered protected documents."""

    schema: str
    registry_version: str
    documents: tuple[SemanticDocumentSpec, ...]
    source_hashes: dict[str, str]


def load_registry_manifest(
    directory: Path,
    *,
    manifest_name: str = "semantic-registry.json",
) -> tuple[SemanticRegistryManifest, dict[str, tuple[SemanticDocumentSpec, bytes]]]:
    """Load and validate an explicit semantic registration directory."""
    root = Path(directory).resolve(strict=True)
    manifest_file = _private_file(root, manifest_name)
    manifest_bytes = manifest_file.read_bytes()
    if len(manifest_bytes) > 1024 * 1024:
        raise ValueError("semantic registry manifest exceeds 1 MiB limit")

    raw = json.loads(manifest_bytes, object_pairs_hook=_no_duplicate_keys)
    if not isinstance(raw, dict) or raw.get("schema") != REGISTRY_SCHEMA:
        raise ValueError("unsupported semantic registry schema")
    allowed_top = {"schema", "documents"}
    unknown = set(raw) - allowed_top
    if unknown:
        raise ValueError(f"unknown semantic registry fields: {sorted(unknown)}")
    docs_raw = raw.get("documents")
    if not isinstance(docs_raw, list) or len(docs_raw) > 4096:
        raise ValueError("semantic registry documents must be a list (<= 4096)")

    seen_ids: set[str] = set()
    used_files: set[Path] = {manifest_file}
    source_hashes: dict[str, str] = {
        manifest_name: hashlib.sha256(manifest_bytes).hexdigest()
    }
    specs: list[SemanticDocumentSpec] = []
    loaded: dict[str, tuple[SemanticDocumentSpec, bytes]] = {}

    for entry in docs_raw:
        if not isinstance(entry, dict):
            raise ValueError("invalid semantic document entry")
        required = {"doc_id", "version", "sensitivity", "scope", "path"}
        if set(entry) != required:
            raise ValueError(f"semantic document entry must contain exactly {sorted(required)}")
        doc_id = entry["doc_id"]
        version = entry["version"]
        sensitivity = entry["sensitivity"]
        scope = entry["scope"]
        rel_path = entry["path"]
        if not isinstance(doc_id, str) or not _DOC_ID_RE.fullmatch(doc_id):
            raise ValueError(f"invalid doc_id: {doc_id!r}")
        if doc_id in seen_ids:
            raise ValueError(f"duplicate doc_id: {doc_id}")
        if not isinstance(version, str) or not 1 <= len(version) <= 64:
            raise ValueError(f"invalid version for {doc_id}")
        if not isinstance(sensitivity, str) or sensitivity not in _SENSITIVITIES:
            raise ValueError(f"invalid sensitivity for {doc_id}: {sensitivity!r}")
        if (
            not isinstance(scope, list)
            or not 1 <= len(scope) <= 32
            or any(not isinstance(s, str) or not _SCOPE_RE.fullmatch(s) for s in scope)
        ):
            raise ValueError(f"invalid scope for {doc_id}")

        target = _private_file(root, rel_path)
        if target in used_files:
            raise ValueError(f"duplicate or overlapping path: {rel_path}")
        used_files.add(target)
        data = target.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        source_hashes[rel_path] = sha
        seen_ids.add(doc_id)

        spec = SemanticDocumentSpec(
            doc_id=doc_id,
            version=version,
            sensitivity=sensitivity,
            scope=tuple(sorted(set(scope))),
            path=rel_path,
            source_sha256=sha,
        )
        specs.append(spec)
        loaded[doc_id] = (spec, data)

    digest = hashlib.sha256(
        json.dumps(source_hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    manifest = SemanticRegistryManifest(
        schema=REGISTRY_SCHEMA,
        registry_version=f"semreg/1:{digest[:24]}",
        documents=tuple(specs),
        source_hashes=source_hashes,
    )
    return manifest, loaded
