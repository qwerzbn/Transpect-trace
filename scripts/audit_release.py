"""Audit the explicit public file list without printing matched secret values."""
from __future__ import annotations

import argparse
import ast
from contextlib import ExitStack
import hashlib
from importlib.util import resolve_name
import json
from pathlib import Path
import re
import subprocess

from _build_support import ROOT
from _release_files import ReleaseInventory, staged_reader


MAX_FILE_SIZE = 1024 * 1024
PRIVATE_DIRECTORIES = {"artifacts", "runs", "reports", "build", "dist", ".external", ".venv", "__pycache__", "node_modules"}
PRIVATE_SUFFIXES = {".exe", ".dll", ".pyd", ".pdb", ".pyc", ".key", ".pem",
                    ".zip", ".xz", ".docx", ".pdf", ".enc", ".dpapi", ".sqlite",
                    ".db", ".onnx", ".safetensors"}
LOCAL_ONLY = {".codex/hooks.json", ".mcp.json", "scripts/local_workbench_mcp.py",
              "scripts/local_workbench_mcp.ps1", "scripts/local-workbench-requirements.txt"}
SOURCE_SUFFIXES = {".py", ".c", ".cpp", ".h", ".ps1", ".bat", ".sh", ".yml", ".yaml"}
PATTERNS = {
    "private_key_block": re.compile(r"^-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----$", re.M),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})\b"),
    "provider_token": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{24,}\b"),
    "stripe_live_key": re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,}\b"),
    "google_api_key": re.compile(r"\bAIza[A-Za-z0-9_-]{35}\b"),
}


def _new_sources(root: Path) -> set[str]:
    """Detect pending source files by name only. Never open local-only files."""
    names = subprocess.check_output([
        "git", "-C", str(root), "ls-files", "--others", "--exclude-standard", "-z",
        "--", "src", "native", "scripts", "tests", "web", ".github/workflows",
    ]).decode("utf-8").split("\0")
    return {name for name in names if name and name.casefold() not in LOCAL_ONLY
            and (Path(name).suffix.lower() in SOURCE_SUFFIXES
                 or name.startswith(("web/", "tests/fixtures/semantic_cpu/"))
                 or (name.startswith("tests/fixtures/") and Path(name).suffix.lower() == ".json"))}


def _missing_imports(name: str, source: str, files: frozenset[str]) -> list[dict]:
    """Check explicit package imports, including function-local optional imports.

    Work from the selected blob only. Importing user code here would silently
    resolve missing modules against the developer's editable installation.
    """
    package = name[4:].rsplit("/", 1)[0].replace("/", ".")
    try:
        tree = ast.parse(source, filename=name)
    except SyntaxError:
        return [{"path": name, "reason": "invalid_python_source"}]
    dependencies = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            dependencies.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            try:
                dependencies.add(resolve_name("." * node.level + node.module, package))
            except ImportError:
                return [{"path": name, "reason": "invalid_relative_import"}]
    issues = []
    for module in sorted(dependencies):
        if module == "transpect_trace" or module.startswith("transpect_trace."):
            base = "src/" + module.replace(".", "/")
            if base + ".py" not in files and base + "/__init__.py" not in files:
                issues.append({"path": name, "reason": "missing_package_import", "module": module})
    return issues


def audit(root: Path = ROOT, working_tree: bool = False) -> dict:
    root = root.resolve()
    scope = "working tree" if working_tree else "Git index"
    try:
        inventory = ReleaseInventory.read(root, staged_manifest=not working_tree)
    except (KeyError, ValueError, TypeError):
        return {"passed": False, "files": 0, "bytes": 0, "scope": scope,
                "issues": [{"path": "release-files.json", "reason": "invalid_release_manifest"}]}
    issues = []
    total = 0
    candidates = inventory.paths.union(inventory.index_blobs)
    if working_tree:
        candidates = candidates.union(_new_sources(root))
    with ExitStack() as stack:
        indexed = None if working_tree else stack.enter_context(staged_reader(root))
        for name in sorted(candidates):
            path = root / name
            fixture = inventory.binary_fixtures.get(name)
            if name not in inventory.paths:
                if working_tree and name in inventory.index_blobs:
                    # A pending deletion leaves the index intact. A dangling link still exists.
                    try:
                        path.lstat()
                    except FileNotFoundError:
                        continue
                reason = "not_in_release_allowlist"
            elif indexed is not None and name in inventory.non_regular_entries:
                reason = "non_regular_index_entry"
            elif indexed is None and (not path.resolve().is_relative_to(root) or path.is_symlink()):
                reason = "outside_release_root"
            elif indexed is None and not path.is_file():
                reason = "missing_release_file"
            elif (name.casefold() in LOCAL_ONLY or
                  any(part in PRIVATE_DIRECTORIES or part.startswith(".env") for part in Path(name.casefold()).parts)):
                reason = "private_or_generated_asset"
            elif fixture is not None and path.suffix.lower() not in {".docx", ".pptx", ".xlsx"}:
                reason = "invalid_binary_fixture_type"
            elif fixture is None and path.suffix.lower() in PRIVATE_SUFFIXES:
                reason = "private_or_generated_asset"
            elif indexed is not None and name not in inventory.index_blobs:
                reason = "release_file_not_staged"
            else:
                reason = None
            if reason:
                issues.append({"path": name, "reason": reason})
                continue

            if indexed is not None:
                size, raw = indexed(inventory.index_blobs[name], MAX_FILE_SIZE)
            else:
                with path.open("rb") as source:
                    raw = source.read(MAX_FILE_SIZE + 1)
                size = path.stat().st_size
            total += size
            if raw is None or size > MAX_FILE_SIZE or len(raw) > MAX_FILE_SIZE:
                issues.append({"path": name, "reason": "unexpected_large_file"})
            elif fixture is not None:
                if hashlib.sha256(raw).hexdigest() != fixture:
                    issues.append({"path": name, "reason": "binary_fixture_digest_mismatch"})
            else:
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    issues.append({"path": name, "reason": "non_text_asset"})
                    continue
                issues.extend({"path": name, "reason": rule}
                              for rule, pattern in PATTERNS.items() if pattern.search(text))
                if name.startswith("src/transpect_trace/") and name.endswith(".py"):
                    issues.extend(_missing_imports(name, text, inventory.paths))
    return {"passed": not issues, "files": len(inventory.paths), "bytes": total, "issues": issues,
            "scope": f"{scope} only; static package imports and heuristic secret scan"}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path)
    parser.add_argument('--working-tree',action='store_true',help='Inspect pending source changes without staging them.')
    args=parser.parse_args();result=audit(working_tree=args.working_tree)
    if args.output:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,indent=2))
    if not result["passed"]:raise SystemExit(1)


if __name__=="__main__":main()
