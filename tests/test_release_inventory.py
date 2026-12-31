"""Public release checks must scan staged bytes even when the working file differs."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import package_desktop_vm_source
from audit_release import MAX_FILE_SIZE, audit
from check_repository import check_wheel


def test_distribution_and_launchers_use_local_hooks_only():
    """Check the shipped sources and both startup routes, without launching a client."""
    manifest = json.loads((ROOT / "release-files.json").read_text(encoding="utf-8"))
    files = set(manifest["files"])
    required = {
        "scripts/claude_guard.py", "scripts/desktop_guard.py",
        "scripts/evaluate_gateway_hook.py", "src/transpect_trace/protect/native_collection.py",
        "src/transpect_trace/protect/tool_exec.py", "src/transpect_trace/protect/desktop_bridge.py",
    }
    assert required <= files
    assert "scripts/install_codex_managed_gate.ps1" not in files
    assert ".codex/hooks.json" not in files
    for path in ("scripts/guard-service.bat", "scripts/start.sh", "scripts/guard_hub.py",
                 "scripts/desktop_guard.py", "scripts/install_guard_hub.ps1"):
        source = (ROOT / path).read_text(encoding="utf-8").casefold()
        assert all(item not in source for item in (
            "install_codex_hook_gate", "install_codex_managed_gate", "userpromptsubmit",
            "codex_gate_service", "hooks.json",
        )), path
    assert not [p for p in files if "proxy" in Path(p).stem.lower()]
    launcher = (ROOT / "scripts" / "start.sh").read_text(encoding="utf-8")
    assert "launcher=scripts/claude_guard.py" in launcher
    assert "launcher=scripts/desktop_guard.py" in launcher
    for name in ("pyproject.toml", "uv.lock", "scripts/start.sh", ".github/workflows/python-checks.yml"):
        source = (ROOT / name).read_text(encoding="utf-8").lower()
        assert all(token not in source for token in ("mitmproxy", "mitmdump", "claude-proxy")), name


def test_staged_and_working_tree_release_checks(tmp_path):
    def git(*args):
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True)

    git("init", "--quiet")
    fixture = bytes(range(256))
    (tmp_path / "fixture.docx").write_bytes(fixture)
    (tmp_path / "large.txt").write_bytes(b"x" * (MAX_FILE_SIZE + 1))
    sample = "\n".join(("ghp_" + "a" * 36, "rk_live_" + "b" * 32, "AIza" + "c" * 35))
    (tmp_path / "public notes.txt").write_text(sample, encoding="utf-8")
    manifest = {"files": ["large.txt", "public notes.txt", "release-files.json", "later.txt"],
                "binary_fixtures": {"fixture.docx": hashlib.sha256(fixture).hexdigest()}}
    (tmp_path / "release-files.json").write_text(json.dumps(manifest), encoding="utf-8")
    git("add", "--", ".")
    for name in ("large.txt", "public notes.txt", "later.txt"):
        (tmp_path / name).write_text("publishable", encoding="utf-8")

    assert audit(tmp_path)["issues"] == [
        {"path": "large.txt", "reason": "unexpected_large_file"},
        {"path": "later.txt", "reason": "release_file_not_staged"},
        {"path": "public notes.txt", "reason": "github_token"},
        {"path": "public notes.txt", "reason": "stripe_live_key"},
        {"path": "public notes.txt", "reason": "google_api_key"},
    ]
    assert audit(tmp_path, working_tree=True)["passed"]
    git("add", "--", ".")
    assert audit(tmp_path)["passed"]

    # Default release checks must use the authorization list from the same
    # Git snapshot as the bytes being scanned.
    manifest["files"].append("never-staged.py")
    (tmp_path / "release-files.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert audit(tmp_path)["passed"]
    assert audit(tmp_path, working_tree=True)["issues"] == [
        {"path": "never-staged.py", "reason": "missing_release_file"}
    ]

    # Windows may check out a Git symlink as plain text. The index mode is authoritative.
    oid = subprocess.check_output(["git", "-C", str(tmp_path), "rev-parse", ":later.txt"], text=True).strip()
    git("update-index", "--cacheinfo", f"120000,{oid},later.txt")
    assert audit(tmp_path)["issues"] == [{"path": "later.txt", "reason": "non_regular_index_entry"}]


@pytest.fixture
def source_tree(tmp_path):
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    manifest = tmp_path / "release-files.json"

    def write_manifest(*files):
        manifest.write_text(json.dumps({"files": [manifest.name, *files]}), encoding="utf-8")

    write_manifest()
    return write_manifest


def test_project_hook_configuration_cannot_ship(tmp_path, source_tree):
    path = tmp_path / ".codex" / "hooks.json"
    path.parent.mkdir()
    path.write_text("{}", encoding="utf-8")
    source_tree(".codex/hooks.json")
    assert audit(tmp_path, working_tree=True)["issues"] == [
        {"path": ".codex/hooks.json", "reason": "private_or_generated_asset"}
    ]


def test_working_tree_removal_requires_deleting_both_file_and_manifest_entry(tmp_path, source_tree):
    note = tmp_path / "obsolete.md"
    note.write_text("ghp_" + "a" * 36, encoding="utf-8")
    source_tree(note.name)
    subprocess.run(["git", "-C", str(tmp_path), "add", "--", "."], check=True)

    source_tree()
    assert audit(tmp_path, working_tree=True)["issues"] == [
        {"path": note.name, "reason": "not_in_release_allowlist"}
    ]
    note.unlink()
    assert audit(tmp_path, working_tree=True)["passed"]
    assert audit(tmp_path)["issues"] == [{"path": note.name, "reason": "github_token"}]

    source_tree(note.name)
    assert audit(tmp_path, working_tree=True)["issues"] == [
        {"path": note.name, "reason": "missing_release_file"}
    ]


def test_pending_code_cannot_hide_behind_an_old_allowlist(tmp_path, source_tree):
    for name in ("src/transpect_trace/protect/window_cache.py", "tests/test_new.py",
                 "native/guard/example.c", "scripts/new_check.py", "tests/fixtures/new_set.json"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text("", encoding="utf-8")
    issues = audit(tmp_path, working_tree=True)["issues"]
    assert {issue["path"] for issue in issues} == {
        "src/transpect_trace/protect/window_cache.py", "tests/test_new.py",
        "native/guard/example.c", "scripts/new_check.py", "tests/fixtures/new_set.json",
    }
    assert all(issue["reason"] == "not_in_release_allowlist" for issue in issues)


def test_monitor_sources_and_runtime_assets_require_release_entries(tmp_path, source_tree, monkeypatch):
    files = ("web/package-lock.json", "web/build.mjs", "web/src/app.tsx", "web/static/app.js")
    dependency = "web/node_modules/react/index.js"
    (tmp_path / ".gitignore").write_text("/web/node_modules/\n", encoding="utf-8")
    for name in (*files, dependency):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")

    assert audit(tmp_path, working_tree=True)["issues"] == [
        {"path": name, "reason": "not_in_release_allowlist"} for name in sorted(files)
    ]
    source_tree(*files)
    assert audit(tmp_path, working_tree=True)["passed"]
    source_tree(*files, dependency)
    assert audit(tmp_path, working_tree=True)["issues"] == [
        {"path": dependency, "reason": "private_or_generated_asset"}
    ]

    monkeypatch.setattr(package_desktop_vm_source, "ROOT", tmp_path)
    assert package_desktop_vm_source.sources() == [tmp_path / "web/static/app.js"]


def test_required_imports_are_checked_without_loading_local_modules(tmp_path, source_tree):
    module = "src/transpect_trace/protect/basic.py"
    path = tmp_path / module
    path.parent.mkdir(parents=True)
    source_tree(module)
    path.write_text("def prepare():\n    from .window_cache import WindowEvidenceCache\n"
                    "    import transpect_trace.guard.policy\n", encoding="utf-8")
    assert audit(tmp_path, working_tree=True)["issues"] == [
        {"path": module, "reason": "missing_package_import", "module": "transpect_trace.guard.policy"},
        {"path": module, "reason": "missing_package_import", "module": "transpect_trace.protect.window_cache"},
    ]


def test_private_workbench_files_are_ignored_locally_and_prohibited_in_release(tmp_path, source_tree):
    local = [".mcp.json", "scripts/local_workbench_mcp.py", "scripts/local_workbench_mcp.ps1",
             "scripts/local-workbench-requirements.txt"]
    (tmp_path / "scripts").mkdir()
    for name in local:
        (tmp_path / name).write_bytes(b"\xff")
    assert audit(tmp_path, working_tree=True)["passed"]
    source_tree(*local)
    assert audit(tmp_path, working_tree=True)["issues"] == [
        {"path": name, "reason": "private_or_generated_asset"} for name in sorted(local)
    ]


def test_python_wheel_must_match_release_package(tmp_path, source_tree):
    source_tree("src/transpect_trace/__init__.py", "src/transpect_trace/protect/window_cache.py")
    wheel = tmp_path / "fixture.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("transpect_trace/__init__.py", "")
        z.writestr("transpect_trace-1.dist-info/METADATA", "")
        z.writestr("transpect_trace/other.py", "")
    result = check_wheel(wheel, root=tmp_path)
    assert not result["passed"]
    assert result["missing_members"] == ["transpect_trace/protect/window_cache.py"]
    assert result["forbidden_members"] == ["transpect_trace/other.py"]


@pytest.mark.skipif(os.name != "nt", reason="local encrypted archives use Windows DPAPI")
def test_clean_allowlisted_export_initializes_both_basic_policy_factories(tmp_path):
    """Use only exported sources. Initializing policy objects never starts a client or service."""
    manifest = json.loads((ROOT / "release-files.json").read_text(encoding="utf-8"))
    for name in manifest["files"]:
        if not name.startswith("src/transpect_trace/") or not name.endswith(".py"):
            continue
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    environment = {k: v for k, v in os.environ.items()
                   if not k.upper().startswith(("TRANSPECT_", "TTRACE_", "PYTHONPATH"))}
    environment["LOCALAPPDATA"] = str(tmp_path / "local")
    subprocess.run([sys.executable, "-I", "-B", "-c", """
from pathlib import Path
import sys
src = Path.cwd() / "src"
sys.path.insert(0, str(src))
class NoModel:
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in {"numpy", "onnxruntime", "tokenizers", "sentence_transformers"}:
            raise AssertionError(f"basic edition imported {fullname}")
sys.meta_path.insert(0, NoModel())
from transpect_trace.guard.desktop_service import create_desktop_engine
from transpect_trace.protect.claude_policy import create_claude_engine
from transpect_trace.protect.codex_hook_gate import GateConfig
root = Path.cwd() / "isolated"
config = GateConfig(mode="enforce", archive_directory=root / "archive",
                    audit_file=root / "audit.jsonl", registration_directory=None)
for engine in [create_desktop_engine(config), create_claude_engine(root / "claude", semantic_mode="off")]:
    assert engine.gate._engine.semantic_runtime is None
    assert engine.gate._engine.inspect_text("Ordinary project notes.").decision == "ALLOW"
for name, module in sys.modules.items():
    if name == "transpect_trace" or name.startswith("transpect_trace."):
        assert Path(module.__file__).resolve().is_relative_to(src.resolve()), name
"""], cwd=tmp_path, env=environment, check=True, timeout=60)
