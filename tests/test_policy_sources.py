"""Only inspect project source bytes and ASTs. Never load or run a client."""
import ast
import importlib.util
from pathlib import Path
import shutil

import pytest

from transpect_trace.guard import claude_service, desktop_service
from transpect_trace.guard.policy_sources import policy_sources


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("client", ["claude", "desktop", "agent"])
def test_policy_source_inventory_covers_static_imports(client):
    files = policy_sources(ROOT, client)
    modules = {".".join(p.relative_to(ROOT / "src").with_suffix("").parts): p for p in files}
    assert len(files) == len(modules)
    for module, path in modules.items():
        if ".guard." in module and path.stem not in {"pipe", "policy", "wire", "detection", "codex_history_wire"}:
            continue
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.ImportFrom):
                base = importlib.util.resolve_name("." * node.level + (node.module or ""),
                                                   module.rsplit(".", 1)[0])
                names = [base] if node.module else [base + "." + n.name for n in node.names]
            elif isinstance(node, ast.Import):
                names = [n.name for n in node.names]
            else:
                continue
            for name in names:
                if name.startswith("transpect_trace."):
                    assert name in modules, (module, name)


def test_file_precheck_digest_is_bound_only_to_claude():
    path = "src/transpect_trace/protect/claude_precheck.py"
    digest = claude_service.common.normalized_sha256(ROOT / path)
    assert claude_service.auto_adapt_source_hashes(ROOT)[path] == digest
    assert claude_service.acceptance_source_hashes(ROOT)[path] == digest
    assert path not in desktop_service.auto_adapt_source_hashes(ROOT)


def test_checked_policy_paths_are_shared_and_change_digests(tmp_path):
    funcs = [claude_service.auto_adapt_source_hashes, claude_service.acceptance_source_hashes,
             desktop_service.auto_adapt_source_hashes]
    # Exercise the inventories using only file hashes. No probe is invoked.
    results = [fn(ROOT) for fn in funcs]
    shared = set.intersection(*(set(m) for m in results))
    for path in ("guard/policy_sources.py", "guard/atomic_json.py", "guard/hub.py",
                 "guard/detection.py", "guard/pipe.py", "protect/file_extract.py",
                 "protect/codex_hook_gate.py", "protect/native_collection.py",
                 "protect/decision_policy.py", "protect/request_budget.py",
                 "protect/zh_business.py", "protect/zh_quantity.py", "protect/tool_policy.py",
                 "protect/tool_exec.py", "protect/tool_upload.py"):
        assert "src/transpect_trace/" + path in shared
    for hashes in results:
        assert all("proxy" not in Path(name).stem for name in hashes)
    for name in set.union(*(set(m) for m in results)):
        if not (ROOT / name).is_file():
            continue
        assert (tmp_path / name).resolve().is_relative_to(tmp_path.resolve())
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, tmp_path / name)
    changed = {"src/transpect_trace/protect/" + file
               for file in ("zh_quantity.py", "tool_exec.py", "tool_upload.py", "native_collection.py")}
    for name in changed:
        (tmp_path / name).write_text("# synthetic change\n", encoding="utf8")
    for fn, previous in zip(funcs, results):
        current = fn(tmp_path)
        assert current.keys() == previous.keys()
        assert {k for k in previous if previous[k] != current[k]} == changed
