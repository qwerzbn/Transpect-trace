"""Pre-execution decisions shared by the Codex and Claude guards.

The client guard reports a pending CreateProcessW of the backend (shell
commands, MCP servers, helpers) before the process exists. A command is denied
when it carries a secret itself, or when it would send data out of the process
while touching a sensitive path or a file whose content the DLP engine flags.
Everything else runs. This is a pre-execution command/file check, not a socket
boundary: computed payloads, later file changes and unobserved descendants can
bypass it. The model-request gate separately inspects what reaches the model.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from itertools import chain
import json
import ntpath
import os
from pathlib import Path
import re
import stat
import threading
import time

from .content_dlp import inspect_safely
from .file_limits import (LARGE_TEXT_MAX_BYTES, STANDARD_FILE_BYTES, file_inspection_seconds,
                          is_large_text_name)
from .request_budget import DEADLINE, DEFAULT_REQUEST_LIMITS, clamp_deadline
from .tool_upload import other_transfer_commands, upload_references

SCHEMA = "transpect.desktop-guard.tool-exec/1.0"
MAX_FILE_BYTES = STANDARD_FILE_BYTES
MAX_TOTAL_BYTES = 2 * STANDARD_FILE_BYTES
_LOCAL_READ_LIMIT = 4 * 1024 * 1024
_TEXT_EXTENDED_AT = 4 * 1024 * 1024
MAX_FILES = 16
# A concurrent controller must not hold one 100 MiB snapshot per pipe worker.
_LARGE_UPLOAD_SLOT = threading.BoundedSemaphore(1)
_TOKEN = re.compile(r"""[^\s"'`;|&(){}<>,]+""")
_SKIP_SUFFIXES = {".exe", ".dll", ".sys", ".msi", ".com", ".bat", ".cmd"}
_FILE_ARGUMENT = re.compile(
    r"""(?ix)(?:^|\s)(?:--upload-file|--post-file|--body-file|-InFile|(?-i:-T))(?=[=\s:'"]|$)"""
    r"""|(?:^|\s)(?:--data(?:-binary|-ascii)?|--json|(?-i:-d))[\s=]*["']?@"""
    r"""|(?:^|\s)(?:--form|(?-i:-F))[\s=]*["']?[^\s=]+=(@|<)"""
    r"""|(?:^|\s)--data-urlencode[\s=]*["']?[^\s=@]*@""")
_FILE_API = re.compile(
    r"(?i)\b(?:open|readFile(?:Sync)?|createReadStream|UploadFile(?:Async)?|ReadAllBytes|"
    r"ReadAllText|OpenRead)\s*\(|\b(?:scp|rsync)(?:\.exe)?\s+")
_COPY_HELP = re.compile(r"""(?i)\s*(?:rsync|scp)(?:\.exe)?\s+(?:--help|--version|-V)\s*""")


def _unescaped(text: str) -> str:
    # JSON decoding already restored Windows path separators. Collapsing a
    # second pair would turn a UNC source into a different, local file.
    return re.sub(r"\\([\"'])", r"\1", text)


# Programs that run their arguments as a command or move data over the network.
_COMMAND_PROGRAMS = {
    "pwsh", "powershell", "powershell_ise", "cmd", "bash", "sh", "zsh", "dash", "wsl",
    "python", "python3", "pythonw", "py", "node", "deno", "bun", "ruby", "perl", "php",
    "cscript", "wscript", "mshta", "rundll32", "regsvr32", "msiexec",
    "curl", "wget", "scp", "sftp", "ftp", "tftp", "ssh", "rsync", "git", "nc", "ncat",
    "netcat", "telnet", "socat", "certutil", "bitsadmin", "robocopy", "xcopy", "copy",
}


def is_command_program(program: str) -> bool:
    name = ntpath.basename(program).lower()
    for suffix in (".exe", ".com", ".bat", ".cmd"):
        if name.endswith(suffix):
            name = name[:-len(suffix)]
    return name in _COMMAND_PROGRAMS or re.fullmatch(r"python[\d.]*", name) is not None


def _program(command: str) -> str:
    """First argument of a Windows command line, honouring a quoted path."""
    command = command.lstrip()
    if command.startswith('"'):
        end = command.find('"', 1)
        return command[1:end] if end > 0 else command[1:]
    return command.split(maxsplit=1)[0] if command else ""


def parse_payload(payload: str) -> dict[str, str]:
    """Both native clients encode absent Windows arguments as empty strings."""
    def unique(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("duplicate tool.exec field")
        return fields

    value = json.loads(payload, object_pairs_hook=unique)
    if not isinstance(value, dict) or value.keys() != {"application", "command_line", "cwd"}:
        raise ValueError("invalid tool.exec fields")
    if any(not isinstance(item, str) or re.search(r"[\0\ud800-\udfff]", item)
           for item in value.values()):
        raise ValueError("invalid tool.exec string")
    if not (value["application"].strip() or value["command_line"].strip()):
        raise ValueError("empty tool.exec launch")
    return value


def _launch(payload: str):
    request = parse_payload(payload)
    command = request["command_line"] or request["application"]
    program = ntpath.basename(request["application"] or _program(command))
    executes = is_command_program(program)
    cwd = request["cwd"]
    explicit = upload_references(_unescaped(command), cwd) if executes else []
    return command, program, cwd, executes, explicit


def _local_metadata(path: Path) -> os.stat_result:
    """Check the drive and each parent before touching a candidate for extra time."""
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("UPLOAD_SOURCE_NOT_LOCAL")
    if os.name == "nt":
        import ctypes

        if (not re.fullmatch("[A-Za-z]:", path.drive)
                or any(":" in part or part.endswith((" ", ".")) or Path(part).is_reserved()
                       for part in path.parts[1:])
                or ctypes.windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 6)):
            raise ValueError("UPLOAD_SOURCE_NOT_LOCAL")
        # Avoid opening a network redirect or hydrating a cloud placeholder.
        for entry in chain(reversed(path.parents), (path,)):
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(entry))
            if attrs == -1:
                raise OSError("upload metadata unavailable")
            if attrs & (stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE):
                raise ValueError("UPLOAD_SOURCE_NOT_LOCAL")
    elif path.anchor != "/" or any(parent.is_symlink() for parent in reversed(path.parents)):
        raise ValueError("UPLOAD_SOURCE_NOT_LOCAL")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise OSError("non-regular upload source")
    return info


def referenced_files(command: str, cwd: str, *, strict_local: bool = False,
                     transfer: bool = False) -> list[Path]:
    """Discover literal local sources. Outbound limits are enforced by decide.

    Include one overflow entry so a truncated set can never pass as complete.
    Ordinary local reads retain their smaller best-effort discovery limits.
    """
    found: list[Path] = []
    total = 0
    for raw in _TOKEN.findall(_unescaped(command)):
        token = raw.split("=@", 1)[1] if "=@" in raw else raw
        token = token.lstrip("@")
        if not token or (not transfer and len(token) < 3) or token.startswith("-") or "://" in token:
            continue
        if token.startswith(("\\\\", "//")) or cwd.startswith(("\\\\", "//")):
            continue  # Never resolve UNC operands from the controller.
        if ntpath.isabs(token):
            path = Path(token)
        elif cwd:
            path = Path(cwd) / token
        else:
            continue
        try:
            if path.suffix.lower() in _SKIP_SUFFIXES or path in found:
                continue
            info = _local_metadata(path) if strict_local else path.stat()
            if not stat.S_ISREG(info.st_mode):
                continue
            size = info.st_size
        except (OSError, ValueError):
            continue
        if not transfer and (size > min(MAX_FILE_BYTES, _LOCAL_READ_LIMIT)
                             or total + size > min(MAX_TOTAL_BYTES, 2 * _LOCAL_READ_LIMIT)):
            continue
        found.append(path)
        total += size
        if len(found) > MAX_FILES or (not transfer and len(found) == MAX_FILES):
            break
    return found


def _upload_seconds(path: Path, size: int) -> float | None:
    """Upper bound for the transport. Sniff the bytes only inside the snapshot."""
    text = is_large_text_name(path.name)
    if not 0 <= size <= (LARGE_TEXT_MAX_BYTES if text else MAX_FILE_BYTES):
        return None
    if text and size > min(MAX_FILE_BYTES, _TEXT_EXTENDED_AT):
        return 120.0
    # File type can differ from the suffix. Allow for PDF parsing until
    # the actual bytes are available, then tighten the inspection deadline.
    return 60.0


def tool_upload_budget_seconds(request) -> float | None:
    """Transport preflight only. Never trust a client size or reuse this as an allow."""
    try:
        if (request.kind != "tool.exec" or request.completeness != "complete"
                or getattr(request, "protocol", "process") != "process"):
            return None
        command, _, cwd, _, explicit = _launch(request.payload_utf8)
        if len(explicit) != 1 or explicit[0].error or explicit[0].path is None:
            return None
        path = explicit[0].path
        seconds = _upload_seconds(path, _local_metadata(path).st_size)
        if seconds and not any(p != path for p in referenced_files(command, cwd, strict_local=True,
                                                                   transfer=True)):
            return seconds
    except (AttributeError, OSError, TypeError, ValueError, RecursionError):
        pass
    return None


def _snapshot(info: os.stat_result) -> tuple[int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _check_deadline(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError(DEADLINE)


def _inspect_source(gate, engine, path: Path, source: os.stat_result, check: dict,
                    deadline: float | None, *, upload_started: float | None = None):
    large = source.st_size > min(MAX_FILE_BYTES, _TEXT_EXTENDED_AT)
    if large and not _LARGE_UPLOAD_SLOT.acquire(blocking=False):
        raise ValueError("UPLOAD_SCAN_BUSY")
    try:
        _check_deadline(deadline)
        expected = _snapshot(source)
        with path.open("rb") as stream:
            if _snapshot(os.fstat(stream.fileno())) != expected:
                raise ValueError("UPLOAD_SOURCE_CHANGED")
            # Read only the preflight size, then verify EOF separately. A tiny
            # text upload should never reserve a 100 MiB buffer.
            content = stream.read(source.st_size)
            if (len(content) != source.st_size or stream.read(1)
                    or _snapshot(os.fstat(stream.fileno())) != expected):
                raise ValueError("UPLOAD_SOURCE_CHANGED")
        _check_deadline(deadline)
        # Record exactly the bytes handed to the detector, never a prefix.
        digest = hashlib.sha256(content).hexdigest()
        _check_deadline(deadline)
        check.update(bytes=len(content), source_sha256=digest)
        if upload_started is not None:
            seconds = file_inspection_seconds(
                path.name, len(content), data=content,
                default=120.0 if large and is_large_text_name(path.name) else 30.0)
            deadline = min(deadline, upload_started + seconds)
            _check_deadline(deadline)
        timings = {}
        policy = gate.evaluate_policy(inspect_safely(
            engine.inspect_file_bytes, path.name, content, deadline=deadline, timings=timings))
        # Keep only format metadata. Match locations can contain member names.
        for key in ("detected_format", "format_mismatch", "archive_format_mismatches"):
            if key in timings:
                check[key] = timings[key]
        _check_deadline(deadline)
        if _snapshot(path.stat()) != expected:
            raise ValueError("UPLOAD_SOURCE_CHANGED")
        return policy
    finally:
        if large:
            content = None
            _LARGE_UPLOAD_SLOT.release()


def decide(gate, payload: str) -> dict:
    """Inspect one process creation; return the audit row with the decision."""
    began = time.perf_counter()
    started = time.monotonic()
    deadline = clamp_deadline(None)
    command, program, cwd, executes, explicit = _launch(payload)
    archive, engine = gate._prepare()
    command_deadline = deadline
    if deadline is not None and len(explicit) == 1:
        # A longer file budget must never grant extra time to inline content.
        command_deadline = min(deadline, started + DEFAULT_REQUEST_LIMITS.inspection_seconds)
    command_policy = gate.evaluate_policy(inspect_safely(
        engine.inspect_text, _unescaped(command), deadline=command_deadline))
    command_overdue = command_deadline is not None and time.monotonic() >= command_deadline
    # Only a shell, interpreter or network tool executes its arguments as a
    # command. Any other program (e.g. a Codex helper handed a JSON summary
    # that quotes an earlier command) gets the inline-secret check alone.
    findings = gate.policy.inspect("shell_command", [command]) if executes else []
    sensitive_paths = sorted({rule for category, rule, _ in findings
                              if category == "SENSITIVE_PATH"})
    egress_rules = sorted({rule for category, rule, _ in findings
                           if category == "NETWORK_EGRESS"})
    transfer = executes and (gate.policy.transfer_intent(command) or bool(explicit))
    sensitive_files, file_rules, file_checks = [], set(), []
    uninspectable = {ref.error for ref in explicit if ref.error}
    if command_overdue or command_policy.inspection_failure == DEADLINE:
        uninspectable.add(DEADLINE)
    required = {ref.path for ref in explicit if ref.path is not None}
    inferred = referenced_files(command, cwd, transfer=transfer, strict_local=transfer) if executes else []
    candidates = list(dict.fromkeys([ref.path for ref in explicit if ref.path is not None] + inferred))
    if transfer and not explicit:
        # A network operation alone need not upload a file. An unbound
        # upload flag, however, cannot be cleared by a different local file.
        for part in other_transfer_commands(_unescaped(command)):
            if _COPY_HELP.fullmatch(part):
                continue
            if _FILE_ARGUMENT.search(part) or (not candidates and _FILE_API.search(part)):
                uninspectable.add("UPLOAD_OPERAND_UNRESOLVED")
                break
    # The larger ceiling belongs to a single, explicitly named text upload.
    # Multiple files, unresolved operands and inferred local paths retain both
    # ordinary limits, even if one of their names ends in .txt or .jsonl.
    single_upload = len(candidates) == len(explicit) == 1 and not uninspectable
    total_bytes = 0
    for index, path in enumerate(candidates):
        check = {"file": path.name, "required_upload_source": path in required}
        file_checks.append(check)
        try:
            if DEADLINE in uninspectable:
                raise TimeoutError(DEADLINE)
            _check_deadline(deadline)
            if index >= MAX_FILES:
                raise ValueError("UPLOAD_FILE_COUNT_EXCEEDED")
            budget = min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total_bytes)
            if single_upload and path in required and is_large_text_name(path.name):
                budget = LARGE_TEXT_MAX_BYTES
            source = _local_metadata(path) if transfer else path.stat()
            if not stat.S_ISREG(source.st_mode):
                raise OSError("non-regular upload source")
            if source.st_size > budget:
                raise ValueError("UPLOAD_SCAN_LIMIT_EXCEEDED")
            total_bytes += source.st_size
            seconds = _upload_seconds(path, source.st_size) if single_upload else None
            if seconds is not None:
                if _snapshot(_local_metadata(path)) != _snapshot(source):
                    raise ValueError("UPLOAD_SOURCE_CHANGED")
                deadline = clamp_deadline(started + seconds)
            policy = _inspect_source(gate, engine, path, source, check, deadline,
                                     upload_started=started if seconds is not None else None)
            failure = policy.inspection_failure
        except TimeoutError:
            failure = DEADLINE
        except (OSError, ValueError) as error:
            failure = (str(error) if str(error) in {"UPLOAD_FILE_COUNT_EXCEEDED", "UPLOAD_SCAN_LIMIT_EXCEEDED",
                                                    "UPLOAD_SCAN_BUSY", "UPLOAD_SOURCE_CHANGED",
                                                    "UPLOAD_SOURCE_NOT_LOCAL"}
                       else "UPLOAD_SOURCE_UNREADABLE" if isinstance(error, OSError) else "UPLOAD_SCAN_FAILED")
        except Exception:
            failure = "UPLOAD_SCAN_FAILED"
        if failure:
            check.update(status="uninspectable", reason=failure)
            if transfer:
                uninspectable.add(failure)
            continue
        check.update(status="inspected", acted_rule_ids=list(policy.acted_rule_ids))
        if policy.action != "ALLOW":
            sensitive_files.append(path.name)
            file_rules.update(policy.acted_rule_ids)
    encoded = payload.encode("utf-8", "surrogatepass")
    receipt = archive.save("tool_command", encoded)
    if transfer and deadline is not None and time.monotonic() >= deadline:
        uninspectable.add(DEADLINE)
    # A failed mandatory inspection takes precedence over a partial match.
    # The other files retain their own evidence in file_checks.
    if DEADLINE in uninspectable:
        action, reason = "TIMEOUT", DEADLINE
    elif command_policy.inspection_failure:
        action, reason = "REJECT", "COMMAND_UNINSPECTABLE"
    elif transfer and uninspectable:
        action, reason = "REJECT", "UPLOAD_CONTENT_UNINSPECTABLE"
    elif command_policy.action != "ALLOW":
        action, reason = "BLOCK", "SECRET_IN_COMMAND"
    elif transfer and (sensitive_paths or sensitive_files):
        action, reason = "BLOCK", "SENSITIVE_DATA_EGRESS"
    else:
        action, reason = "ALLOW", "TOOL_EXEC_ALLOWED"
    allowed = action == "ALLOW"
    rules = sorted(set(command_policy.acted_rule_ids) | set(sensitive_paths) | set(egress_rules)
                   | file_rules | uninspectable) if not allowed else sorted(set(sensitive_paths) | set(egress_rules))
    return {"schema": SCHEMA, "decision": "allow" if allowed else "deny", "reason": reason,
            "actual_action": action, "rules": rules, "transfer_intent": transfer,
            "application": program, "executes_command": executes,
            "command_bytes": len(encoded),
            "command_sha256": hashlib.sha256(encoded).hexdigest(),
            "sensitive_files": sensitive_files,
            "file_checks": file_checks,
            "scope": "pre_execution_command_and_named_files",
            "network_boundary_enforced": False,
            "archive_record_id": receipt.record_id if receipt else None,
            "elapsed_ms": round((time.perf_counter() - began) * 1000, 3),
            "collected_at": datetime.now(timezone.utc).isoformat()}
