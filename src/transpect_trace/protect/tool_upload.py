"""Literal HTTP upload operands for the pre-execution gate.

This is deliberately not a shell evaluator or a network boundary. An explicit
file upload must be inspectable before process creation; variables, stdin,
globs and unresolved operands are reported as uninspectable, never executed
to discover their values. The eventual file can still change after this check.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
import ntpath
from pathlib import Path
import re


_HTTP_TOOLS = {"curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"}
_SHELLS = {"bash", "sh", "zsh", "dash", "pwsh", "powershell", "cmd"}
_PROGRAM = re.compile(r'''\s*(?:\{\s*)?("[^"]+"|'[^']+'|[^\s"';&|()]+)(?=\s|$)''')
_SCRIPT = re.compile(
    r'''(?i)(?:[-/][\w-]+\s+|-(?:executionpolicy|windowstyle|inputformat|outputformat|o)\s+\w+\s+)*?'''
    r'''(?:-command|-[ilex]*c[ilex]*|/c)\s+(?:-l\s+)?''')
# Consume quoted text as a unit, including metacharacters in sample commands
# printed by echo or Write-Output. A descriptor redirection (2>&1) is not '&'.
_CONTROL = re.compile(r'''"[^"]*(?:"|$)|'[^']*(?:'|$)|[;|()\r\n]|(?<![<>])&''')
_WORD = re.compile(r'''(?:[^\s"']+|"[^"]*(?:"|$)|'[^']*(?:'|$))+''')
_OPTION = re.compile(
    r'''(?i)(?P<option>--(?:data-binary|data-ascii|data-urlencode|data-raw|data|json|form-string|form|upload-file|post-file|body-file)|-InFile|(?-i:-d|-F|-T))'''
    r'''(?:=|:|(?=[@'"<\s])|(?<=-[dFT])(?=[^\s-])|$)''')
_QUOTED_FILE_PREFIX = re.compile(r'''[^\s;|&)"'@<]*[@<](?=["'])''')


@dataclass(frozen=True)
class UploadReference:
    path: Path | None
    error: str | None = None


def _commands(script: str) -> Iterator[str]:
    start = 0
    for token in _CONTROL.finditer(script):
        if token[0][0] not in "\"'":
            yield script[start:token.start()]
            start = token.end()
    yield script[start:]


def _http_commands(script: str, depth: int = 0, *,
                   other: list[str] | None = None) -> Iterator[str | None]:
    """Descend into literal command arguments only. Never evaluate shell syntax."""
    for command in _commands(script):
        head = _PROGRAM.match(command)
        if not head:
            continue
        program = ntpath.basename(head[1].strip("\"'")).casefold().removesuffix(".exe")
        if program in _HTTP_TOOLS:
            yield command
            continue
        body = command[head.end():].strip()
        if program in _SHELLS:
            flags = _SCRIPT.match(body)
            if not flags:
                if other is not None:
                    other.append(command)
                continue
            body = body[flags.end():].lstrip()
        elif program not in {"eval", "exec", "command"}:
            if other is not None and program not in {"echo", "write-output", "write-host", "printf"}:
                other.append(command)
            continue
        if depth >= 6:
            if _OPTION.search(body):
                yield None
            continue
        # Git Bash wraps a tool as { eval 'curl ...' </dev/null; }. A
        # redirection after the literal is outside the embedded script.
        if program not in {"command", "exec"} and body.startswith(("'", '"')):
            end = body.rfind(body[0])
            if end <= 0:
                if _OPTION.search(body):
                    yield None
                continue
            body = body[1:end] + body[end + 1:]
        yield from _http_commands(body, depth + 1, other=other)


def other_transfer_commands(command: str) -> list[str]:
    """Keep fallback checks out of parsed HTTP bodies, headers and display text."""
    other: list[str] = []
    for _ in _http_commands(command, other=other):
        pass
    return other


def _argument(token: str) -> tuple[str, bool]:
    if not token:
        return "", False
    # A file marker and optional form field can be outside the quoted path.
    # Keep the prefix for the option-specific file semantics below.
    prefix = _QUOTED_FILE_PREFIX.match(token)
    value = token[prefix.end():] if prefix else token
    if value[0] in "\"'":
        if len(value) < 2 or value.find(value[0], 1) != len(value) - 1:
            return "", False
        return (prefix[0] if prefix else "") + value[1:-1], True
    # Do not report a literal prefix of a composed or escaped file operand.
    return value, not (re.search(r'''["']''', value) or value.endswith("\\"))


def upload_references(command: str, cwd: str) -> list[UploadReference]:
    """Extract curl/wget/PowerShell literal upload sources, including spaces.

    Curl's --data-raw and --form-string intentionally have no file semantics.
    Only known HTTP tools activate these operand rules; helper summaries and
    ordinary local commands are not interpreted as upload operations.
    """
    references: list[UploadReference] = []
    for invocation in _http_commands(command):
        if invocation is None:
            references.append(UploadReference(None, 'UPLOAD_OPERAND_UNRESOLVED'))
        else:
            references.extend(_operands(invocation, cwd))
    return list(dict.fromkeys(references))


def _operands(command: str, cwd: str) -> list[UploadReference]:
    references: list[UploadReference] = []
    words = (w[0] for w in _WORD.finditer(command))
    for token in words:
        # A quoted header or inline body can contain sample option text.
        # Only match at the start of an argument, never inside one.
        if token.startswith(("'", '"')) and token.endswith(token[0]):
            token = token[1:-1]
        match = _OPTION.match(token)
        if not match:
            continue
        option = match['option'].lower()
        operand = next(words, "") if len(option) == len(token) else token[match.end():]
        if option in {"--data-raw", "--form-string"}:
            continue
        value, complete = _argument(operand)
        file_only = option in {'-t', '--upload-file', '--post-file', '--body-file', '-infile'}
        if not complete:
            references.append(UploadReference(None, 'UPLOAD_OPERAND_UNRESOLVED'))
            continue
        if option in {'-f', '--form'}:
            if '=' not in value:
                continue
            value = value.split('=', 1)[1]
            if not value.startswith(('@', '<')):
                continue
            # Curl form attributes and multiple source files require a parser
            # for that grammar. Do not inspect only the first file and allow.
            if ';' in value or ',' in value:
                references.append(UploadReference(None, 'UPLOAD_OPERAND_UNRESOLVED'))
                continue
            value = value[1:]
        elif option == '--data-urlencode':
            # name=value is inline data even when the value contains an email.
            name, marker, source = value.partition('@')
            if not marker or '=' in name:
                continue
            value = source
        elif not file_only:
            if not value.startswith('@'):
                continue
            value = value[1:]
        if not value or value == '-' or re.search(r'[$%`*?{}\r\n\x00]', value):
            references.append(UploadReference(None, 'UPLOAD_OPERAND_UNRESOLVED'))
        elif value.startswith(('\\\\', '//')):
            # Scanning a UNC operand could itself send credentials/network
            # traffic from the controller. A local file is required here.
            references.append(UploadReference(None, 'UPLOAD_SOURCE_NOT_LOCAL'))
        elif ntpath.isabs(value) or Path(value).is_absolute():
            references.append(UploadReference(Path(value)))
        elif cwd.startswith(('\\\\', '//')):
            references.append(UploadReference(None, 'UPLOAD_SOURCE_NOT_LOCAL'))
        elif cwd:
            references.append(UploadReference(Path(cwd) / value))
        else:
            references.append(UploadReference(None, 'UPLOAD_CWD_MISSING'))
    return references
