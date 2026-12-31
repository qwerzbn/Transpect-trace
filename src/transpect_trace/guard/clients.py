"""Declarative multi-client registry and safe process-scope matching.

All registered clients enforce local native Hooks only (no network proxies).
Shared runtimes such as ``node.exe`` or ``bun.exe`` require explicit argv
matchers so unrelated developer processes are never instrumented.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import ntpath
from pathlib import Path
import re
from typing import Literal, Mapping, Sequence


RuntimeKind = Literal[
    "codex_rust",
    "bun_boringssl",
    "node_openssl",
    "multi_runtime_js",
    "go_grpc",
    "electron_grpc",
]
HookBackend = Literal["codex_rust", "boringssl", "openssl", "go_tls"]

CUSTOM_CLIENTS_SCHEMA = "transpect.guard-hub.clients/1.0"
CLIENT_NAME_RE = re.compile(r"[a-z][a-z0-9_-]{1,23}\Z")
SHARED_RUNTIME_EXES = frozenset(("node.exe", "bun.exe", "deno.exe", "python.exe", "pythonw.exe"))
ALL_MODEL_FORMATS = frozenset((
    "anthropic_messages",
    "chat_completions",
    "responses",
    "wss_response_create",
    "gemini_generate_content",
    "grpc_protobuf",
))
MULTI_PROVIDER_FORMATS = ALL_MODEL_FORMATS
CAPABILITY_TITLES: dict[str, str] = {
    "coverage": "模型路径",
    "chat_upload": "聊天附件发送前检测与阻断",
    "dual_layer": "进程内双层检查",
    "egress": "工具出口",
}


@dataclass(frozen=True)
class ProcessMatcher:
    """Scope rule identifying one client's real target process."""

    exe_names: tuple[str, ...]
    argv_any_tokens: tuple[str, ...] = ()
    argv_exclude_tokens: tuple[str, ...] = ()
    path_any_tokens: tuple[str, ...] = ()

    def matches(self, image_path: str, command_line: str = "") -> bool:
        base = ntpath.basename(image_path or "").casefold()
        if not base or base not in {name.casefold() for name in self.exe_names}:
            return False
        norm_path = (image_path or "").replace("\\", "/").casefold()
        if self.path_any_tokens:
            if not any(tok.replace("\\", "/").casefold() in norm_path
                       for tok in self.path_any_tokens):
                return False
        norm_cmd = (command_line or "").replace("\\", "/").casefold()
        if self.argv_exclude_tokens:
            if any(tok.replace("\\", "/").casefold() in norm_cmd
                   for tok in self.argv_exclude_tokens):
                return False
        if self.argv_any_tokens:
            if not norm_cmd:
                return False
            return any(tok.replace("\\", "/").casefold() in norm_cmd
                       for tok in self.argv_any_tokens)
        # Shared runtimes can never match without an explicit argv discriminator.
        if base in SHARED_RUNTIME_EXES:
            return False
        return True


@dataclass(frozen=True)
class ClientSpec:
    """Static metadata for one locally hooked AI client."""

    name: str
    display_name: str
    subtitle: str
    state_dir_name: str
    mutex: str
    stop_event: str
    script: str
    script_args: tuple[str, ...] = ()
    default_enabled: bool = False
    runtime_kind: RuntimeKind = "multi_runtime_js"
    supported_hook_backends: tuple[HookBackend, ...] = ("openssl", "boringssl")
    allowed_formats: frozenset[str] = MULTI_PROVIDER_FORMATS
    capability_keys: tuple[str, ...] = ("coverage", "dual_layer", "egress")
    processes_field: str = "processes"
    require_explicit_experimental: bool = True
    require_overall_ready: bool = True
    legacy_dll_conflict: bool = False
    process_matchers: tuple[ProcessMatcher, ...] = ()
    coverage_gap_reason: str = ""
    custom: bool = False

    @property
    def state_schema(self) -> str:
        return f"transpect.{self.state_dir_name}.state/1.0"

    @property
    def has_dual_layer(self) -> bool:
        return "dual_layer" in self.capability_keys

    @property
    def has_chat_upload(self) -> bool:
        return "chat_upload" in self.capability_keys

    def candidate_exe_names(self) -> frozenset[str]:
        return frozenset(
            name.casefold()
            for matcher in self.process_matchers
            for name in matcher.exe_names
        )

    def matches_process(self, image_path: str, command_line: str = "") -> bool:
        return any(matcher.matches(image_path, command_line)
                   for matcher in self.process_matchers)


BUILTIN_CLIENTS: tuple[ClientSpec, ...] = (
    ClientSpec(
        name="codex",
        display_name="Codex",
        subtitle="Codex 桌面端",
        state_dir_name="desktop-guard",
        mutex="Local\\ttrace-desktop-guard-supervisor",
        stop_event="Local\\ttrace-desktop-guard-stop",
        script="desktop_guard.py",
        default_enabled=True,
        runtime_kind="codex_rust",
        supported_hook_backends=("codex_rust",),
        allowed_formats=frozenset(("responses", "wss_response_create")),
        capability_keys=("coverage", "chat_upload", "egress"),
        processes_field="backends",
        require_explicit_experimental=False,
        require_overall_ready=False,
        legacy_dll_conflict=True,
        process_matchers=(
            ProcessMatcher(exe_names=("codex.exe",), argv_any_tokens=("app-server",)),
        ),
    ),
    ClientSpec(
        name="claude",
        display_name="Claude Code",
        subtitle="Claude Code CLI",
        state_dir_name="claude-guard",
        mutex="Local\\ttrace-claude-guard-supervisor",
        stop_event="Local\\ttrace-claude-guard-supervisor-stop",
        script="claude_guard.py",
        default_enabled=True,
        runtime_kind="bun_boringssl",
        supported_hook_backends=("boringssl",),
        allowed_formats=frozenset(("anthropic_messages",)),
        capability_keys=("coverage", "dual_layer", "egress"),
        processes_field="processes",
        require_explicit_experimental=True,
        require_overall_ready=True,
        process_matchers=(
            ProcessMatcher(exe_names=("claude.exe",)),
        ),
    ),
    ClientSpec(
        name="pi",
        display_name="Pi",
        subtitle="Pi Coding Agent CLI",
        state_dir_name="pi-guard",
        mutex="Local\\ttrace-pi-guard-supervisor",
        stop_event="Local\\ttrace-pi-guard-supervisor-stop",
        script="agent_guard.py",
        script_args=("--client", "pi"),
        default_enabled=False,
        runtime_kind="multi_runtime_js",
        supported_hook_backends=("openssl", "boringssl"),
        allowed_formats=MULTI_PROVIDER_FORMATS,
        capability_keys=("coverage", "dual_layer", "egress"),
        process_matchers=(
            ProcessMatcher(exe_names=("pi.exe",)),
            ProcessMatcher(
                exe_names=("node.exe", "bun.exe"),
                argv_any_tokens=(
                    "@mariozechner/pi-coding-agent",
                    "@earendil-works/pi-coding-agent",
                    "pi-coding-agent",
                    "/pi/dist/cli.js",
                    "/bin/pi",
                    "/pi.js",
                    "/pi.mjs",
                ),
                argv_exclude_tokens=(
                    "@oh-my-pi/",
                    "oh-my-pi",
                ),
            ),
        ),
    ),
    ClientSpec(
        name="omp",
        display_name="OMP",
        subtitle="oh-my-pi CLI",
        state_dir_name="omp-guard",
        mutex="Local\\ttrace-omp-guard-supervisor",
        stop_event="Local\\ttrace-omp-guard-supervisor-stop",
        script="agent_guard.py",
        script_args=("--client", "omp"),
        default_enabled=False,
        runtime_kind="multi_runtime_js",
        supported_hook_backends=("boringssl", "openssl"),
        allowed_formats=MULTI_PROVIDER_FORMATS,
        capability_keys=("coverage", "dual_layer", "egress"),
        process_matchers=(
            ProcessMatcher(exe_names=("omp.exe",)),
            ProcessMatcher(
                exe_names=("bun.exe", "node.exe"),
                argv_any_tokens=(
                    "@oh-my-pi/pi-coding-agent",
                    "@oh-my-pi/",
                    "oh-my-pi",
                    "/bin/omp",
                    "/omp.js",
                    "/omp.mjs",
                    "/omp.ts",
                ),
            ),
        ),
    ),
    ClientSpec(
        name="antigravity",
        display_name="Antigravity",
        subtitle="Antigravity Language Server (Go TLS / HTTP/2 / gRPC)",
        state_dir_name="antigravity-guard",
        mutex="Local\\ttrace-antigravity-guard-supervisor",
        stop_event="Local\\ttrace-antigravity-guard-supervisor-stop",
        script="agent_guard.py",
        script_args=("--client", "antigravity"),
        default_enabled=False,
        runtime_kind="go_grpc",
        supported_hook_backends=("go_tls",),
        allowed_formats=MULTI_PROVIDER_FORMATS,
        capability_keys=("coverage", "dual_layer", "egress"),
        process_matchers=(
            ProcessMatcher(
                exe_names=("language_server.exe", "language_server_windows_x64.exe"),
                path_any_tokens=("antigravity",),
            ),
        ),
        coverage_gap_reason="",
    ),
)

BUILTIN_CLIENT_MAP: dict[str, ClientSpec] = {spec.name: spec for spec in BUILTIN_CLIENTS}


def _string_tuple(value: object, *, max_items: int = 32, max_len: int = 160) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > max_items:
        raise ValueError("expected bounded list of strings")
    items: list[str] = []
    for entry in value:
        if not isinstance(entry, str) or not 1 <= len(entry.strip()) <= max_len:
            raise ValueError("invalid matcher token")
        items.append(entry.strip())
    return tuple(items)


def parse_custom_client_spec(raw: Mapping[str, object]) -> ClientSpec:
    """Validate one declarative local-hook client profile from clients.json."""
    if not isinstance(raw, Mapping):
        raise ValueError("client entry must be an object")
    name = raw.get("name")
    if (not isinstance(name, str) or not CLIENT_NAME_RE.fullmatch(name)
            or name in BUILTIN_CLIENT_MAP or "proxy" in name):
        raise ValueError(f"invalid or reserved client name: {name!r}")
    display_name = raw.get("display_name")
    if not isinstance(display_name, str) or not 1 <= len(display_name.strip()) <= 48:
        raise ValueError("invalid display_name")
    subtitle = raw.get("subtitle") or f"{display_name.strip()} CLI"
    if not isinstance(subtitle, str) or not 1 <= len(subtitle.strip()) <= 80:
        raise ValueError("invalid subtitle")
    runtime_kind = raw.get("runtime_kind", "multi_runtime_js")
    if runtime_kind not in ("node_openssl", "bun_boringssl", "multi_runtime_js", "go_grpc"):
        raise ValueError("custom client runtime_kind must be node_openssl, bun_boringssl, multi_runtime_js or go_grpc")
    backends: tuple[HookBackend, ...] = (
        ("openssl",) if runtime_kind == "node_openssl"
        else ("boringssl",) if runtime_kind == "bun_boringssl"
        else ("go_tls",) if runtime_kind == "go_grpc"
        else ("openssl", "boringssl")
    )
    raw_matchers = raw.get("matchers")
    if not isinstance(raw_matchers, list) or not 1 <= len(raw_matchers) <= 16:
        raise ValueError("custom client requires 1..16 process matchers")
    matchers: list[ProcessMatcher] = []
    for entry in raw_matchers:
        if not isinstance(entry, Mapping):
            raise ValueError("matcher must be an object")
        exes = _string_tuple(entry.get("exe_names"))
        if not exes or any(not exe.lower().endswith(".exe") or "/" in exe or "\\" in exe for exe in exes):
            raise ValueError("matcher exe_names must be .exe basenames")
        argv_any = _string_tuple(entry.get("argv_any_tokens"))
        argv_excl = _string_tuple(entry.get("argv_exclude_tokens"))
        path_any = _string_tuple(entry.get("path_any_tokens"))
        if any(exe.casefold() in SHARED_RUNTIME_EXES for exe in exes) and not argv_any:
            raise ValueError("shared runtime matcher requires explicit argv_any_tokens")
        matchers.append(ProcessMatcher(exes, argv_any, argv_excl, path_any))
    raw_formats = raw.get("allowed_formats")
    if raw_formats is None:
        formats = MULTI_PROVIDER_FORMATS
    else:
        parsed_formats = _string_tuple(raw_formats)
        if not parsed_formats or not set(parsed_formats) <= ALL_MODEL_FORMATS:
            raise ValueError("unsupported allowed_formats")
        formats = frozenset(parsed_formats)
    return ClientSpec(
        name=name,
        display_name=display_name.strip(),
        subtitle=subtitle.strip(),
        state_dir_name=f"{name}-guard",
        mutex=f"Local\\ttrace-{name}-guard-supervisor",
        stop_event=f"Local\\ttrace-{name}-guard-supervisor-stop",
        script="agent_guard.py",
        script_args=("--client", name),
        default_enabled=False,
        runtime_kind=runtime_kind,
        supported_hook_backends=backends,
        allowed_formats=formats,
        capability_keys=("coverage", "dual_layer", "egress"),
        process_matchers=tuple(matchers),
        custom=True,
    )


def load_custom_clients(path: Path) -> tuple[ClientSpec, ...]:
    """Load validated custom client definitions from a local JSON file, if present."""
    if not path.is_file():
        return ()
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return ()
    if not isinstance(data, dict) or data.get("schema") != CUSTOM_CLIENTS_SCHEMA:
        return ()
    entries = data.get("clients")
    if not isinstance(entries, list):
        return ()
    specs: list[ClientSpec] = []
    seen = set(BUILTIN_CLIENT_MAP)
    for entry in entries:
        try:
            spec = parse_custom_client_spec(entry)
        except ValueError:
            continue
        if spec.name in seen:
            continue
        seen.add(spec.name)
        specs.append(spec)
    return tuple(specs)


def all_clients(state_dir: Path | None = None) -> dict[str, ClientSpec]:
    """Return built-in plus optional validated custom client specifications."""
    specs = dict(BUILTIN_CLIENT_MAP)
    if state_dir is not None:
        for spec in load_custom_clients(Path(state_dir) / "clients.json"):
            specs[spec.name] = spec
    return specs


def get_client(name: str, *, state_dir: Path | None = None) -> ClientSpec:
    specs = all_clients(state_dir)
    if name not in specs:
        raise ValueError(f"unknown guard client: {name}")
    return specs[name]


def match_process_clients(image_path: str, command_line: str = "", *,
                          clients: Sequence[ClientSpec] | None = None) -> list[ClientSpec]:
    """Return every client spec whose scope rule matches this process."""
    pool = BUILTIN_CLIENTS if clients is None else clients
    return [spec for spec in pool if spec.matches_process(image_path, command_line)]
