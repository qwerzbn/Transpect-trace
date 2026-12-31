#!/usr/bin/env bash
# Unified Codex desktop + fixed Claude CLI guard (Windows, Git Bash).
#   ./scripts/start.sh            hidden supervisors + persistent independent monitor
#   ./scripts/start.sh start --claude-live-test   explicit fixed-version limited test
#   ./scripts/start.sh install    logon startup only after full acceptance
#   ./scripts/start.sh status | stop | uninstall
#   ./scripts/start.sh codex ...         previous single-client commands
#   ./scripts/start.sh claude hook       fixed-version in-process Hook route
set -euo pipefail
cd "$(dirname "$0")/.."
extras=(--extra native-build --extra claude-adapt)
case "${1:-}" in
  codex)
    shift
    launcher=scripts/desktop_guard.py
    ;;
  claude)
    shift
    launcher=scripts/claude_guard.py
    if [[ "${1:-}" == hook ]]; then shift; fi
    ;;
  pi|omp|antigravity)
    client="$1"
    shift
    launcher=scripts/agent_guard.py
    set -- --client "$client" "$@"
    ;;
  agent)
    shift
    launcher=scripts/agent_guard.py
    ;;
  "")
    exec ./scripts/guard-service.bat start --wait
    ;;
  start)
    shift
    for arg in "$@"; do
      if [[ "$arg" == "--wait" || "$arg" == "--recover-hub-pid" ]]; then
        exec ./scripts/guard-service.bat start "$@"
      fi
    done
    exec ./scripts/guard-service.bat start --wait "$@"
    ;;
  *) exec ./scripts/guard-service.bat "$@" ;;
esac

command -v uv >/dev/null || { echo "请安装 uv 后重试。" >&2; exit 1; }
uv sync --locked --inexact "${extras[@]}" --quiet
export PYTHONUTF8=1
exec uv run --no-sync python "$launcher" "$@"
