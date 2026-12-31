"""Windows Codex core entry points; no legacy gateway or desktop adapters."""
import typer
from transpect_trace.guard.cli import app as guard_app
from transpect_trace.protect.cli import app as protect_app

app = typer.Typer(no_args_is_help=True, help="Windows local Hook content gate for Codex and Claude Code.")
app.add_typer(guard_app, name="guard")
app.add_typer(protect_app, name="protect")

def main():
    app()

if __name__ == "__main__":
    main()
