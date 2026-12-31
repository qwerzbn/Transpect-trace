"""Exercise the web monitor's lifetime without starting an actual guard or browser."""
from contextlib import nullcontext
import os
from pathlib import Path
import sys
import threading
from unittest.mock import Mock
import uuid

import pytest

from transpect_trace.guard import hub
from transpect_trace.guard.monitor_web import create_server

sys.path.insert(0, str(hub.ROOT / "scripts"))
import guard_hub
import guard_monitor


@pytest.fixture(autouse=True)
def isolated_monitor(tmp_path, monkeypatch):
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path)
    prefix = f"Local\\ttrace-web-test-{uuid.uuid4().hex}"
    monkeypatch.setattr(hub, "MUTEX", prefix)
    monkeypatch.setattr(hub, "MONITOR_MUTEX", prefix + "-monitor")
    monkeypatch.setattr(hub, "hidden_process", Mock())


def test_watch_does_not_revive_old_session_and_can_join_a_later_hub(tmp_path, monkeypatch):
    alive = False
    monkeypatch.setattr(hub, "mutex_running", lambda *a, **k: alive)
    path = tmp_path / "state.json"
    hub.atomic_json(path, {"pid": 41, "status": "RUNNING"})
    monitor = guard_monitor.Watchdog(None)
    assert monitor.tick(1)
    alive = True
    assert monitor.tick(2)
    alive = False
    assert monitor.tick(3)
    hub.hidden_process.assert_not_called()

    alive = True
    hub.atomic_json(path, {"pid": 42, "status": "RUNNING", "monitor_pid": os.getpid(),
                           "monitor_running": True})
    assert monitor.tick(4)
    hub.hidden_process.assert_not_called()
    alive = False
    assert monitor.tick(5)
    assert hub.hidden_process.call_args.args[0][-3:] == ["start", "--recover-hub-pid", "42"]


def test_watchdog_requires_same_generation_respects_backoff_and_stop(tmp_path, monkeypatch):
    monkeypatch.setattr(hub, "mutex_running", lambda *a, **k: False)
    path = tmp_path / "state.json"
    monitor = guard_monitor.Watchdog(42)
    hub.atomic_json(path, {"pid": 41, "status": "STOPPED"})
    assert monitor.tick(0)
    hub.atomic_json(path, {"pid": 41, "status": "RUNNING"})
    assert monitor.tick(1)
    hub.hidden_process.assert_not_called()
    hub.atomic_json(path, {"pid": 42, "status": "RUNNING"})
    assert monitor.tick(2) and monitor.tick(6)
    hub.hidden_process.assert_called_once()
    assert monitor.tick(7)
    assert hub.hidden_process.call_count == 2
    hub.atomic_json(tmp_path / hub.STOP_INTENT_FILE, {"hub_pid": 42})
    assert not monitor.tick(12)
    assert hub.hidden_process.call_count == 2


def test_explicit_start_opens_the_existing_watch_endpoint(tmp_path, monkeypatch):
    hub.atomic_json(tmp_path / "monitor-state.json", {"port": 54321})
    monkeypatch.setattr(hub, "mutex_running", lambda name: name == hub.MONITOR_MUTEX or hub.hidden_process.called)
    monkeypatch.setattr(guard_hub, "_monitor_port", lambda: 54321)
    monkeypatch.setattr(hub, "show_monitor", Mock())
    assert guard_hub.start() == 0
    hub.hidden_process.assert_called_once()
    hub.show_monitor.assert_called_once_with(54321, open_browser=True)


def test_hub_launches_resident_but_manual_watch_prints_the_verified_address(tmp_path, monkeypatch, capsys):
    hub.Hub().launch("monitor")
    args = hub.hidden_process.call_args.args[0]
    assert Path(args[1]).name == "guard_monitor.py"
    assert args[2:] == ["--resident", "--hub-pid", str(os.getpid())]
    hub.hidden_process.reset_mock()
    running = iter([False, True, True, True])
    monkeypatch.setattr(hub, "mutex_running", lambda name: next(running))
    with create_server(tmp_path / "state.json") as server:
        hub.atomic_json(tmp_path / "monitor-state.json", {"port": server.server_port})
        worker = threading.Thread(target=server.serve_forever, args=(0.05,))
        worker.start()
        try:
            for _ in range(2):
                assert guard_hub.watch(open_browser=False) == 0
                assert capsys.readouterr().out.strip() == f"http://127.0.0.1:{server.server_port}/"
        finally:
            server.shutdown()
            worker.join()
    hub.hidden_process.assert_called_once()
    assert hub.hidden_process.call_args.args[0][2:] == ["--resident", "--no-browser"]


@pytest.mark.parametrize("port", [True, 0, 65536, "8080/path"])
def test_monitor_discovery_refuses_invalid_port(tmp_path, port):
    hub.atomic_json(tmp_path / "monitor-state.json", {"port": port})
    assert guard_hub._monitor_port() is None


def test_preview_only_reads_requested_fixture(tmp_path, monkeypatch, capsys):
    fixture = tmp_path / "demo.json"
    server = Mock(server_port=8000)
    create = Mock(return_value=nullcontext(server))
    monkeypatch.setattr(guard_monitor, "create_server", create)
    monkeypatch.setattr(hub, "kernel", Mock(side_effect=AssertionError("unexpected watchdog")))
    monkeypatch.setattr(sys, "argv", ["guard_monitor.py", "--port", "8000",
                                     "--state-path", str(fixture), "--no-browser"])
    assert guard_monitor.main() == 0
    create.assert_called_once_with(fixture, 8000)
    server.serve_forever.assert_called_once()
    hub.hidden_process.assert_not_called()
    assert not list(tmp_path.iterdir())
    assert capsys.readouterr().out.strip() == "http://127.0.0.1:8000/"


@pytest.mark.skipif(os.name != "nt", reason="Windows monitor singleton")
def test_resident_publishes_one_endpoint_and_releases_mutex_on_stop(tmp_path, monkeypatch):
    # Use a private mutex and fixture files, including a stale prior stop.
    marker = tmp_path / hub.STOP_INTENT_FILE
    hub.atomic_json(marker, {"hub_pid": 41})
    os.utime(marker, (1, 1))

    def opened(port, *, open_browser):
        assert not open_browser
        assert hub.mutex_running(hub.MONITOR_MUTEX)
        published = hub.read_json(tmp_path / "monitor-state.json")
        assert published["port"] == port and published["pid"] == os.getpid()
        assert guard_monitor.resident(None, open_browser=False) == 0
        hub.atomic_json(marker, {"hub_pid": 42})

    monkeypatch.setattr(hub, "show_monitor", opened)
    assert guard_monitor.resident(None, open_browser=False) == 0
    assert not hub.mutex_running(hub.MONITOR_MUTEX)
    hub.hidden_process.assert_not_called()
