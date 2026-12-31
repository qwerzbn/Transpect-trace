"""Recovery and monitor labels must not silently turn limited hooks into full DLP."""
from datetime import datetime, timedelta

import pytest

from transpect_trace.guard import atomic_json, hub


@pytest.fixture(autouse=True)
def isolated_hub_state(tmp_path, monkeypatch):
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path / "guard-hub")


def state(now, **kwargs):
    return {"updated_at": now.isoformat(), "backends": [
        {"pid": 123, "state": "PROTECTED", "requests": 3, "allowed": 2, "denied": 1}], **kwargs}


def test_legacy_codex_protected_is_only_hook_ready():
    now = datetime.now()
    row = hub.service_snapshot("codex", state(now), running=True, now=now)
    assert row["status"] == "HOOK_READY_LIMITED"
    assert row["processes"][0]["state"] == "HOOK_READY_LIMITED"
    assert row["processes"][0]["source_state"] == "PROTECTED"


def _verified_state(client, now):
    row = {"pid": 123, "creation_filetime": 98765, "version": "1.0",
           "binary_sha256": "b" * 64, "attached_at": (now - timedelta(seconds=2)).isoformat(),
           "model_verified": True, "experimental": False, "state": "PROTECTED"}
    evidence = {"schema": f"transpect.{hub.SERVICE_DIRS[client]}.state/1.0",
                "started_at": (now - timedelta(seconds=3)).isoformat(),
                "updated_at": now.isoformat(), "supervisor_pid": 777,
                "coverage": {"ready": True}, "egress": {"ready": True}}
    if client == "claude":
        evidence.update(overall="READY", experimental=False)
        row["dual_layer_verified"] = True
        evidence["dual_layer"] = {"ready": True}
        evidence["processes"] = [row]
    else:
        del row["experimental"]
        row["chat_upload_verified"] = True
        evidence["chat_upload"] = {"ready": True}
        evidence["backends"] = [row]
    return evidence


@pytest.mark.parametrize("client,key", [("codex", "backends"), ("claude", "processes")])
def test_tool_launch_counts_are_independent_of_requests_and_network_acceptance(client, key):
    now = datetime.now()
    raw = _verified_state(client, now)
    raw["egress"]["ready"] = False
    raw[key][0].update(requests=7, allowed=6, denied=1, tools_allowed=0, tools_denied=3)
    service = hub.service_snapshot(client, raw, running=True, now=now)
    row, = service["processes"]
    assert (row["tools_allowed"], row["tools_denied"]) == (0, 3)
    assert (row["requests"], row["allowed"], row["denied"]) == (7, 6, 1)
    assert row["state"] == service["status"] == "HOOK_READY_LIMITED"
    assert not service["egress"]["ready"]


def test_legacy_or_invalid_tool_launch_counts_stay_unknown():
    now = datetime.now()
    raw = state(now)
    raw["backends"].append({"pid": 456, "state": "ATTACHING", "tools_allowed": True, "tools_denied": -1})
    service = hub.service_snapshot("codex", raw, running=True, now=now)
    for row in service["processes"]:
        assert row["tools_allowed"] is row["tools_denied"] is None


def test_full_state_requires_all_acceptance_fields_and_fresh_liveness():
    now = datetime.now()
    complete = _verified_state("codex", now)
    assert hub.service_snapshot("codex", complete, running=True, now=now)["status"] == "PROTECTED"
    assert hub.service_snapshot("codex", complete, running=False, now=now)["status"] == "OFFLINE"
    stale = hub.service_snapshot("codex", complete, running=True, now=now + timedelta(seconds=16))
    assert stale["status"] == "STALE"
    assert stale["processes"][0]["state"] == "STALE"
    complete["egress"]["ready"] = False
    assert hub.service_snapshot("codex", complete, running=True, now=now)["status"] == "HOOK_READY_LIMITED"


@pytest.mark.parametrize("evidence", [None, {}, {"ready": "true"}, {"ready": False},
                                      {"reference": "full_path", "fixture_hash_matches": True}])
def test_model_and_tool_checks_cannot_certify_chat_upload(evidence):
    now = datetime.now()
    data = _verified_state("codex", now)
    if evidence is None:
        del data["chat_upload"]
    else:
        data["chat_upload"] = evidence
    service = hub.service_snapshot("codex", data, running=True, now=now)
    assert service["coverage"]["ready"] and service["egress"]["ready"]
    assert not service["chat_upload"]["ready"]
    assert service["status"] == "HOOK_READY_LIMITED"
    assert not service["processes"][0]["chat_upload_verified"]


def test_chat_upload_must_cover_each_active_backend():
    now = datetime.now()
    data = _verified_state("codex", now)
    peer = dict(data["backends"][0], pid=234, chat_upload_verified=1)
    data["backends"].append(peer)
    service = hub.service_snapshot("codex", data, running=True, now=now)
    assert service["status"] == "HOOK_READY_LIMITED"
    assert not service["chat_upload"]["ready"]
    assert [r["chat_upload_verified"] for r in service["processes"]] == [True, False]
    peer["state"] = "EXITED"
    assert hub.service_snapshot("codex", data, running=True, now=now)["status"] == "PROTECTED"
    data["backends"].clear()
    assert not hub.service_snapshot("codex", data, running=True, now=now)["chat_upload"]["ready"]


def test_missing_state_and_unsupported_version_never_green():
    assert hub.service_snapshot("claude", {}, running=True)["status"] == "STARTING"
    row = {"updated_at": datetime.now().isoformat(), "processes": [{"pid": 1, "state": "UNSUPPORTED_VERSION"}]}
    assert hub.service_snapshot("claude", row, running=True)["status"] == "ATTENTION"


@pytest.mark.parametrize("state_name, detail", [
    ("FAILED", "进程内已有其他版本的 DLL，请重启 Codex"),
    ("RESTART_REQUIRED", ""),
])
def test_codex_dll_conflict_requires_restart_and_cannot_certify_coverage(state_name, detail):
    now = datetime.now()
    data = _verified_state("codex", now)
    data["backends"][0].update(state=state_name, detail=detail)
    service = hub.service_snapshot("codex", data, running=True, now=now)
    process, = service["processes"]
    assert service["status"] == "ATTENTION"
    assert process["state"] == "RESTART_REQUIRED" and "重启 Codex" in process["detail"]
    assert not process["attached"] and not process["model_verified"] and not process["chat_upload_verified"]
    assert not service["coverage"]["ready"] and not service["chat_upload"]["ready"]
    for running, at, expected in [(False, now, "OFFLINE"), (True, now + timedelta(seconds=16), "STALE")]:
        historical = hub.service_snapshot("codex", data, running=running, now=at)
        row, = historical["processes"]
        assert historical["status"] == row["state"] == expected
        assert row["source_state"] == "RESTART_REQUIRED"
        assert "上次" in row["detail"] and "请重启" not in row["detail"]


def test_legacy_dll_conflict_mapping_does_not_affect_unrelated_failures():
    now = datetime.now()
    for client, key in [("codex", "backends"), ("claude", "processes")]:
        data = _verified_state(client, now)
        reason = "进程内已有其他版本的 DLL，请重启 Codex"
        data[key][0].update(state="FAILED", detail=reason if client == "claude" else "其他失败")
        service = hub.service_snapshot(client, data, running=True, now=now)
        assert service["processes"][0]["state"] == "FAILED"


def test_failed_backend_has_priority_over_another_ready_backend():
    now = datetime.now()
    mixed = state(now)
    mixed['backends'].append({'pid': 456, 'state': 'UNSUPPORTED_VERSION'})
    assert hub.service_snapshot('codex', mixed, running=True, now=now)['status'] == 'ATTENTION'


def test_experimental_attachment_never_claims_complete_protection():
    now = datetime.now()
    complete = _verified_state("codex", now)
    result = hub.service_snapshot('codex', complete, running=True, now=now, experimental=True)
    assert result['status'] == 'HOOK_READY_LIMITED'


def test_claude_explicit_mode_does_not_inherit_legacy_bypass(monkeypatch):
    monkeypatch.setenv("TTRACE_CLAUDE_LIVE_TEST", "1")
    regular = hub.service_environment("claude")
    assert regular["TTRACE_CLAUDE_ALLOW_ATTACH"] == "1"
    assert "TTRACE_CLAUDE_LIVE_TEST" not in regular
    assert hub.service_environment("claude", live_test=True)["TTRACE_CLAUDE_LIVE_TEST"] == "1"


class Process:
    returncode = None

    def poll(self):
        return self.returncode


def test_supervisor_crash_is_restarted_after_backoff_without_client_stop(monkeypatch):
    alive = {name: False for name in hub.SERVICE_MUTEXES.values()}
    monkeypatch.setattr(hub, "mutex_running", lambda name: alive[name])
    manager = hub.Hub()
    launches = []

    def launch(name):
        process = Process()
        launches.append((name, process))
        return process

    monkeypatch.setattr(manager, "launch", launch)
    assert not manager.maintain("codex", 0)
    assert len(launches) == 1
    alive[hub.SERVICE_MUTEXES["codex"]] = True
    assert manager.maintain("codex", 1)
    assert manager.maintain("codex", 32)
    alive[hub.SERVICE_MUTEXES["codex"]] = False
    launches[0][1].returncode = 1
    assert not manager.maintain("codex", 33)
    assert len(launches) == 1
    assert manager.recovery["codex"].failures == 1
    assert not manager.maintain("codex", 34)
    assert len(launches) == 1
    manager.maintain("codex", 35)
    assert len(launches) == 2


def test_adopt_running_supervisor_and_never_replace_a_hung_child(monkeypatch):
    monkeypatch.setattr(hub, "mutex_running", lambda name: True)
    manager = hub.Hub()
    monkeypatch.setattr(manager, "launch", lambda name: (_ for _ in ()).throw(AssertionError("must not duplicate")))
    assert manager.maintain("codex", 1)
    assert "codex" not in manager.owned
    monkeypatch.setattr(hub, "mutex_running", lambda name: False)
    manager.children["codex"] = Process()
    manager.maintain("codex", 40)
    manager.maintain("codex", 80)


def test_monitor_recovery_does_not_mutate_backend_children(monkeypatch):
    manager = hub.Hub()
    backend = Process()
    manager.children["codex"] = backend
    monkeypatch.setattr(hub, "mutex_running", lambda name: False)
    launched = []
    monkeypatch.setattr(manager, "launch", lambda name: launched.append(name) or Process())
    manager.maintain("monitor", 0)
    manager.children["monitor"].returncode = 1
    manager.maintain("monitor", 1)
    manager.maintain("monitor", 3)
    assert launched == ["monitor", "monitor"]
    assert manager.children["codex"] is backend


def test_repeated_crash_backoff_is_bounded():
    recovery = hub.Recovery()
    for index in range(10):
        recovery.failed(100, "crash")
    assert recovery.next_attempt == 130
    recovery.healthy(101)
    recovery.healthy(132)
    assert recovery.failures == 0


def test_partial_state_write_is_not_reported_as_protected(tmp_path):
    path = tmp_path / "state.json"
    path.write_text('{"unfinished":', encoding="utf-8")
    assert hub.read_json(path) == {}
    hub.atomic_json(path, {"status": "RUNNING"})
    assert hub.read_json(path) == {"status": "RUNNING"}


def test_overlapping_state_publications_do_not_replace_the_other_writers_tempfile(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    original = atomic_json.os.replace
    files = []

    def publish(temp, dest):
        files.append(temp)
        if len(files) == 1:
            hub.atomic_json(path, {"writer": "second"})
            assert hub.read_json(path) == {"writer": "second"}
        original(temp, dest)

    monkeypatch.setattr(atomic_json.os, "replace", publish)
    hub.atomic_json(path, {"writer": "first"})
    assert len(set(files)) == 2
    assert hub.read_json(path) == {"writer": "first"}
    assert list(tmp_path.iterdir()) == [path]


def test_publication_preserves_previous_state_and_removes_temp_on_failure(tmp_path, monkeypatch):
    path = tmp_path / "state.json"
    hub.atomic_json(path, {"previous": True})
    tries = []

    def busy(temp, dest):
        tries.append(temp)
        raise PermissionError("synthetic sharing violation")

    monkeypatch.setattr(atomic_json.os, "replace", busy)
    monkeypatch.setattr(atomic_json.time, "sleep", lambda _: None)
    with pytest.raises(PermissionError):
        atomic_json.write_json(path, {"previous": False}, attempts=3)
    assert len(tries) == 3
    assert hub.read_json(path) == {"previous": True}
    assert list(tmp_path.iterdir()) == [path]


def test_watchdog_requires_unexpected_matching_generation():
    active = {"pid": 42, "status": "RUNNING", "claude_live_test": True}
    assert hub.recovery_allowed(active, stop_requested=False, expected_pid=42)
    assert not hub.recovery_allowed(active, stop_requested=True, expected_pid=42)
    assert not hub.recovery_allowed(active, stop_requested=False, expected_pid=43)
    for status in ("STOPPING", "STOPPED", "STOP_INCOMPLETE"):
        assert not hub.recovery_allowed({**active, "status": status}, stop_requested=False, expected_pid=42)


def _launcher_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("guard_hub_launcher_test", hub.ROOT / "scripts" / "guard_hub.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_explicit_stop_marker_prevents_watchdog_launch(tmp_path, monkeypatch):
    launcher = _launcher_module()
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path)
    hub.atomic_json(tmp_path / "state.json", {"pid": 42, "status": "RUNNING", "claude_live_test": True})
    hub.atomic_json(tmp_path / hub.STOP_INTENT_FILE, {"hub_pid": 42})
    monkeypatch.setattr(hub, "hidden_process", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not relaunch")))
    assert launcher.start(recover_pid=42) == 0
    assert (tmp_path / hub.STOP_INTENT_FILE).exists()


def test_stop_persists_intent_before_signalling(tmp_path, monkeypatch):
    launcher = _launcher_module()
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path)
    hub.atomic_json(tmp_path / "state.json", {"pid": 42, "status": "RUNNING"})

    def signal():
        assert hub.read_json(tmp_path / hub.STOP_INTENT_FILE)["hub_pid"] == 42
        return False

    monkeypatch.setattr(hub, "signal_stop", signal)
    assert launcher.stop() == 1
    assert not hub.recovery_allowed(hub.read_json(tmp_path / "state.json"),
                                    stop_requested=True, expected_pid=42)


def test_watchdog_inherits_mode_and_manual_start_clears_old_stop(tmp_path, monkeypatch):
    launcher = _launcher_module()
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path)
    hub.atomic_json(tmp_path / "state.json", {"pid": 42, "status": "RUNNING", "claude_live_test": True})
    launches = []
    monkeypatch.setattr(hub, "hidden_process", lambda args, **kwargs: launches.append(args) or Process())
    running = iter([False, True])
    monkeypatch.setattr(hub, "mutex_running", lambda _: next(running))
    assert launcher.start(live_test=False, recover_pid=42) == 0
    assert "--claude-live-test" in launches[-1]
    hub.atomic_json(tmp_path / hub.STOP_INTENT_FILE, {"hub_pid": 42})
    running = iter([False, True])
    assert launcher.start(live_test=False) == 0
    assert not (tmp_path / hub.STOP_INTENT_FILE).exists()
    assert "--claude-live-test" not in launches[-1]


def test_disable_is_persistent_scoped_and_reversible():
    hub.set_service_enabled("codex", False)
    assert not hub.service_enabled("codex")
    assert hub.service_enabled("claude")
    # A new hub instance uses the same saved intent, including watchdog recovery.
    hub.Hub()
    assert not hub.service_enabled("codex")
    hub.set_service_enabled("codex", True)
    assert hub.service_enabled("codex")
    with pytest.raises(ValueError):
        hub.set_service_enabled("../outside", False)


def test_disabled_service_never_restarts_but_claude_still_runs(monkeypatch):
    hub.set_service_enabled("codex", False)
    monkeypatch.setattr(hub, "mutex_running", lambda name: False)
    launches = []
    manager = hub.Hub()
    monkeypatch.setattr(manager, "launch", lambda name: launches.append(name) or Process())
    assert not manager.maintain("codex", 0)
    assert not manager.maintain("codex", 100)
    manager.maintain("claude", 100)
    assert launches == ["claude"]
    hub.set_service_enabled("codex", True)
    manager.maintain("codex", 101)
    assert launches == ["claude", "codex"]


def test_disable_running_service_signals_controlled_stop_without_relaunch(monkeypatch):
    hub.set_service_enabled("codex", False)
    monkeypatch.setattr(hub, "mutex_running", lambda name: True)
    signals = []
    monkeypatch.setattr(hub, "signal_stop", lambda name: signals.append(name) or True)
    manager = hub.Hub()
    manager.children["codex"] = Process()
    monkeypatch.setattr(manager, "launch", lambda _: pytest.fail("disabled service relaunched"))
    assert manager.maintain("codex", 0)
    assert signals == [hub.SERVICE_STOP_EVENTS["codex"]]
    assert manager.recovery["codex"].failures == 0


def test_disabled_snapshot_distinguishes_still_stopping_from_stopped():
    now = datetime.now()
    stopping = hub.service_snapshot("codex", state(now), running=True, enabled=False)
    assert stopping["status"] == stopping["processes"][0]["state"] == "STOPPING"
    stopped = hub.service_snapshot("codex", state(now), running=False, enabled=False)
    assert stopped["status"] == stopped["processes"][0]["state"] == "DISABLED"
    assert stopped["enabled"] is False


def test_disable_command_saves_intent_before_stop_and_preserves_other_client(monkeypatch):
    launcher = _launcher_module()
    signals = []
    def signal(name):
        assert not hub.service_enabled("codex")
        signals.append(name)
        return True
    monkeypatch.setattr(hub, "signal_stop", signal)
    monkeypatch.setattr(hub, "mutex_running", lambda _: False)
    assert launcher.configure_service("codex", False) == 0
    assert signals == [hub.SERVICE_STOP_EVENTS["codex"]]
    assert hub.service_enabled("claude")


@pytest.mark.parametrize("client", ["codex", "claude"])
@pytest.mark.parametrize("scenario", [
    "disable_during_start", "disable_during_prepare", "signalled", "no_event",
    "failed_wait", "duplicate", "init_error",
])
def test_supervisor_session_closes_startup_races(client, scenario, monkeypatch, tmp_path):
    """Exercise only a synthetic startup, without Windows APIs, clients or workers."""
    from types import SimpleNamespace
    from transpect_trace.guard import claude_service, desktop_service

    released = []
    prepared = []

    def create_event(_security, manual, initial, name):
        assert name == hub.SERVICE_STOP_EVENTS[client] and manual and not initial
        if scenario == "disable_during_start":
            hub.set_service_enabled(client, False)
        return None if scenario == "no_event" else 2

    def prepare():
        prepared.append(True)
        if scenario == "init_error":
            raise RuntimeError("fake init failure")
        if scenario != "disable_during_prepare":
            pytest.fail("entered preparation after a refused launch")
        hub.set_service_enabled(client, False)

    wait = {"signalled": 0, "failed_wait": 0xFFFFFFFF}.get(scenario, 258)
    kernel = SimpleNamespace(
        CreateMutexW=lambda *args: 1, CreateEventW=create_event,
        WaitForSingleObject=lambda *args: wait, CloseHandle=lambda h: released.append(("close", h)),
        ReleaseMutex=lambda h: released.append(("release", h)),
    )
    monkeypatch.setattr(hub.ctypes, "get_last_error", lambda: 183 if scenario == "duplicate" else 0,
                        raising=False)
    monkeypatch.setattr(desktop_service, "list_processes", lambda: pytest.fail("scanned real processes"))
    cls = desktop_service.Supervisor if client == "codex" else claude_service.ClaudeSupervisor
    fake = SimpleNamespace(k=kernel, kernel=kernel, stop=SimpleNamespace(is_set=lambda: False),
                           state_dir=tmp_path / "no-state", run_dir=tmp_path / "no-run",
                           controllers={}, processes={}, log=lambda *_: None, state=dict, _prepare=prepare)
    fake._run_enabled = lambda active: cls._run_enabled(fake, active)
    assert hub.service_enabled(client)
    if scenario == "disable_during_prepare":
        cls.run(fake)
    else:
        with pytest.raises(RuntimeError):
            cls.run(fake)
    assert bool(prepared) == (scenario in {"disable_during_prepare", "init_error"})
    assert not fake.run_dir.exists()
    if not prepared:
        assert not fake.state_dir.exists()
    expected = [("close", 1)]
    if scenario != "duplicate":
        expected.insert(0, ("release", 1))
        if scenario != "no_event":
            expected.insert(0, ("close", 2))
    assert released == expected


@pytest.mark.parametrize("client", ["codex", "claude"])
@pytest.mark.parametrize("change", [
    {"version": ""}, {"binary_sha256": "bad"}, {"pid": True}, {"creation_filetime": 0},
    {"model_verified": "true"}, {"experimental": True}, {"attached_at": "not-a-date"},
    {"attached_at": "2099-01-01T01:02:03"},
])
def test_protection_requires_per_process_identity_and_acceptance(client, change):
    now = datetime(2026, 12, 14, 12)
    ready = _verified_state(client, now)
    processes = ready["backends" if client == "codex" else "processes"]
    processes.append({**processes[0], "pid": 456, **change})
    snapshot = hub.service_snapshot(client, ready, running=True, now=now)
    assert snapshot["status"] == "HOOK_READY_LIMITED"
    assert [p["state"] for p in snapshot["processes"]] == ["PROTECTED", "HOOK_READY_LIMITED"]


@pytest.mark.parametrize("change", [
    {"dual_layer": {"ready": False}}, {"dual_layer": {"ready": "true"}},
    {"coverage": []}, {"egress": None}, {"coverage": {"ready": 1}},
    {"experimental": True}, {"schema": "unknown"}, {"supervisor_pid": None},
])
def test_bad_or_incomplete_service_evidence_cannot_grant_full_status(change):
    now = datetime.now()
    data = {**_verified_state("claude", now), **change}
    snapshot = hub.service_snapshot("claude", data, running=True, now=now)
    assert snapshot["status"] == "HOOK_READY_LIMITED"
    assert snapshot["processes"][0]["state"] == "HOOK_READY_LIMITED"


@pytest.mark.parametrize("overrides, expected", [
    ({"processes": []}, "WATCHING"), ({"processes": [{"state": "OUT_OF_SCOPE"}]}, "WATCHING"),
    ({"processes": [{"state": "EXITED"}]}, "WATCHING"),
    ({"processes": [{"state": "DISCOVERED"}]}, "ATTACHING"),
    ({"processes": [{"state": "ATTACHING"}]}, "ATTACHING"),
    ({"processes": [{"state": "ADAPTING"}]}, "ADAPTING"),
    ({"processes": [{"state": "FAILED_CLOSED"}]}, "ATTENTION"),
    ({"processes": [{"state": "NEW_UNSUPPORTED_LABEL"}]}, "ATTENTION"),
    ({"processes": [None]}, "ATTENTION"), ({"processes": "incorrect"}, "ATTENTION"),
    ({"updated_at": "2099-01-01T12:00:00"}, "STALE"), ({"stopped_at": "before"}, "STALE"),
])
def test_no_target_or_unattached_target_cannot_claim_protection(overrides, expected):
    now = datetime(2026, 12, 14, 12)
    data = {**_verified_state("claude", now), **overrides}
    snapshot = hub.service_snapshot("claude", data, running=True, now=now)
    assert snapshot["status"] == expected
    assert not any(row["attached"] for row in snapshot["processes"])
    if expected == "STALE":
        assert not any(snapshot[check]["ready"] for check in ("coverage", "egress", "dual_layer"))


def _mock_login_task(monkeypatch, clients, *, live_test=False):
    """Only use temporary state files, fake mutexes and a captured registration."""
    from types import SimpleNamespace
    launcher = _launcher_module()
    calls = []
    def capture(args):
        calls.append(args)
        return SimpleNamespace(returncode=0)

    def mutex(name):
        if name == hub.MONITOR_MUTEX:
            return False
        assert name == hub.MUTEX or name in {hub.SERVICE_MUTEXES[client] for client in clients}
        return True

    monkeypatch.setattr(launcher, "subprocess", SimpleNamespace(run=capture))
    monkeypatch.setattr(hub, "mutex_running", mutex)
    hub.atomic_json(hub.STATE_DIR / "state.json", {"claude_live_test": live_test})
    for name in hub.SERVICE_DIRS:
        if name not in clients:
            hub.set_service_enabled(name, False)
        else:
            path = hub.STATE_DIR.parent / hub.SERVICE_DIRS[name] / "state.json"
            hub.atomic_json(path, _verified_state(name, datetime.now()))
    return launcher, calls


@pytest.mark.parametrize("clients", [("claude",), ("codex",), ("codex", "claude")])
def test_login_uses_only_enabled_clients_and_does_not_change_switches(monkeypatch, clients):
    launcher, calls = _mock_login_task(monkeypatch, clients)
    assert launcher.install() == 0
    assert len(calls) == 1 and "--claude-live-test" not in calls[0]
    assert [name for name in hub.SERVICE_DIRS if hub.service_enabled(name)] == list(clients)


def test_login_refuses_when_all_clients_disabled(monkeypatch):
    launcher, calls = _mock_login_task(monkeypatch, ())
    assert launcher.install() == 2 and not calls
    assert all(not hub.service_enabled(name) for name in hub.SERVICE_DIRS)


def test_login_refuses_experimental_hub_even_if_processes_report_protected(monkeypatch):
    launcher, calls = _mock_login_task(monkeypatch, ("claude",), live_test=True)
    assert launcher.install() == 2 and not calls
    assert not hub.service_enabled("codex")


def test_cli_hub_and_login_agree_on_incomplete_claude_protection(monkeypatch, capsys):
    import json
    launcher, calls = _mock_login_task(monkeypatch, ("claude",))
    path = hub.STATE_DIR.parent / hub.SERVICE_DIRS["claude"] / "state.json"
    data = hub.read_json(path)
    data["processes"][0].update(dual_layer_verified=False, request_body="must not appear")
    hub.atomic_json(path, data)
    assert launcher.install() == 2 and not calls
    monkeypatch.setattr(hub, "mutex_running", lambda name: name != hub.SERVICE_MUTEXES["codex"])
    assert launcher.status(as_json=True) == 0
    stdout = capsys.readouterr().out
    assert "must not appear" not in stdout
    cli = json.loads(stdout)["services"]
    monitor = hub.Hub().snapshot({"codex": False, "claude": True, "monitor": False}, 0)["services"]
    for services in (cli, monitor):
        assert services["codex"]["status"] == "DISABLED"
        assert services["claude"]["status"] == "HOOK_READY_LIMITED"
        row = services["claude"]["processes"][0]
        assert row["attached"] and row["model_verified"] and not row["dual_layer_verified"]


@pytest.mark.parametrize("change, expected", [
    ({"overall": "NOT_READY"}, "ATTENTION"),
    ({"started_at": "invalid"}, "HOOK_READY_LIMITED"),
    ({"started_at": "after-attachment"}, "HOOK_READY_LIMITED"),
])
def test_login_rejects_inconsistent_generation_or_summary(monkeypatch, change, expected):
    launcher, calls = _mock_login_task(monkeypatch, ("claude",))
    path = hub.STATE_DIR.parent / hub.SERVICE_DIRS["claude"] / "state.json"
    data = {**hub.read_json(path), **change}
    if data.get("started_at") == "after-attachment":
        data["started_at"] = data["updated_at"]
    hub.atomic_json(path, data)
    service = hub.current_service("claude")
    assert service["status"] == expected
    assert service["processes"][0]["state"] == "HOOK_READY_LIMITED"
    assert launcher.install() == 2 and not calls


@pytest.mark.parametrize("client, missing", [
    ("codex", "chat_upload"),
    ("claude", "started_at"), ("codex", "started_at"), ("claude", "overall"),
    ("claude", "experimental"), ("claude", "process_mode"),
])
def test_missing_resident_fields_never_authorize_login(monkeypatch, client, missing):
    launcher, calls = _mock_login_task(monkeypatch, (client,))
    path = hub.STATE_DIR.parent / hub.SERVICE_DIRS[client] / "state.json"
    data = hub.read_json(path)
    if missing == "process_mode":
        del data["processes"][0]["experimental"]
    else:
        del data[missing]
    hub.atomic_json(path, data)
    service = hub.current_service(client)
    assert service["status"] != "PROTECTED"
    assert service["processes"][0]["state"] == "HOOK_READY_LIMITED"
    assert launcher.install() == 2 and not calls


def test_cli_does_not_repeat_running_status_from_offline_hub(monkeypatch, capsys):
    import json
    launcher, _ = _mock_login_task(monkeypatch, ("claude",))
    hub.atomic_json(hub.STATE_DIR / "state.json", {"status": "RUNNING"})
    monkeypatch.setattr(hub, "mutex_running", lambda _: False)
    assert launcher.status(as_json=True) == 1
    state = json.loads(capsys.readouterr().out)
    assert not state["hub_running"] and state["status"] == "OFFLINE"
    assert state["services"]["claude"]["status"] == "OFFLINE"
    assert state["services"]["codex"]["status"] == "DISABLED"


@pytest.mark.parametrize("monitor_live", [False, True])
def test_offline_status_separates_history_and_rechecks_monitor(monkeypatch, capsys, monitor_live):
    import json
    launcher, calls = _mock_login_task(monkeypatch, ("codex",))
    saved = {"status": "RUNNING", "pid": 42, "monitor_running": not monitor_live,
             "monitor_pid": 99, "session_seconds": {"codex": {"protected": 600}}}
    hub.atomic_json(hub.STATE_DIR / "state.json", saved)
    hub.atomic_json(hub.STATE_DIR / "monitor-state.json", {"pid": 100})
    monkeypatch.setattr(hub, "mutex_running", lambda name: monitor_live and name == hub.MONITOR_MUTEX)
    assert launcher.status(as_json=True, require_protected="codex") == 1
    output = json.loads(capsys.readouterr().out)
    assert not output["readiness"]["passed"]
    assert output["pid"] is None and output["last_pid"] == 42
    assert "session_seconds" not in output and output["last_session_seconds"] == saved["session_seconds"]
    assert output["monitor_running"] is monitor_live
    assert output["monitor_pid"] == (100 if monitor_live else None)
    desktop = output["services"]["codex"]
    assert desktop["supervisor_pid"] is None and desktop["last_supervisor_pid"] == 777
    assert desktop["processes"][0]["historical"] is True
    assert launcher.status() == 1
    text = capsys.readouterr().out
    assert "守护 PID 777" not in text and "历史 PID 123" in text
    assert hub.read_json(hub.STATE_DIR / "state.json") == saved and not calls


def test_work_session_never_infers_protection_across_gaps_or_pid_reuse():
    now = datetime.now()
    history = hub.CoverageHistory()
    data = _verified_state("codex", now)
    active = hub.service_snapshot("codex", data, running=True, now=now)
    waiting = hub.service_snapshot("codex", {**data, "backends": []}, running=True, now=now)
    assert not any(history.sample(waiting, 0).values())
    history.sample(waiting, 2)
    history.sample(active, 3)
    history.sample(active, 5)
    history.sample(active, 3605)
    active["processes"][0]["creation_filetime"] += 1
    history.sample(active, 3606)
    active["supervisor_pid"] += 1
    history.sample(active, 3607)
    history.sample(waiting, 3608)
    offline = hub.service_snapshot("codex", data, running=False, now=now)
    observed = history.sample(offline, 3610)
    assert observed == {"watching": 2, "protected": 2, "unknown": 3604, "unverified": 2}
    assert "pid" not in observed


@pytest.mark.parametrize("problem", ["none", "stale", "missing_upload", "old_supervisor", "inactive",
                                     "reused_pid", "missing_generation"])
def test_strict_status_requires_live_hub_and_process_evidence(problem, monkeypatch, capsys):
    import json
    launcher, calls = _mock_login_task(monkeypatch, ("codex", "claude"))
    live = {hub.MUTEX, hub.SERVICE_MUTEXES["codex"], hub.SERVICE_MUTEXES["claude"]}
    monkeypatch.setattr(hub, "mutex_running", lambda name: name in live)
    manager = hub.Hub()
    saved = manager.snapshot({"codex": True, "claude": True, "monitor": False}, 0)
    if problem == "stale":
        saved["updated_at"] = (datetime.now() - timedelta(seconds=11)).isoformat()
    elif problem == "missing_upload":
        del saved["services"]["codex"]["chat_upload"]
    elif problem == "old_supervisor":
        saved["services"]["codex"]["supervisor_pid"] += 1
    elif problem == "reused_pid":
        saved["services"]["codex"]["processes"][0]["creation_filetime"] += 1
    elif problem == "missing_generation":
        del saved["services"]["codex"]["processes"][0]["creation_filetime"]
    elif problem == "inactive":
        hub.set_service_enabled("codex", False)
    hub.atomic_json(hub.STATE_DIR / "state.json", saved)
    assert launcher.status(as_json=True, require_protected="codex") == (0 if problem == "none" else 2)
    output = json.loads(capsys.readouterr().out)
    assert output["readiness"]["passed"] == (problem == "none")
    assert output["session_seconds"] == saved["session_seconds"]
    assert launcher.status() == 0 and not calls


def test_start_wait_ready_waits_for_enabled_supervisors_and_prints_status(tmp_path, monkeypatch, capsys):
    launcher = _launcher_module()
    monkeypatch.setattr(hub, "STATE_DIR", tmp_path / "guard-hub")
    (tmp_path / "guard-hub").mkdir()
    now = datetime.now()
    for client in ("codex", "claude"):
        path = tmp_path / hub.SERVICE_DIRS[client] / "state.json"
        hub.atomic_json(path, _verified_state(client, now))
    started = {"hub": False}

    def launch(_args, **_kwargs):
        started["hub"] = True
        hub.atomic_json(hub.STATE_DIR / "state.json", {
            "status": "RUNNING", "pid": 4321,
            "started_at": now.isoformat(timespec="seconds"),
            "updated_at": now.isoformat(timespec="seconds"),
        })
        return Process()

    monkeypatch.setattr(hub, "hidden_process", launch)
    monkeypatch.setattr(hub, "mutex_running", lambda name: started["hub"] and name != hub.MONITOR_MUTEX)
    assert launcher.start(wait_ready=True) == 0
    out = capsys.readouterr().out
    assert "统一守护已启动" in out
    assert "统一守护：运行中" in out
    assert "codex" in out and "claude" in out
