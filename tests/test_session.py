"""Session checkpointing and multi-endpoint helpers."""
from __future__ import annotations

import json
import os
import stat

import pytest

import adkit


def test_session_checkpoint_is_private_and_resumable(tmp_path):
    data = {"id": "20261210-120000", "state": "hash", "goal": "shell",
            "values": {"domain": "lab.test", "dc": "10.0.0.1",
                       "hash": "deadbeef"},
            "runbook": str(tmp_path / "runbook.md"),
            "artifacts": {"hash": "deadbeef"}}
    path = adkit.save_session(data, directory=tmp_path / "sessions")
    assert path.exists()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700

    loaded = adkit.load_session("last", directory=tmp_path / "sessions")
    assert loaded["state"] == "hash"
    assert loaded["values"]["hash"] == "deadbeef"
    assert loaded["updated"]
    assert json.loads(path.read_text())["goal"] == "shell"


def test_session_listing_is_chronological(tmp_path):
    directory = tmp_path / "sessions"
    adkit.save_session({"id": "one", "state": "no_creds"}, directory=directory)
    adkit.save_session({"id": "two", "state": "username"}, directory=directory)
    names = [path.stem for path in adkit.list_sessions(directory)]
    assert names == ["one", "two"]


def test_web_history_summarises_checkpoints(tmp_path, monkeypatch):
    directory = tmp_path / "sessions"
    adkit.save_session({"id": "eng", "state": "hash", "goal": "shell",
                        "values": {"domain": "lab.test", "dc": "10.0.0.1"},
                        "artifacts": {"hash": "x", "pfx": "y"}},
                       directory=directory)
    monkeypatch.setattr(adkit, "SESSION_DIR", directory)
    payload = adkit.web_history()
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["sessions"][0]["id"] == "eng"
    assert payload["sessions"][0]["artifacts"] == ["hash", "pfx"]


def test_missing_session_is_a_clear_error(tmp_path):
    with pytest.raises(SystemExit, match="no saved sessions"):
        adkit.load_session("last", directory=tmp_path / "empty")


def test_choose_endpoint_prefers_a_reachable_host(monkeypatch):
    def reachable(host, port, timeout=2.0):
        return host == "10.0.0.2" and port == 445

    monkeypatch.setattr(adkit, "port_open", reachable)
    assert adkit.choose_endpoint(["10.0.0.1", "10.0.0.2"]) == "10.0.0.2"


def test_choose_endpoint_falls_back_to_the_first(monkeypatch):
    monkeypatch.setattr(adkit, "port_open", lambda *a, **k: False)
    assert adkit.choose_endpoint(["10.0.0.1", "10.0.0.2"]) == "10.0.0.1"
    assert adkit.choose_endpoint([]) is None


def test_run_with_failover_retries_the_next_endpoint(monkeypatch):
    calls = []

    def fake(cmd, timeout):
        calls.append(cmd)
        return ("connection refused", 1) if "10.0.0.1" in cmd else ("ok", 0)

    monkeypatch.setattr(adkit, "run_command_result", fake)
    values = {"dc": "10.0.0.1"}
    output, code, switch = adkit.run_with_failover(
        "nxc smb 10.0.0.1 -u u -p p", values, {"dc": ["10.0.0.1", "10.0.0.2"]}, 5)
    assert (output, code) == ("ok", 0)
    assert switch == ("dc", "10.0.0.2")
    assert values["dc"] == "10.0.0.2"
    assert len(calls) == 2


def test_run_with_failover_does_not_retry_an_auth_failure(monkeypatch):
    calls = []

    def fake(cmd, timeout):
        calls.append(cmd)
        return ("STATUS_LOGON_FAILURE", 1)

    monkeypatch.setattr(adkit, "run_command_result", fake)
    values = {"dc": "10.0.0.1"}
    output, code, switch = adkit.run_with_failover(
        "nxc smb 10.0.0.1 -u u -p bad", values, {"dc": ["10.0.0.1", "10.0.0.2"]}, 5)
    assert (output, code, switch) == ("STATUS_LOGON_FAILURE", 1, None)
    assert len(calls) == 1
    assert values["dc"] == "10.0.0.1"


def test_run_with_failover_leaves_a_successful_command_alone(monkeypatch):
    monkeypatch.setattr(adkit, "run_command_result", lambda cmd, timeout: ("ok", 0))
    output, code, switch = adkit.run_with_failover(
        "nxc smb 10.0.0.1", {"dc": "10.0.0.1"},
        {"dc": ["10.0.0.1", "10.0.0.2"]}, 5)
    assert (output, code, switch) == ("ok", 0, None)


def test_artifact_paths_resolve_when_they_exist(tmp_path, monkeypatch):
    artifact = tmp_path / "svc.ccache"
    artifact.write_text("ticket")
    monkeypatch.chdir(tmp_path)
    assert adkit.resolve_artifact_path("svc.ccache") == str(artifact.resolve())
    assert adkit.resolve_artifact_path("missing.ccache") == "missing.ccache"
