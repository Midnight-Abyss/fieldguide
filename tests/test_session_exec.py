"""The session loop itself: advance on evidence, failover, timeout, scope, redaction.

The ladder printer and the command runner are stubbed, so these tests assert the
control flow that the helper-only tests never reached.
"""
from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

import adkit


def _record(store, item, result):
    """Record a stubbed call and return the stub's value in one expression."""
    store.append(item)
    return result


def session_args(tmp_path, **overrides):
    base = dict(
        have="no_creds", domain="lab.test", dc="10.0.0.1", host=None,
        user="bob", password=None, hash=None, pfx=None, users_file=None,
        ccache=None, service=None, goal="tgt", crack=False,
        wordlist="/nonexistent", timeout=5, yes=True, safe=False,
        allow_changes=False, targets="lab.test,10.0.0.0/24", dry_run=False, resume=None,
        list_sessions=False, session_id="test-session", json=False,
        no_save=True, no_redact=False, runbook=str(tmp_path / "runbook.md"),
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def one_step(command, target="tgt", risk="read"):
    def stub(*_args, **_kwargs):
        return f"  -> {target}", [{
            "target": target, "hint": "stub step", "commands": [command],
            "recipes": [], "more": "adkit.py ad --have tgt", "risk": risk}]
    return stub


def test_advances_when_output_proves_a_new_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder", one_step("gettgtpkinit.py -o bob.ccache"))
    monkeypatch.setattr(adkit, "run_with_failover",
                        lambda cmd, values, candidates, timeout:
                        ("Saved ccache to bob.ccache\n", 0, None))
    adkit.cmd_session(session_args(tmp_path))
    out = capsys.readouterr().out
    assert "[session] advanced: no_creds -> tgt" in out
    assert "[session] goal reached" in out


def test_reports_failover_to_the_next_endpoint(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder", one_step("gettgtpkinit.py -dc-ip 10.0.0.1"))
    monkeypatch.setattr(adkit, "run_with_failover",
                        lambda cmd, values, candidates, timeout:
                        ("Saved ccache to bob.ccache\n", 0, ("dc", "10.0.0.2")))
    args = session_args(tmp_path, dc="10.0.0.1,10.0.0.2")
    adkit.cmd_session(args)
    out = capsys.readouterr().out
    assert "[session] dc failed over to 10.0.0.2" in out
    assert "advanced: no_creds -> tgt" in out


def test_timeout_is_reported_and_the_loop_stops_cleanly(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder", one_step("gettgtpkinit.py"))

    def boom(cmd, values, candidates, timeout):
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(adkit, "run_with_failover", boom)
    adkit.cmd_session(session_args(tmp_path))
    out = capsys.readouterr().out
    assert "[session] timed out" in out
    assert "no further automatic progress" in out


def test_declining_the_prompt_does_not_run_the_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder", one_step("gettgtpkinit.py"))
    calls: list = []
    monkeypatch.setattr(adkit, "run_with_failover",
                        lambda *a, **kw: _record(calls, a, ("", 0, None)))
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    adkit.cmd_session(session_args(tmp_path, yes=False))
    out = capsys.readouterr().out
    assert calls == []
    assert "no further automatic progress" in out


def test_out_of_scope_target_is_skipped_before_running(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder",
                        one_step("nxc smb 192.168.99.5 -u bob -p pass"))
    calls: list = []
    monkeypatch.setattr(adkit, "run_with_failover",
                        lambda *a, **kw: _record(calls, a, ("", 0, None)))
    adkit.cmd_session(session_args(tmp_path, targets="10.0.0.0/24"))
    out = capsys.readouterr().out
    assert calls == []
    assert "out of scope" in out


def test_runbook_entry_redacts_the_supplied_password(tmp_path, monkeypatch):
    monkeypatch.setattr(adkit, "print_ladder",
                        one_step("nxc smb 10.0.0.1 -u bob -p S3cretPass!"))
    monkeypatch.setattr(adkit, "run_with_failover", lambda *a, **kw: ("", 0, None))
    args = session_args(tmp_path, password="S3cretPass!", no_save=False)
    adkit.cmd_session(args)
    text = (tmp_path / "runbook.md").read_text()
    assert "S3cretPass!" not in text
    assert "REDACTED" in text.upper()


def test_safe_and_allow_changes_conflict_is_a_usage_error(tmp_path):
    import pytest

    args = session_args(tmp_path, safe=True, allow_changes=True)
    with pytest.raises(SystemExit, match="mutually exclusive"):
        adkit.cmd_session(args)


def test_autonomous_stall_never_prompts_and_exits_three(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder", one_step("gettgtpkinit.py"))
    monkeypatch.setattr(adkit, "run_with_failover",
                        lambda *a: ("nothing useful here\n", 0, None))

    def no_prompt(*_a, **_k):
        raise AssertionError("autonomous mode must not read stdin")

    monkeypatch.setattr("builtins.input", no_prompt)
    args = session_args(tmp_path, yes=True, autonomous=True)
    with pytest.raises(SystemExit) as exc:
        adkit.cmd_session(args)
    assert exc.value.code == 3
    assert "verdict: no-progress" in capsys.readouterr().out


def test_autonomous_policy_block_exits_four(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder",
                        one_step("secretsdump.py -just-dc", risk="privilege"))
    args = session_args(tmp_path, autonomous=True, safe=True, yes=True)
    with pytest.raises(SystemExit) as exc:
        adkit.cmd_session(args)
    assert exc.value.code == 4
    assert "verdict: policy-blocked" in capsys.readouterr().out


def test_event_journal_records_the_run_without_secrets(tmp_path, monkeypatch):
    monkeypatch.setattr(adkit, "print_ladder",
                        one_step("gettgtpkinit.py --password 'Sup3rSecret!'"))
    monkeypatch.setattr(adkit, "run_with_failover",
                        lambda *a: ("Saved ccache to bob.ccache\n", 0, None))
    journal = tmp_path / "events.jsonl"
    args = session_args(tmp_path, events=str(journal), password="Sup3rSecret!")
    adkit.cmd_session(args)
    events = [json.loads(line) for line in journal.read_text().splitlines()]
    assert events[0]["event"] == "start"
    assert "exec" in {event["event"] for event in events}
    assert events[-1]["event"] == "verdict"
    assert events[-1]["reason"] == "goal-tgt"
    assert events[-1]["code"] == 0
    assert "Sup3rSecret!" not in journal.read_text()
    assert adkit.REDACTED in journal.read_text()


def test_max_steps_stops_a_runaway_autonomous_session(tmp_path, monkeypatch, capsys):
    def two_steps(*_a, **_k):
        return "  -> tgt", [{
            "target": "tgt", "hint": "stub", "risk": "read",
            "commands": ["gettgtpkinit.py", "getnthash.py"],
            "recipes": [], "more": "adkit.py ad --have tgt"}]

    monkeypatch.setattr(adkit, "print_ladder", two_steps)
    monkeypatch.setattr(adkit, "run_with_failover",
                        lambda *a: ("no evidence\n", 0, None))
    args = session_args(tmp_path, autonomous=True, max_steps=1)
    with pytest.raises(SystemExit) as exc:
        adkit.cmd_session(args)
    assert exc.value.code == 3
    assert "verdict: max-steps" in capsys.readouterr().out


def test_dry_run_never_calls_the_runner(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder", one_step("gettgtpkinit.py"))
    calls: list = []
    monkeypatch.setattr(adkit, "run_with_failover",
                        lambda *a, **kw: _record(calls, a, ("", 0, None)))
    adkit.cmd_session(session_args(tmp_path, dry_run=True))
    assert calls == []



def test_out_of_scope_url_host_embedded_in_command_is_blocked(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        adkit, "print_ladder",
        one_step("curl --silent https://outside.example.test/payload"),
    )
    calls: list = []
    monkeypatch.setattr(
        adkit, "run_with_failover",
        lambda *args, **kwargs: _record(calls, args, ("", 0, None)),
    )

    adkit.cmd_session(session_args(tmp_path, targets="lab.test,10.0.0.0/24"))

    assert calls == []
    assert "outside.example.test is out of scope" in capsys.readouterr().out


def test_in_scope_url_host_embedded_in_command_is_allowed(tmp_path, monkeypatch):
    monkeypatch.setattr(
        adkit, "print_ladder",
        one_step("curl --silent https://api.lab.test/health"),
    )
    calls: list = []
    monkeypatch.setattr(
        adkit, "run_with_failover",
        lambda *args, **kwargs: _record(calls, args, ("Saved ccache to bob.ccache\\n", 0, None)),
    )

    adkit.cmd_session(session_args(tmp_path))

    assert len(calls) == 1


def test_allowlist_blocks_an_unreviewed_binary_before_running(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder", one_step("unreviewed-tool --flag"))
    calls: list = []
    monkeypatch.setattr(adkit, "run_with_failover",
                        lambda *a, **kw: _record(calls, a, ("", 0, None)))
    adkit.cmd_session(session_args(tmp_path))
    out = capsys.readouterr().out
    assert calls == []
    assert "not on the reviewed command allowlist" in out


def test_autonomous_allowlist_block_is_a_policy_exit(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "print_ladder", one_step("unreviewed-tool --flag"))
    args = session_args(tmp_path, autonomous=True, yes=True)
    with pytest.raises(SystemExit) as exc:
        adkit.cmd_session(args)
    assert exc.value.code == 4
    assert "verdict: policy-blocked" in capsys.readouterr().out
