"""In-process command tests: build the argument parser once and dispatch through
``main()``. The subprocess tests in ``test_cli.py`` prove the entry point works;
these cover the handlers and parser wiring inside the same interpreter, where
coverage can see them.
"""
from __future__ import annotations

import json

import pytest

import adkit


@pytest.fixture
def cli(indexed, tmp_path, monkeypatch, capsys):
    """Invoke ``main(argv)`` with a throwaway config and runbook."""
    cfg = tmp_path / "config.yml"

    def invoke(*argv):
        capsys.readouterr()  # drop anything the previous call printed
        adkit.main(["--config", str(cfg), *argv])
        return capsys.readouterr()

    return invoke


def test_search_json_goes_through_the_parser(cli):
    out = cli("search", "awk", "--json")
    payload = json.loads(out.out)
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["results"]
    assert any(r["name"] == "awk" for r in payload["results"])


def test_show_json_goes_through_the_parser(cli):
    out = cli("show", "awk", "--json")
    payload = json.loads(out.out)
    assert payload[0]["name"] == "awk"
    assert payload[0]["techniques"]


def test_ad_next_json_is_machine_readable(cli):
    out = cli("ad", "--have", "hash", "--next", "--json")
    payload = json.loads(out.out)
    assert payload["have"] == "hash"
    assert payload["steps"]
    assert all("commands" in step for step in payload["steps"])


def test_ad_next_save_appends_to_the_runbook(cli, tmp_path):
    runbook = tmp_path / "runbook.md"
    cli("ad", "--have", "hash", "--next", "--domain", "lab.test",
        "--dc", "10.0.0.1", "--save", "--runbook", str(runbook))
    body = runbook.read_text()
    assert "- [ ]" in body
    assert "lab.test" in body


def test_ad_save_without_next_is_rejected(cli, tmp_path):
    with pytest.raises(SystemExit, match="only makes sense with --next"):
        cli("ad", "--save", "--runbook", str(tmp_path / "runbook.md"))


def test_ad_next_without_have_names_the_states(cli):
    with pytest.raises(SystemExit, match="needs --have"):
        cli("ad", "--next")


def test_validate_json_reports_every_transition_as_blocked(cli, monkeypatch, capsys,
                                                          tmp_path):
    monkeypatch.setattr(adkit, "port_open", lambda host, port, timeout: False)
    monkeypatch.setattr(adkit, "command_verdict",
                        lambda cmd, ports: (1, "blocked: port 445"))
    # validate exits 1 when any transition is blocked; the JSON is already printed
    with pytest.raises(SystemExit) as exc:
        cli("validate", "--dc", "127.0.0.1", "--have", "hash", "--json")
    assert exc.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["dcs"][0]["dc"] == "127.0.0.1"
    assert payload["dcs"][0]["transitions"]
    assert payload["dcs"][0]["ready"] == 0
    assert all(not t["ready"] for t in payload["dcs"][0]["transitions"])
    assert all(t["label"] == "blocked: port 445"
               for t in payload["dcs"][0]["transitions"])


def test_validate_text_mode_prints_readiness(cli, monkeypatch):
    monkeypatch.setattr(adkit, "port_open", lambda host, port, timeout: True)
    monkeypatch.setattr(adkit.shutil, "which", lambda name: "/usr/bin/" + name)
    out = cli("validate", "--dc", "10.0.0.1", "--have", "hash")
    assert "DC 10.0.0.1" in out.out
    assert "ready" in out.out
    assert "hash      ->" in out.out


def test_validate_json_reports_transitions(cli, monkeypatch):
    import json

    monkeypatch.setattr(adkit, "port_open", lambda host, port, timeout: True)
    monkeypatch.setattr(adkit.shutil, "which", lambda name: "/usr/bin/" + name)
    payload = json.loads(cli("validate", "--dc", "127.0.0.1", "--have", "hash",
                             "--json").out)
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["dcs"][0]["dc"] == "127.0.0.1"
    assert payload["dcs"][0]["transitions"]
    assert all("risk" not in t for t in payload["dcs"][0]["transitions"])


def test_doctor_lists_ladder_tooling_once_an_index_exists(cli):
    assert "ladder tooling" in cli("doctor").out
    import json

    payload = json.loads(cli("doctor", "--json").out)
    assert payload["tools"]
    assert {item["status"] for item in payload["tools"]} <= {"found", "missing",
                                                            "windows-only"}


def test_validate_without_dc_is_rejected(cli):
    with pytest.raises(SystemExit, match="needs --dc"):
        cli("validate", "--have", "hash")


def test_validate_unknown_state_is_rejected(cli):
    with pytest.raises(SystemExit, match="known:"):
        cli("validate", "--dc", "10.0.0.1", "--have", "skeleton-key")


def test_stats_json_reports_the_miniature_index(cli):
    out = cli("stats", "--json")
    payload = json.loads(out.out)
    assert payload["total"]["entries"] >= 1
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION


def test_completion_and_facets_are_reachable_from_the_parser(cli):
    assert "complete -F _adkit" in cli("completion", "bash").out
    facets = json.loads(cli("facets", "--json").out)
    assert facets


def test_export_includes_source_provenance(indexed, cli, tmp_path):
    target = tmp_path / "offline-export.json"
    cli("export", "--out", str(target))
    payload = json.loads(target.read_text())
    assert payload
    assert all("provenance" in entry for entry in payload)
    assert all(entry["provenance"]["content_digest"] for entry in payload)
    assert all(entry["provenance"]["revision"] for entry in payload)
