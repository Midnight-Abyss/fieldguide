"""In-process command tests: build the argument parser once and dispatch through
``main()``. The subprocess tests in ``test_cli.py`` prove the entry point works;
these cover the handlers and parser wiring inside the same interpreter, where
coverage can see them.
"""
from __future__ import annotations

import hashlib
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


def test_export_includes_validated_source_manifest(indexed, cli, tmp_path):
    target = tmp_path / "offline-export.json"
    cli("export", "--out", str(target))
    payload = json.loads(target.read_text())
    assert payload["format"] == adkit.OFFLINE_BUNDLE_FORMAT
    assert payload["format_version"] == adkit.OFFLINE_BUNDLE_VERSION
    assert payload["bundle_sha256"] == hashlib.sha256(
        adkit._canonical_json({
            key: value for key, value in payload.items() if key != "bundle_sha256"
        })
    ).hexdigest()
    assert {item["name"] for item in payload["source_manifest"]} == set(adkit.REPOS)
    assert payload["entries"]
    assert all(entry["provenance"]["content_digest"] for entry in payload["entries"])
    assert all(entry["provenance"]["revision"] for entry in payload["entries"])


def test_import_round_trip_rebuilds_searchable_offline_index(indexed, cli, tmp_path,
                                                              monkeypatch):
    bundle = tmp_path / "offline-export.json"
    cli("export", "--out", str(bundle))
    restored_db = tmp_path / "restored" / "adkit.db"
    monkeypatch.setattr(adkit, "DB", restored_db)
    cli("import", str(bundle))

    conn = adkit.connect()
    try:
        assert conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0] > 0
        assert conn.execute(
            "SELECT COUNT(*) FROM fts WHERE fts MATCH 'awk'"
        ).fetchone()[0] > 0
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        assert meta["imported_bundle_sha256"]
        assert len(json.loads(meta["source_manifest"])) == len(adkit.REPOS)
    finally:
        adkit.release(conn)


def test_import_rejects_checksum_tampering_without_replacing_existing_index(
    indexed, cli, tmp_path, monkeypatch
):
    bundle = tmp_path / "offline-export.json"
    cli("export", "--out", str(bundle))
    restored_db = tmp_path / "restored" / "adkit.db"
    monkeypatch.setattr(adkit, "DB", restored_db)
    cli("import", str(bundle))
    before = hashlib.sha256(restored_db.read_bytes()).hexdigest()

    payload = json.loads(bundle.read_text())
    payload["entries"][0]["name"] = "tampered-entry"
    bundle.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(SystemExit, match="checksum verification failed"):
        cli("import", str(bundle))
    assert hashlib.sha256(restored_db.read_bytes()).hexdigest() == before


def test_import_rejects_untrusted_source_manifest_without_replacing_index(
    indexed, cli, tmp_path, monkeypatch
):
    bundle = tmp_path / "offline-export.json"
    cli("export", "--out", str(bundle))
    restored_db = tmp_path / "restored" / "adkit.db"
    monkeypatch.setattr(adkit, "DB", restored_db)
    cli("import", str(bundle))
    before = hashlib.sha256(restored_db.read_bytes()).hexdigest()

    payload = json.loads(bundle.read_text())
    payload["source_manifest"][0]["source_url"] = "https://attacker.invalid/repo.git"
    payload["bundle_sha256"] = hashlib.sha256(
        adkit._canonical_json({
            key: value for key, value in payload.items() if key != "bundle_sha256"
        })
    ).hexdigest()
    bundle.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(SystemExit, match="source URL"):
        cli("import", str(bundle))
    assert hashlib.sha256(restored_db.read_bytes()).hexdigest() == before


def test_import_rejects_duplicate_json_keys(tmp_path):
    bundle = tmp_path / "duplicate-keys.json"
    bundle.write_text('{"format":"adkit-offline-index","format":"other"}',
                      encoding="utf-8")
    with pytest.raises(SystemExit, match="duplicate JSON object key"):
        adkit.cmd_import(type("Args", (), {"bundle": str(bundle)})())
