"""Report export uses the same redaction as the runbook."""
from __future__ import annotations

import argparse
import json
import os
import stat

import adkit


def args(**overrides):
    base = dict(runbook=None, session=None, format="md",
                title="Test report", out=None)
    base.update(overrides)
    return argparse.Namespace(**base)


def test_report_redacts_literal_credentials(tmp_path, capsys):
    runbook = tmp_path / "runbook.md"
    runbook.write_text("# runbook\n\n- [x] tool -p 'hunter2' host\n"
                       "- [x] tool -hashes :31d6cfe0d16ae931b73c59d7e0c089c0\n")
    adkit.cmd_report(args(runbook=str(runbook)))
    out = capsys.readouterr().out
    assert "hunter2" not in out
    assert "31d6cfe0d16ae931b73c59d7e0c089c0" not in out
    assert "Test report" in out


def test_report_html_escapes_and_json_has_metadata(tmp_path, capsys):
    runbook = tmp_path / "runbook.md"
    runbook.write_text("<script>alert(1)</script>\n")
    adkit.cmd_report(args(runbook=str(runbook), format="html"))
    out = capsys.readouterr().out
    assert "<script>alert(1)</script>" not in out
    assert "&lt;script&gt;" in out

    adkit.cmd_report(args(runbook=str(runbook), format="json"))
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["generated"].endswith("UTC")
    assert "script" in payload["content"]
    assert payload["sections"] == []


def test_report_groups_runbook_sections(tmp_path, capsys):
    runbook = tmp_path / "runbook.md"
    runbook.write_text("# runbook\n\n## 2026-01-01 \u2014 from `hash`\n\n- [ ] TGT\n"
                       "  ```\n  getTGT\n  ```\n")
    adkit.cmd_report(args(runbook=str(runbook), format="json"))
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["sections"]) == 1
    assert payload["sections"][0]["title"].startswith("2026-01-01")
    assert "getTGT" in "\n".join(payload["sections"][0]["lines"])


def test_report_can_include_a_session_checkpoint(tmp_path, monkeypatch, capsys):
    sessions = tmp_path / "sessions"
    adkit.save_session({"id": "eng-1", "state": "hash", "goal": "shell",
                        "values": {"domain": "lab.test",
                                   "hash": "deadbeef"},
                        "artifacts": {"hash": "deadbeef"}},
                       directory=sessions)
    monkeypatch.setattr(adkit, "SESSION_DIR", sessions)
    runbook = tmp_path / "runbook.md"
    runbook.write_text("done\n")
    adkit.cmd_report(args(runbook=str(runbook), session="eng-1", format="json"))
    payload = json.loads(capsys.readouterr().out)
    assert payload["session"]["state"] == "hash"
    assert payload["session"]["values"]["hash"] == "<redacted>"
    assert payload["session"]["artifacts"]["hash"] == "<redacted>"


def test_report_file_is_private(tmp_path, capsys):
    runbook = tmp_path / "runbook.md"
    runbook.write_text("done\n")
    out = tmp_path / "report.html"
    adkit.cmd_report(args(runbook=str(runbook), format="html", out=str(out)))
    assert out.exists()
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert "wrote html report" in capsys.readouterr().out
