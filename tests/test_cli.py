"""End-to-end checks that need no index: the parser, version, doctor and the
runbook writer. These mirror what CI's shell smoke tests assert."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

import adkit

ROOT = Path(__file__).resolve().parents[1]


def run(*args, cwd=None, env=None):
    return subprocess.run([sys.executable, str(ROOT / "adkit.py"), *args],
                          capture_output=True, text=True, cwd=cwd, timeout=120,
                          env=env)


def test_version_flag_matches_the_packaged_version():
    out = run("--version")
    assert out.returncode == 0
    assert out.stdout.strip() == f"adkit {adkit.__version__}"


def test_pyproject_and_module_agree_on_the_version():
    text = (ROOT / "pyproject.toml").read_text()
    assert 'attr = "adkit.__version__"' in text


def test_help_lists_the_ad_ladder():
    out = run("--help")
    assert out.returncode == 0
    for command in ("build", "search", "ad", "doctor", "validate", "session", "web", "import"):
        assert command in out.stdout


def test_doctor_json_is_machine_readable():
    import json

    out = run("doctor", "--json")
    assert out.returncode == 0
    payload = json.loads(out.stdout)
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["python"]
    assert "tools" in payload and "index" in payload


def test_validate_without_an_index_explains_how_to_build_one(tmp_path):
    import os

    env = dict(os.environ, ADKIT_HOME=str(tmp_path))
    out = run("validate", "--dc", "127.0.0.1", "--timeout", "0.05", env=env)
    assert out.returncode != 0
    assert "build" in (out.stdout + out.stderr)


def test_doctor_reports_python_and_fzf():
    out = run("doctor")
    assert out.returncode == 0
    assert out.stdout.startswith("python ")
    assert "fzf " in out.stdout


def test_ladder_substitutes_the_lab_and_keeps_adcs_transitions():
    out = run("ad", "--have", "hash", "--next", "--domain", "sevenkingdoms.local",
              "--dc", "192.168.56.10", "--host", "192.168.56.50")
    assert out.returncode == 0
    assert "sevenkingdoms.local" in out.stdout
    assert "-dc-ip 192.168.56.10" in out.stdout
    assert "certipy" in out.stdout.lower()


def test_config_set_is_read_by_the_ladder(tmp_path):
    import os
    import stat

    cfg = tmp_path / "config.yml"
    out = run("--config", str(cfg), "config", "set", "domain", "lab.test")
    assert out.returncode == 0, out.stderr
    out = run("--config", str(cfg), "config", "set", "dc", "10.10.10.10")
    assert out.returncode == 0, out.stderr
    # chmod 0600 is real on POSIX; Windows has no equivalent and keeps the file
    # readable by the owner, so only assert what the platform can enforce.
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(cfg).st_mode) == 0o600
    assert "domain: lab.test" in cfg.read_text()

    ladder = run("--config", str(cfg), "ad", "--have", "hash", "--next")
    assert ladder.returncode == 0, ladder.stderr
    assert "lab.test" in ladder.stdout
    assert "10.10.10.10" in ladder.stdout
    assert "test.local" not in ladder.stdout


def test_profile_overrides_default_and_env_overrides_profile(tmp_path):
    import os

    cfg = tmp_path / "config.yml"
    run("--config", str(cfg), "config", "set", "domain", "default.test")
    run("--config", str(cfg), "config", "set", "profiles.goad.domain",
        "goad.test")

    profiled = run("--config", str(cfg), "--profile", "goad",
                   "ad", "--have", "hash", "--next")
    assert "goad.test" in profiled.stdout

    env = dict(os.environ, ADKIT_DOMAIN="env.test")
    from_env = run("--config", str(cfg), "--profile", "goad",
                   "ad", "--have", "hash", "--next", env=env)
    assert "env.test" in from_env.stdout


def test_config_get_and_unset(tmp_path):
    cfg = tmp_path / "config.yml"
    run("--config", str(cfg), "config", "set", "domain", "lab.test")
    assert run("--config", str(cfg), "config", "get", "domain").stdout.strip() == "lab.test"
    run("--config", str(cfg), "config", "unset", "domain")
    missing = run("--config", str(cfg), "config", "get", "domain")
    assert missing.returncode != 0


def test_widget_supports_powershell():
    out = run("widget", "--shell", "powershell")
    assert out.returncode == 0
    assert "PSConsoleReadLine" in out.stdout
    assert "Ctrl+g" in out.stdout


def test_shell_completion_covers_every_supported_shell():
    for shell, marker in (("bash", "complete -F _adkit"),
                          ("zsh", "#compdef adkit"),
                          ("fish", "complete -c adkit")):
        out = run("completion", shell)
        assert out.returncode == 0
        assert marker in out.stdout
    assert "no_creds" in run("completion", "bash").stdout


def test_ladder_json_has_a_version_and_risk_classes():
    import json

    out = run("ad", "--have", "hash", "--next", "--json",
              "--domain", "sevenkingdoms.local", "--dc", "192.168.56.10")
    assert out.returncode == 0
    payload = json.loads(out.stdout)
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["have"] == "hash"
    assert payload["steps"]
    assert {"read", "credential", "write", "privilege"} >= {
        s["risk"] for s in payload["steps"]}
    assert all("commands" in s and "target" in s for s in payload["steps"])


def test_session_dry_run_json_is_machine_readable():
    import json

    out = run("session", "--have", "hash", "--domain", "sevenkingdoms.local",
              "--dc", "192.168.56.10", "--dry-run", "--json")
    assert out.returncode == 0
    payload = json.loads(out.stdout)
    assert payload["state"] == "hash"
    assert payload["steps"][0]["commands"][0]["command"]
    assert any("missing" in c for s in payload["steps"] for c in s["commands"])


def test_safe_ladder_hides_destructive_steps():
    out = run("ad", "--have", "hash", "--next", "--safe",
              "--domain", "sevenkingdoms.local", "--dc", "192.168.56.10")
    assert out.returncode == 0
    assert "secretsdump" not in out.stdout.lower()
    assert "shadow auto" not in out.stdout.lower()
    assert "risk: privilege" not in out.stdout


def test_unknown_ladder_state_is_rejected_by_name(tmp_path):
    out = run("ad", "--have", "skeleton-key", "--next", cwd=tmp_path)
    assert out.returncode != 0
    assert "known:" in out.stderr or "known:" in out.stdout


def test_session_dry_run_flags_unfilled_adcs_placeholders(tmp_path):
    out = run("session", "--have", "hash", "--domain", "sevenkingdoms.local",
              "--dc", "192.168.56.10", "--dry-run", cwd=tmp_path)
    assert out.returncode == 0
    assert "needs ca_ip" in out.stdout


def test_save_writes_a_checkbox_runbook(tmp_path):
    runbook = tmp_path / "runbook.md"
    out = run("ad", "--have", "hash", "--next", "--domain", "sevenkingdoms.local",
              "--dc", "192.168.56.10", "--save", "--runbook", str(runbook))
    assert out.returncode == 0
    body = runbook.read_text()
    assert "- [ ]" in body
    assert "hash" in body


def test_data_home_stays_in_a_source_checkout():
    assert adkit.data_home() == ROOT
    assert adkit.SRC == ROOT / "sources"


def test_data_home_can_be_overridden(monkeypatch, tmp_path):
    monkeypatch.setenv("ADKIT_HOME", str(tmp_path))
    assert adkit.data_home() == tmp_path


def test_data_home_moves_out_of_site_packages(tmp_path, monkeypatch):
    # an installed copy must not write its index next to the module
    monkeypatch.delenv("ADKIT_HOME", raising=False)
    monkeypatch.setattr(adkit, "BASE", tmp_path / "site-packages")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert adkit.data_home() == tmp_path / "xdg" / "adkit"


def test_stats_without_an_index_says_build(tmp_path, monkeypatch):
    monkeypatch.setattr(adkit, "DB", tmp_path / "missing" / "adkit.db")
    with pytest.raises(SystemExit, match="build"):
        adkit.cmd_stats(type("Args", (), {})())
