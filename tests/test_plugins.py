"""Declarative local sources load without importing Python."""
from __future__ import annotations

import adkit


def write_plugin(root, name, body):
    root.mkdir(parents=True, exist_ok=True)
    path = root / name
    path.write_text(body)
    return path


def test_yaml_plugin_builds_entries_and_commands(tmp_path):
    root = tmp_path / "plugins"
    write_plugin(root, "lab.yml", """
source: lab
entries:
  - name: LabTool
    platform: windows
    description: A local lab helper.
    aliases: [lt]
    meta:
      url: https://example.test/labtool
    commands:
      - kind: shell
        command: LabTool.exe --shell
        notes: local only
      - LabTool.exe --enum
""")
    entries = adkit.load_plugins(root)
    assert len(entries) == 1
    entry = entries[0]
    assert entry.source == "lab"
    assert entry.name == "LabTool"
    assert entry.meta["aliases"] == ["lt"]
    assert entry.techs[1].command == "LabTool.exe --enum"


def test_json_plugin_and_bad_files_are_handled(tmp_path, capsys):
    root = tmp_path / "plugins"
    write_plugin(root, "one.json", '{"source": "jsonlab", "entries": '
                                    '[{"name": "JTool", "commands": ["j"]}]}')
    write_plugin(root, "broken.yml", "entries: [")
    entries = adkit.load_plugins(root)
    assert [entry.name for entry in entries] == ["JTool"]
    assert "skipped plugin broken.yml" in capsys.readouterr().err


def test_plugins_are_indexed_as_a_source(sources, tmp_path, monkeypatch):
    root = tmp_path / "plugins"
    write_plugin(root, "lab.yml", """
source: lab
entries:
  - name: LabTool
    description: indexed
    commands:
      - command: LabTool.exe --enum
""")
    monkeypatch.setattr(adkit, "PLUGIN_DIR", root)
    monkeypatch.setattr(adkit, "ensure_sources", lambda refresh=False: None)
    adkit.build_index()
    conn = adkit.connect()
    try:
        row = conn.execute(
            "SELECT * FROM entries WHERE name = 'LabTool'").fetchone()
        assert row is not None
        assert row["source"] == "lab"
        assert adkit.techs_for(conn, row["id"])[0]["command"].endswith("--enum")
    finally:
        conn.close()
