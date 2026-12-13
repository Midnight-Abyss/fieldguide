"""Search filters, pagination and the versioned JSON contract."""
from __future__ import annotations

import argparse
import json

import adkit


def args(**overrides):
    base = dict(query=None, source=None, platform=None, kind=None, context=None,
                mitre=None, have=None, service=None, attack=None, limit=10,
                tech_limit=2, json=False, count_only=False, offset=0,
                sort="rank", exact=False, dedupe=False, tag=None)
    base.update(overrides)
    return argparse.Namespace(**base)


def test_multiple_sources_are_unioned(indexed, capsys):
    adkit.cmd_search(args(source=["gtfobins", "lolbas"]))
    out = capsys.readouterr().out
    assert "[gtfobins] awk" in out
    assert "[lolbas] Certutil.exe" in out


def test_offset_pages_through_results(indexed, capsys):
    adkit.cmd_search(args(sort="name", limit=1))
    first = capsys.readouterr().out
    adkit.cmd_search(args(sort="name", limit=1, offset=1))
    second = capsys.readouterr().out
    first_name = next(line for line in first.splitlines() if line.startswith("["))
    second_name = next(line for line in second.splitlines() if line.startswith("["))
    assert first_name != second_name


def test_exact_matches_only_the_entry_name(indexed, capsys):
    adkit.cmd_search(args(query="awk", exact=True))
    assert "[gtfobins] awk" in capsys.readouterr().out
    adkit.cmd_search(args(query="aw", exact=True, count_only=True))
    assert capsys.readouterr().out.strip() == "0"


def test_mitre_filter_uses_technique_metadata(indexed, capsys):
    adkit.cmd_search(args(mitre=["T1059"]))
    out = capsys.readouterr().out
    assert "[gtfobins] awk" in out
    assert "Certutil.exe" not in out


def test_dedupe_keeps_one_entry_per_tool():
    rows = [{"name": "certutil", "platform": "windows"},
            {"name": "Certutil", "platform": "windows"},
            {"name": "certutil", "platform": "linux"}]
    assert len(adkit.dedupe_rows(rows)) == 2


def test_show_resolves_a_gtfobins_alias(indexed, capsys):
    adkit.cmd_show(argparse.Namespace(name="gawk", json=False))
    out = capsys.readouterr().out
    assert "[gtfobins] awk" in out


def test_web_search_uses_the_same_query_layer(indexed):
    payload = adkit.web_search("urlcache", limit=2)
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["count"] >= 1
    assert payload["results"][0]["name"] == "Certutil.exe"
    assert payload["results"][0]["provenance"]["name"] == "lolbas"
    assert payload["results"][0]["provenance"]["content_digest"]
    assert len(payload["results"]) <= 2


def test_tags_filter_search_results(indexed, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(adkit, "TAGS_FILE", tmp_path / "tags.json")
    assert adkit.update_tags("awk", ["engagement"], []) == ["engagement"]
    assert adkit.load_tags() == {"awk": ["engagement"]}
    assert adkit.update_tags("awk", [], ["engagement"]) == []
    adkit.update_tags("awk", ["engagement"], [])
    adkit.cmd_search(args(query="awk", tag=["engagement"], exact=True, json=True))
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    adkit.cmd_search(args(query="awk", tag=["other"], exact=True, json=True))
    assert json.loads(capsys.readouterr().out)["count"] == 0


def test_count_only_and_json_contract(indexed, capsys):
    adkit.cmd_search(args(count_only=True))
    assert capsys.readouterr().out.strip() == "7"

    adkit.cmd_search(args(json=True, limit=2, offset=1))
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["count"] == 7
    assert payload["offset"] == 1
    assert len(payload["results"]) == 2
    assert payload["results"][0]["provenance"]["revision"]
