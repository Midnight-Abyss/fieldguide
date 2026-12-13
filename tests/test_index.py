"""Build the index from the miniature tree, then query it the way the CLI does."""
from __future__ import annotations

import json

import adkit


def _record(store, item, result):
    """Record a stubbed call and return the stub's value in one expression."""
    store.append(item)
    return result


def test_build_index_populates_every_table(indexed):
    counts = dict(indexed.execute(
        "SELECT source, COUNT(*) FROM entries GROUP BY source").fetchall())
    assert counts == {
        "gtfobins": 1,
        "lolbas": 1,
        "wadcoms": 1,
        "hacktricks": 1,
        "payloads": 1,
        "internal": 1,
        "hackerrecipes": 1,
    }
    # one technique per gtfobins function, markdown block and recipe command
    techniques = indexed.execute("SELECT COUNT(*) FROM techniques").fetchone()[0]
    assert techniques == 2 + 1 + 1 + 2 + 1 + 1 + 1
    assert indexed.execute("SELECT COUNT(*) FROM facets").fetchone()[0] == 4


def test_build_index_records_freshness_metadata(indexed):
    meta = dict(indexed.execute("SELECT key, value FROM meta").fetchall())
    assert meta["built_at"].endswith("UTC")
    assert set(json.loads(meta["commits"])) == set(adkit.REPOS)


def test_build_index_records_source_provenance(indexed):
    meta = dict(indexed.execute("SELECT key, value FROM meta").fetchall())
    manifest = json.loads(meta["source_manifest"])
    assert {item["name"] for item in manifest} == set(adkit.REPOS)
    for item in manifest:
        assert item["source_url"] == adkit.REPOS[item["name"]]
        assert item["revision"]
        assert item["retrieved_at"].endswith("+00:00")
        assert len(item["content_digest"]) == 64
        assert item["license_metadata"]["status"] in {"recorded", "not-found"}


def test_fts_finds_an_entry_by_its_command(indexed):
    rows = adkit.fetch(indexed, "urlcache")
    assert [r["name"] for r in rows] == ["Certutil.exe"]


def test_punctuation_only_queries_fall_back_to_like_instead_of_crashing(indexed):
    # a quote tokenises away to nothing, so FTS cannot be used for it
    assert adkit.fts_query('"') is None
    assert [r["name"] for r in adkit.fetch(indexed, '"')] == ["awk"]


def test_fetch_without_a_query_lists_everything_by_source(indexed):
    rows = adkit.fetch(indexed, None)
    assert len(rows) == 7
    assert rows[0]["source"] == "gtfobins"


def test_techs_for_returns_commands_in_insertion_order(indexed):
    eid = indexed.execute(
        "SELECT id FROM entries WHERE name = 'GetNPUsers'").fetchone()[0]
    techs = adkit.techs_for(indexed, eid)
    assert [t["command"] for t in techs] == [
        "GetNPUsers.py test.local/ -dc-ip 10.10.10.1 -request"]


def test_connect_explains_how_to_build_when_the_index_is_missing(sources, monkeypatch):
    import pytest

    monkeypatch.setattr(adkit, "DB", sources.parent / "nowhere" / "adkit.db")
    with pytest.raises(SystemExit, match="build"):
        adkit.connect()


def test_failed_rebuild_keeps_the_previous_index(indexed, monkeypatch):
    import pytest

    indexed.close()
    monkeypatch.setattr(adkit, "ensure_sources", lambda refresh=False: None)
    monkeypatch.setattr(adkit, "load_cached",
                        lambda name, loader, full=False: (_ for _ in ()).throw(
                            RuntimeError("boom")))
    with pytest.raises(RuntimeError, match="boom"):
        adkit.build_index()
    conn = adkit.connect()
    try:
        assert conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 7
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        assert meta["schema_version"] == str(adkit.SCHEMA_VERSION)
    finally:
        conn.close()


def test_second_build_reuses_the_parse_cache(sources, monkeypatch):
    calls: list = []
    real = adkit.load_gtfobins
    monkeypatch.setattr(adkit, "load_gtfobins",
                        lambda root: _record(calls, 1, real(root)))
    monkeypatch.setattr(adkit, "ensure_sources", lambda refresh=False: None)
    adkit.build_index()
    adkit.build_index()
    assert len(calls) == 1
    adkit.build_index(full=True)
    assert len(calls) == 2


def test_cache_invalidates_when_a_source_file_changes(sources, monkeypatch):
    calls: list = []
    real = adkit.load_gtfobins
    monkeypatch.setattr(adkit, "load_gtfobins",
                        lambda root: _record(calls, 1, real(root)))
    monkeypatch.setattr(adkit, "ensure_sources", lambda refresh=False: None)
    adkit.build_index()
    target = sources / "gtfobins" / "_gtfobins" / "awk.md"
    target.write_text(target.read_text() + "\n<!-- changed -->\n")
    adkit.build_index()
    assert len(calls) == 2


def test_rebuilding_replaces_the_old_index(indexed, monkeypatch):
    indexed.close()
    monkeypatch.setattr(adkit, "ensure_sources", lambda refresh=False: None)
    adkit.build_index()
    conn = adkit.connect()
    try:
        assert conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 7
    finally:
        conn.close()


def _search_namespace(**overrides):
    import argparse
    base = dict(query=None, source=None, platform=None, kind=None, context=None,
                mitre=None, have=None, service=None, attack=None, limit=5,
                tech_limit=2, json=False, count_only=False, offset=0,
                sort="rank", exact=False, dedupe=False, tag=None)
    base.update(overrides)
    return argparse.Namespace(**base)


def test_commands_close_every_connection_they_open(indexed):
    # the fixture keeps one connection open; a command must not add to it
    before = list(adkit._OPEN_CONNECTIONS)
    adkit.cmd_search(_search_namespace(query="awk"))
    assert adkit._OPEN_CONNECTIONS == before


def test_error_path_closes_the_connection_too(indexed):
    import pytest

    before = list(adkit._OPEN_CONNECTIONS)
    with pytest.raises(SystemExit, match="no entry matches"):
        adkit.cmd_show(type("Args", (), {"name": "does-not-exist", "json": False})())
    assert adkit._OPEN_CONNECTIONS == before


def test_built_index_passes_sqlite_integrity_check(indexed):
    result = indexed.execute("PRAGMA integrity_check").fetchone()[0]
    assert result == "ok"
