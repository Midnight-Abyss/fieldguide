"""Standalone claims: selfcheck, the portable lock, and the foreign-binary guard."""
from __future__ import annotations

import json
import os
import re
import threading
from types import SimpleNamespace

import pytest

import adkit


def test_selfcheck_proves_the_hard_requirements(capsys):
    adkit.cmd_selfcheck(SimpleNamespace(json=False, config=None))
    out = capsys.readouterr().out
    assert "adkit " in out and "selfcheck" in out
    assert "PASS  python" in out
    assert "PASS  sqlite-fts5" in out
    assert "0 failed" in out


def test_selfcheck_json_is_machine_readable(capsys):
    adkit.cmd_selfcheck(SimpleNamespace(json=True, config=None))
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["version"] == adkit.__version__
    names = {row["name"] for row in payload["checks"]}
    assert {"python", "sqlite-fts5", "index", "lock", "fzf", "clipboard"} <= names
    assert all(row["status"] in {"PASS", "WARN", "FAIL"} for row in payload["checks"])


def test_missing_index_warns_instead_of_failing(tmp_path, monkeypatch):
    monkeypatch.setattr(adkit, "DB", tmp_path / "absent.db")
    rows = adkit.selfcheck_rows(SimpleNamespace(config=None))
    index = next(row for row in rows if row["name"] == "index")
    assert index["status"] == "WARN"
    assert "build" in index["detail"]


@pytest.mark.parametrize("magic,sys_platform,fits", [
    (b"\x7fELF\x02\x01\x01", "linux", True),
    (b"\x7fELF\x02\x01\x01", "darwin", False),
    (b"MZ\x90\x00", "win32", True),
    (b"MZ\x90\x00", "linux", False),
    (b"#!/bin/sh\n", "win32", True),
    (b"#!/bin/sh\n", "linux", True),
])
def test_bundled_binary_must_match_the_host(tmp_path, monkeypatch, magic,
                                            sys_platform, fits):
    path = tmp_path / "fzf"
    path.write_bytes(magic)
    monkeypatch.setattr(adkit.sys, "platform", sys_platform)
    assert adkit.binary_runs_here(path) is fits


def test_append_private_locks_and_creates_private_files(tmp_path):
    path = tmp_path / "nested" / "journal.jsonl"
    adkit._append_private(path, "one\n")
    adkit._append_private(path, "two\n")
    assert path.read_text() == "one\ntwo\n"
    if os.name != "nt":
        assert path.stat().st_mode & 0o777 == 0o600
    assert adkit.lock_backend() in {"fcntl", "msvcrt", "none"}


def test_concurrent_appends_do_not_interleave(tmp_path):
    path = tmp_path / "journal.jsonl"

    def worker(index: int) -> None:
        for row in range(20):
            adkit._append_private(path, f"{index:02d}-{row:02d}\n")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    lines = path.read_text().splitlines()
    assert len(lines) == 160
    assert all(re.fullmatch(r"\d{2}-\d{2}", line) for line in lines)
