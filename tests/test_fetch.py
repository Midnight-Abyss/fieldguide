"""Remote intake: HTTPS/cloud/SSH transports, limits, provenance and redaction."""
from __future__ import annotations

import hashlib
import json
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

import adkit

PAYLOAD = b"hello from the lab\n"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/missing"):
            self.send_error(404)
            return
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/metadata")
            self.end_headers()
            return
        body = b"x" * 4096 if self.path.startswith("/big") else PAYLOAD
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        pass


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(2)


def fetch_args(tmp_path, monkeypatch, **overrides):
    monkeypatch.setattr(adkit, "INTAKE_DIR", tmp_path / "intake")
    monkeypatch.setattr(adkit, "INTAKE_MANIFEST", tmp_path / "intake.jsonl")
    base = dict(target=None, transport="auto", header=None, token_env=None,
                mirror=None, sha256=None, max_bytes=25 * 1024 * 1024,
                timeout=5.0, retries=0, allow_http=True, insecure=False,
                trust_host=False, output=None, list=False, json=False)
    base.update(overrides)
    return SimpleNamespace(**base)


def entries(tmp_path) -> list[dict]:
    manifest = tmp_path / "intake.jsonl"
    if not manifest.exists():
        return []
    return [json.loads(line) for line in manifest.read_text().splitlines()]


def test_fetch_stores_content_addressed_bytes_with_provenance(server, tmp_path,
                                                              monkeypatch):
    args = fetch_args(tmp_path, monkeypatch, target=f"{server}/ok")
    adkit.cmd_fetch(args)
    recorded = entries(tmp_path)
    assert len(recorded) == 1
    digest = hashlib.sha256(PAYLOAD).hexdigest()
    assert recorded[0]["sha256"] == digest
    assert recorded[0]["transport"] == "http"
    assert recorded[0]["bytes"] == len(PAYLOAD)
    assert recorded[0]["content_type"] == "text/plain"
    assert Path(recorded[0]["path"]).read_bytes() == PAYLOAD
    assert Path(recorded[0]["path"]).stat().st_mode & 0o777 == 0o600


def test_a_second_fetch_reuses_the_same_blob(server, tmp_path, monkeypatch):
    args = fetch_args(tmp_path, monkeypatch, target=f"{server}/ok")
    adkit.cmd_fetch(args)
    adkit.cmd_fetch(args)
    assert len(entries(tmp_path)) == 2
    assert len(list((tmp_path / "intake").iterdir())) == 1


def test_plain_http_requires_an_explicit_flag(server, tmp_path, monkeypatch, capsys):
    args = fetch_args(tmp_path, monkeypatch, target=f"{server}/ok", allow_http=False)
    with pytest.raises(SystemExit) as exc:
        adkit.cmd_fetch(args)
    assert exc.value.code == 1
    assert "--allow-http" in capsys.readouterr().err
    assert entries(tmp_path) == []


def test_max_bytes_refuses_an_oversized_object(server, tmp_path, monkeypatch, capsys):
    args = fetch_args(tmp_path, monkeypatch, target=f"{server}/big", max_bytes=1024)
    with pytest.raises(SystemExit) as exc:
        adkit.cmd_fetch(args)
    assert exc.value.code == 1
    assert "--max-bytes" in capsys.readouterr().err
    assert entries(tmp_path) == []


def test_sha256_mismatch_aborts_before_storing(server, tmp_path, monkeypatch):
    args = fetch_args(tmp_path, monkeypatch, target=f"{server}/ok", sha256="0" * 64)
    with pytest.raises(SystemExit) as exc:
        adkit.cmd_fetch(args)
    assert exc.value.code == 1
    assert entries(tmp_path) == []


def test_mirror_takes_over_when_the_primary_is_down(server, tmp_path, monkeypatch):
    args = fetch_args(tmp_path, monkeypatch, target="http://127.0.0.1:1/nope",
                      mirror=[f"{server}/ok"])
    adkit.cmd_fetch(args)
    recorded = entries(tmp_path)
    assert len(recorded) == 1
    assert recorded[0]["uri"].endswith("/ok")


def test_header_secrets_never_reach_the_manifest(server, tmp_path, monkeypatch,
                                                 capsys):
    monkeypatch.setenv("ADKIT_TEST_TOKEN", "sup3r-s3cret")
    args = fetch_args(tmp_path, monkeypatch, target=f"{server}/ok",
                      header=["Authorization: Bearer sup3r-s3cret"],
                      token_env="ADKIT_TEST_TOKEN")
    adkit.cmd_fetch(args)
    text = (tmp_path / "intake.jsonl").read_text()
    assert "sup3r-s3cret" not in text
    assert "sup3r-s3cret" not in capsys.readouterr().out


def test_header_injection_is_rejected(tmp_path, monkeypatch):
    args = fetch_args(tmp_path, monkeypatch, target="http://127.0.0.1:1/x",
                      header=["X-Test: ok\r\nX-Evil: 1"])
    with pytest.raises(SystemExit):
        adkit.cmd_fetch(args)


@pytest.mark.parametrize("uri,expected", [
    ("s3://bucket/path/to/report.json",
     "https://bucket.s3.amazonaws.com/path/to/report.json"),
    ("gs://bucket/report.json", "https://storage.googleapis.com/bucket/report.json"),
    ("az://account/container/blob.json",
     "https://account.blob.core.windows.net/container/blob.json"),
    ("s3://bucket/key?sig=abc", "https://bucket.s3.amazonaws.com/key?sig=abc"),
])
def test_cloud_uris_map_to_their_https_endpoint(uri, expected):
    assert adkit.cloud_url(uri) == expected


def test_redact_uri_drops_signed_query_strings():
    redacted = adkit.redact_uri("https://h/p?a=1&token=secret")
    assert redacted == "https://h/p?<redacted>"
    assert "secret" not in redacted


def test_ssh_fetch_checks_host_keys_and_quotes_the_path(monkeypatch):
    calls: list = []
    monkeypatch.setattr(adkit.shutil, "which", lambda name: "/usr/bin/ssh")

    def fake_run(command, **_kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout=b"data", stderr=b"")

    monkeypatch.setattr(adkit.subprocess, "run", fake_run)
    data, _, code = adkit.fetch_ssh("bob@10.0.0.9:/tmp/with space.txt", 5, 1024, False)
    assert data == b"data" and code == 0
    command = calls[0]
    assert "StrictHostKeyChecking=yes" in command
    assert command[-1] == "'/tmp/with space.txt'"


def test_list_json_reports_what_was_fetched(server, tmp_path, monkeypatch, capsys):
    adkit.cmd_fetch(fetch_args(tmp_path, monkeypatch, target=f"{server}/ok"))
    capsys.readouterr()
    adkit.cmd_fetch(fetch_args(tmp_path, monkeypatch, list=True, json=True))
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["entries"][0]["sha256"] == hashlib.sha256(PAYLOAD).hexdigest()


def test_output_copies_the_object_to_the_requested_path(server, tmp_path,
                                                       monkeypatch):
    target = tmp_path / "runbook.md"
    args = fetch_args(tmp_path, monkeypatch, target=f"{server}/ok",
                      output=str(target))
    adkit.cmd_fetch(args)
    assert target.read_bytes() == PAYLOAD
    assert target.stat().st_mode & 0o777 == 0o600


def test_fetch_refuses_automatic_redirects_to_other_hosts(server):
    with pytest.raises(urllib.error.HTTPError) as exc:
        adkit.fetch_http(
            f"{server}/redirect",
            headers={},
            timeout=2,
            max_bytes=1024,
            insecure=False,
            allow_http=True,
        )
    assert exc.value.code == 302
