"""The local web UI's handler wiring: status codes, guards and one run round trip.

The guard helpers have their own unit tests; these start the real server on an
ephemeral port so a missing `_authorized()` call or a wrong status code fails.
"""
from __future__ import annotations

import http.server
import json
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import adkit

TOKEN = "test-token"


def _record(store, item, result):
    """Record a stubbed call and return the stub's value in one expression."""
    store.append(item)
    return result


class RecordingServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer that publishes itself so tests can reach the port."""

    instances: list = []
    ready = threading.Event()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        type(self).instances.append(self)
        type(self).ready.set()


@contextmanager
def serving(monkeypatch, **overrides):
    RecordingServer.instances = []
    RecordingServer.ready = threading.Event()
    monkeypatch.setattr(http.server, "ThreadingHTTPServer", RecordingServer)
    ns = SimpleNamespace(bind="127.0.0.1", port=0, timeout=5, token=TOKEN,
                         allow_changes=False, targets="lab.test,10.0.0.0/24")
    for key, value in overrides.items():
        setattr(ns, key, value)
    thread = threading.Thread(target=adkit.cmd_web, args=(ns,), daemon=True)
    thread.start()
    assert RecordingServer.ready.wait(5), "server did not start"
    server = RecordingServer.instances[-1]
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def request(base, path, *, method="GET", headers=None, body=None, auth=True):
    """Return (status, body text). HTTP errors are values, not exceptions."""
    request_headers = dict(headers or {})
    if auth:
        request_headers.setdefault("X-ADKIT-Token", TOKEN)
    req = urllib.request.Request(base + path, method=method,
                                data=body, headers=request_headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read().decode()
        finally:
            exc.close()


def test_root_serves_the_page_without_a_token(monkeypatch):
    with serving(monkeypatch) as base:
        status, body = request(base, "/")
    assert status == 200
    assert "<!doctype html" in body.lower()


def test_missing_token_is_401(monkeypatch):
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/next", auth=False)
    assert status == 401
    assert json.loads(body)["error"] == "token required"


def test_foreign_origin_is_403_before_the_token_check(monkeypatch):
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/next", headers={"Origin": "http://evil.test"})
    assert status == 403
    assert json.loads(body)["error"] == "origin not allowed"


def test_unknown_path_is_404_even_with_a_token(monkeypatch):
    with serving(monkeypatch) as base:
        status, _ = request(base, "/api/nope")
    assert status == 404


def test_next_returns_a_plan_for_an_authorized_request(indexed, monkeypatch):
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/next?have=hash")
    assert status == 200
    plan = json.loads(body)
    assert plan["state"] == "hash"
    assert plan["steps"]


def test_unknown_ladder_state_is_400(indexed, monkeypatch):
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/next?have=nonsense")
    assert status == 400
    assert "no ladder" in json.loads(body)["error"]


def test_search_returns_results(indexed, monkeypatch):
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/search?q=awk")
    assert status == 200
    assert [r["name"] for r in json.loads(body)["results"]] == ["awk"]


def test_run_requires_json_content_type(indexed, monkeypatch):
    with serving(monkeypatch) as base:
        status, _ = request(base, "/api/run", method="POST",
                            headers={"Content-Type": "text/plain"}, body=b"{}")
    assert status == 415


def test_run_rejects_an_oversized_body(indexed, monkeypatch):
    with serving(monkeypatch) as base:
        status, _ = request(base, "/api/run", method="POST",
                            headers={"Content-Type": "application/json",
                                     "Content-Length": str(adkit.WEB_MAX_BODY + 1)},
                            body=b"{}")
    assert status == 413


def test_run_rejects_invalid_json(indexed, monkeypatch):
    with serving(monkeypatch) as base:
        status, _ = request(base, "/api/run", method="POST",
                            headers={"Content-Type": "application/json"}, body=b"{")
    assert status == 400


def test_run_rejects_a_command_outside_the_plan(indexed, monkeypatch):
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/run", method="POST",
                               headers={"Content-Type": "application/json"},
                               body=json.dumps({"have": "hash", "cmd": "rm -rf /"}).encode())
    assert status == 400
    assert json.loads(body)["error"] == "command is not in the current plan"


def _fixed_plan(risk="read"):
    return {"state": "hash", "steps": [{
        "target": "tgt", "hint": "hint", "commands": ["whoami"],
        "missing": [], "recipes": [], "more": "adkit.py ad --have tgt",
        "risk": risk}]}


def test_write_step_is_403_without_allow_changes(indexed, monkeypatch):
    monkeypatch.setattr(adkit, "web_plan", lambda *a, **kw: _fixed_plan("write"))
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/run", method="POST",
                               headers={"Content-Type": "application/json"},
                               body=json.dumps({"have": "hash", "cmd": "whoami"}).encode())
    assert status == 403
    assert "--allow-changes" in json.loads(body)["error"]


def test_target_outside_scope_is_403(indexed, monkeypatch):
    monkeypatch.setattr(adkit, "web_plan", lambda *a, **kw: _fixed_plan("read"))
    with serving(monkeypatch, targets="10.0.0.0/24") as base:
        status, body = request(base, "/api/run", method="POST",
                               headers={"Content-Type": "application/json"},
                               body=json.dumps({"have": "hash", "cmd": "whoami",
                                                "dc": "192.168.1.5"}).encode())
    assert status == 403
    assert "outside --targets" in json.loads(body)["error"]


def test_authorized_run_returns_output_evidence_and_next_state(indexed, monkeypatch):
    monkeypatch.setattr(adkit, "web_plan", lambda *a, **kw: _fixed_plan("read"))
    calls: list = []
    monkeypatch.setattr(adkit, "run_command",
                        lambda cmd, timeout: _record(calls, cmd, "NT AUTHORITY\\SYSTEM"))
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/run", method="POST",
                               headers={"Content-Type": "application/json"},
                               body=json.dumps({"have": "hash", "cmd": "whoami"}).encode())
    assert status == 200
    payload = json.loads(body)
    assert calls == ["whoami"]
    assert "NT AUTHORITY\\SYSTEM" in payload["output"]
    assert payload["next"] == "local_admin"


def test_real_plan_survives_a_full_plan_run_round_trip(indexed, monkeypatch):
    """No stubbed web_plan: the command the browser was offered is the one that runs."""
    ran: list = []
    monkeypatch.setattr(adkit, "run_command",
                        lambda cmd, timeout: _record(ran, cmd, "NT AUTHORITY\\SYSTEM"))
    with serving(monkeypatch) as base:
        status, body = request(
            base, "/api/next?have=hash&domain=lab.test&dc=10.0.0.1")
        assert status == 200
        plan = json.loads(body)
        step = next(s for s in plan["steps"]
                    if s["risk"] in ("read", "credential"))
        assert step["commands"], "a runnable step must carry a command"
        cmd = step["commands"][0]
        assert "lab.test" in " ".join(step["commands"])

        status, body = request(
            base, "/api/run", method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"have": "hash", "domain": "lab.test",
                             "dc": "10.0.0.1", "cmd": cmd}).encode())
    assert status == 200, body
    payload = json.loads(body)
    assert ran == [cmd]
    assert "NT AUTHORITY\\SYSTEM" in payload["output"]
    assert payload["evidence"]
    assert payload["next"] == "local_admin"


def test_timeout_is_504(indexed, monkeypatch):
    import subprocess

    monkeypatch.setattr(adkit, "web_plan", lambda *a, **kw: _fixed_plan("read"))

    def boom(cmd, timeout):
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(adkit, "run_command", boom)
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/run", method="POST",
                               headers={"Content-Type": "application/json"},
                               body=json.dumps({"have": "hash", "cmd": "whoami"}).encode())
    assert status == 504
    assert json.loads(body)["error"] == "timed out"

def test_web_ui_renders_untrusted_content_without_html_sinks():
    """Upstream/plugin/session strings must remain text, never executable markup."""
    from pathlib import Path

    source = Path(adkit.__file__).read_text(encoding="utf-8")
    assert ".innerHTML" not in source
    assert "textContent=String(step.target||'')" in source
    assert "textContent=String(item.name||'')" in source
    assert "textContent=String(item.id||'')" in source


def test_web_token_is_read_from_fragment_not_query_string():
    source = Path(adkit.__file__).read_text(encoding="utf-8")
    assert "location.hash.slice(1)" in source
    assert "location.search).get('token')" not in source
    assert 'parse_qs(query).get("token")' not in source
    assert "X-Frame-Options" in source
    assert "Referrer-Policy" in source


def test_query_string_token_is_not_accepted(monkeypatch):
    with serving(monkeypatch) as base:
        status, body = request(base, f"/api/next?token={TOKEN}", auth=False)
    assert status == 401
    assert json.loads(body)["error"] == "token required"


def test_run_refuses_a_plan_command_outside_the_allowlist(indexed, monkeypatch):
    plan = {"state": "hash", "steps": [{
        "target": "tgt", "hint": "hint", "commands": ["rm -rf /"],
        "missing": [], "recipes": [], "more": "", "risk": "read"}]}
    monkeypatch.setattr(adkit, "web_plan", lambda *a, **kw: plan)
    calls: list = []
    monkeypatch.setattr(adkit, "run_command",
                        lambda cmd, timeout: _record(calls, cmd, ""))
    with serving(monkeypatch) as base:
        status, body = request(base, "/api/run", method="POST",
                               headers={"Content-Type": "application/json"},
                               body=json.dumps({"have": "hash", "cmd": "rm -rf /"}).encode())
    assert status == 403
    assert "allowlist" in json.loads(body)["error"]
    assert calls == []
