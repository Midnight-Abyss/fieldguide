"""Pathfinding across the ladder graph."""
from __future__ import annotations

import argparse
import json

import pytest

import adkit


def args(**overrides):
    base = dict(start="no_creds", to="hash", avoid=None, safe=False,
                commands=False, json=False, domain="lab.test",
                dc="10.0.0.1", host=None)
    base.update(overrides)
    return argparse.Namespace(**base)


def test_graph_is_built_from_the_same_step_printer():
    graph = adkit.ladder_graph("lab.test", "10.0.0.1")
    assert "no_creds" in graph
    assert "username" in graph["no_creds"]
    assert graph["no_creds"]["username"][0]["risk"] == "read"
    # Hash is reachable by DCSync (privilege) and shadow credentials (write)
    assert {"privilege", "write"} <= {s["risk"] for s in graph["hash"]["hash"]}


def test_path_finds_a_route_and_uses_risk_weighted_edges(capsys):
    adkit.cmd_path(args(to="hash"))
    out = capsys.readouterr().out
    assert out.startswith("path: no_creds -> hash")
    assert "no_creds ->" in out
    assert "-> hash" in out


def test_safe_path_avoids_write_and_privilege_edges(capsys):
    adkit.cmd_path(args(to="hash", safe=True, json=True))
    payload = json.loads(capsys.readouterr().out)
    assert payload["steps"]
    assert all(step["risk"] in ("read", "credential") for step in payload["steps"])


def test_avoiding_every_credential_class_can_make_a_goal_unreachable():
    with pytest.raises(SystemExit, match="no path"):
        adkit.cmd_path(args(to="hash", avoid="credential"))


def test_unknown_risk_class_is_rejected():
    with pytest.raises(SystemExit, match="unknown risk"):
        adkit.cmd_path(args(to="hash", avoid="everything"))


def test_path_json_has_edges_and_cost(capsys):
    adkit.cmd_path(args(to="tgs", json=True, commands=True))
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == adkit.JSON_SCHEMA_VERSION
    assert payload["to"] == "tgs"
    assert payload["cost"] > 0
    assert payload["steps"][-1]["to"] == "tgs"
