"""Every subcommand's flag set, frozen.

Formatting differs across Python 3.10-3.13 (option wrapping, metavar spacing),
so this compares the *set of option strings*, not the rendered text: a renamed
or deleted flag fails, a reflowed help line does not.

Regenerate after an intentional change:

    ADKIT_UPDATE_SNAPSHOTS=1 python -m pytest tests/test_help_snapshot.py
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = Path(__file__).with_name("help_snapshot.json")

FLAG = re.compile(r"(?<![\w-])(--?[A-Za-z][A-Za-z0-9-]*)")
SUBCOMMANDS = re.compile(r"\{([a-z_][a-z_,]*)\}")


def help_text(*argv: str) -> str:
    env = dict(os.environ, COLUMNS="200")
    result = subprocess.run(
        [sys.executable, str(ROOT / "adkit.py"), *argv, "--help"],
        capture_output=True, text=True, timeout=60, env=env, cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def flags(text: str) -> list[str]:
    return sorted({flag for flag in FLAG.findall(text) if flag != "-"})


def snapshot() -> dict[str, list[str]]:
    top = help_text()
    match = SUBCOMMANDS.search(top)
    assert match, "could not find the subcommand list in --help"
    names = [name for name in match.group(1).split(",") if name]
    out = {"": flags(top)}
    for name in names:
        out[name] = flags(help_text(name))
    return out


def test_every_subcommand_flag_is_in_the_snapshot():
    current = snapshot()
    if os.environ.get("ADKIT_UPDATE_SNAPSHOTS"):
        SNAPSHOT.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n")
        return
    expected = json.loads(SNAPSHOT.read_text())
    assert set(current) == set(expected), (
        f"subcommands changed: added={sorted(set(current) - set(expected))} "
        f"removed={sorted(set(expected) - set(current))}")
    for command in sorted(current):
        added = sorted(set(current[command]) - set(expected[command]))
        removed = sorted(set(expected[command]) - set(current[command]))
        assert not added and not removed, (
            f"{command or 'adkit'}: added={added} removed={removed}; "
            "regenerate with ADKIT_UPDATE_SNAPSHOTS=1 if intentional")
