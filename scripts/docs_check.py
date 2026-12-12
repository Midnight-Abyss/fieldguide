#!/usr/bin/env python3
"""Check that the docs still describe the programme that exists.

Two cheap, high-signal checks:

1. every `adkit ...` command line in a fenced block names a real subcommand,
   and every `--flag` on it is offered by that subcommand (or is a global);
2. every relative Markdown link resolves on disk.

Prose is ignored: only lines that *start* a command are parsed, so "adkit
prints a plan" does not trip the subcommand check.

    python3 scripts/docs_check.py [README.md docs/ROADMAP.md ...]
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FLAG = re.compile(r"(?<![\w-])(--?[A-Za-z][A-Za-z0-9-]*)")
SUBCOMMANDS = re.compile(r"\{([a-z_][a-z_,]*)\}")
LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
COMMAND = re.compile(r"^\s*(?:\$ )?(?:python3? )?adkit(?:\.py)?\s+(.*)$")


def help_text(*argv: str) -> str:
    env = {"COLUMNS": "200", "PATH": "/usr/bin:/bin", "HOME": "/tmp"}
    result = subprocess.run([sys.executable, str(ROOT / "adkit.py"), *argv, "--help"],
                            capture_output=True, text=True, timeout=60, env=env, cwd=ROOT)
    return result.stdout if result.returncode == 0 else ""


def interface() -> tuple[set[str], dict[str, set[str]]]:
    top = help_text()
    match = SUBCOMMANDS.search(top)
    names = {n for n in match.group(1).split(",") if n} if match else set()
    globals_ = set(FLAG.findall(top))
    per_command = {name: set(FLAG.findall(help_text(name))) for name in names}
    return globals_, per_command


def tokens(line: str) -> list[str]:
    """Split a command line into tokens, dropping comments and continuations."""
    line = line.rstrip()
    if line.endswith("\\"):
        line = line[:-1]
    line = re.split(r"\s+#", line, maxsplit=1)[0]
    return line.split()


def check_commands(path: Path, globals_: set[str], per_command: dict[str, set[str]]) -> list[str]:
    problems = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = COMMAND.match(line)
        if not match:
            continue
        words = tokens(match.group(1))
        if not words:
            continue
        # globals may come first (`adkit --profile goad ad --have hash`), so the
        # subcommand is the first word that names one, not necessarily words[0].
        head = next((w for w in words if w in per_command), None)
        allowed = set(globals_)
        if head:
            allowed |= per_command[head]
        elif not words[0].startswith("-"):
            problems.append(f"{path}:{number}: unknown subcommand {words[0]!r}")
            continue
        for word in words:
            if word.startswith("--") and word not in allowed:
                problems.append(f"{path}:{number}: {head} has no flag {word!r}")
    return problems


def check_links(path: Path) -> list[str]:
    problems = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        for target in LINK.findall(line):
            target = target.split(" ", 1)[0]
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            if not (path.parent / target.split("#", 1)[0]).exists():
                problems.append(f"{path}:{number}: broken link {target!r}")
    return problems


def main(argv: list[str]) -> int:
    paths = [Path(p) for p in (argv or ["README.md", "docs/ROADMAP.md", "docs/QUALITY.md"])]
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        print(f"missing doc(s): {', '.join(missing)}", file=sys.stderr)
        return 1
    globals_, per_command = interface()
    if not per_command:
        print("could not read the CLI interface from --help", file=sys.stderr)
        return 1
    problems = []
    for path in paths:
        problems += check_commands(path, globals_, per_command)
        problems += check_links(path)
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"docs: {len(paths)} file(s), {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
