#!/usr/bin/env bash
# adkit quality gate: compile, lint, tests with a coverage floor, whitespace.
#
# Every check prints PASS or FAIL. A check whose tool is missing prints
# NOT VERIFIED and never counts as a pass. Exit status is 1 if anything failed.
#
#   python3 -m pip install -e '.[dev]'
#   bash scripts/verify.sh
set -uo pipefail
cd "$(dirname "$0")/.."

failures=0
checks=0

check() {
    local name=$1
    shift
    checks=$((checks + 1))
    local output status
    output=$("$@" 2>&1)
    status=$?
    if [ "$status" -eq 0 ]; then
        printf 'PASS  %s\n' "$name"
    else
        printf 'FAIL  %s\n' "$name"
        printf '%s\n' "$output" | tail -25 | sed 's/^/      /'
        failures=$((failures + 1))
    fi
}

not_verified() {
    printf 'NOT VERIFIED  %s\n' "$1"
}

check "compile adkit.py" python -m py_compile adkit.py
check "lint (ruff)" ruff check adkit.py tests

if python -c 'import bandit' >/dev/null 2>&1; then
    # medium and above; the low shell=True hits are the tool's purpose
    check "security (bandit, medium+)" python -m bandit -q -r adkit.py -ll
else
    not_verified "security (bandit not installed: pip install -e '.[dev]')"
fi
if python -c 'import mypy' >/dev/null 2>&1; then
    # new code only: scripts/ and tests/; adkit.py has its own annotation backlog
    check "types (mypy, scripts+tests)" mypy scripts tests
else
    not_verified "types (mypy not installed: pip install -e '.[dev]')"
fi

check "tests + coverage floor" \
    python -m pytest --cov=adkit --cov-report=term-missing:skip-covered \
    --cov-fail-under=70
check "index-free smoke" python adkit.py ad --have hash --next \
    --domain lab.test --dc 10.0.0.1

check "docs (commands and links)" python scripts/docs_check.py README.md \
      docs/ROADMAP.md docs/QUALITY.md docs/EXPERIMENTAL.md

if git rev-parse --git-dir >/dev/null 2>&1; then
    check "whitespace (git diff --check)" git diff --check
else
    not_verified "whitespace (not a git checkout)"
fi

if command -v groff >/dev/null 2>&1; then
    check "man page renders" groff -man -Tutf8 docs/adkit.1
else
    not_verified "man page (groff is not installed)"
fi

printf '\n%s check(s), %s failed\n' "$checks" "$failures"
if [ "$failures" -ne 0 ]; then
    exit 1
fi
