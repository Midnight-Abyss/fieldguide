# adkit — Quality Gaps and Rolling Plan

Status: working document, December 2026.
Baseline after the third quality shelf: **v0.4.0, 190 tests, 78% statement
coverage, 9 local gates, 187 installed agent skills**.

This is the quality counterpart to [ROADMAP.md](ROADMAP.md): same rules, same
non-absolute workflow, but the subject is confidence in the code rather than
features. "Missing" means absent at this baseline.

## 1. Installed quality stacks

Four agent-skill stacks are installed locally so their checks can be applied to
this repo. They live in `.agents/skills/` and are **not** part of the package or
its runtime dependencies.

| Stack | Source | Installed | What it contributes here |
| --- | --- | --- | --- |
| gstack | `garrytan/gstack` (MIT) | 65 skills | diff review, test audit, real-browser QA, destructive-command guard, release evidence |
| pstack | `cursor/plugins` → `pstack` (MIT) | 60 skills | engineering principles, `correct` (turn repeated mistakes into checks), verification, formal methods |
| astack | `vahaah/astack` (MIT) | 43 skills | plan/build/review routes, TDD, change proof, PR hardening |
| mstack | `manjunani/mstack` (MIT) | 19 skills (core+dev) | every step ends in a script verdict: verify, review, debug, secure, land |

Install record:

```bash
# vendored shallow copies, gitignored
git clone --depth 1 https://github.com/garrytan/gstack .stacks/gstack
git clone --depth 1 https://github.com/cursor/plugins .stacks/plugins
git clone --depth 1 https://github.com/vahaah/astack .stacks/astack
git clone --depth 1 https://github.com/manjunani/mstack .stacks/mstack

# skills (names are prefixed where the source does not namespace them)
rsync -a .stacks/plugins/pstack/skills/ .agents/skills/
rsync -a .stacks/astack/dist/agentskills/skills/ .agents/skills/
python3 .stacks/mstack/tools/install_skills.py --agent project --packs core dev
```

Caveats:

- These are community skills, not vetted by this project. They are instructions,
  not code this package imports.
- 187 skills is more than one agent should keep in view at once. Use the named
  skill for the task; do not load the whole set.
- `.stacks/` and `.agents/skills/` are gitignored. A fresh checkout must install
  them again, and the repo does not depend on them to build or test.
- The only durable artifact from the stacks is *this repo's own* checks: a stack
  that stays a document does not improve quality.

Most useful skills for this repo:

| Job | Skill |
| --- | --- |
| Run every check and report pass/fail/not-verified | `mstack-verify` |
| Review a diff for production bugs | `gstack` `review`, `mstack-review` |
| Audit whether tests prove behavior | `test-audit`, `mstack-prove-test` |
| Turn a repeated agent mistake into a lint or test | `correct` (pstack) |
| Security pass over a change | `mstack-secure`, `astack-pr-review-hardening` |
| Find the next step without a waterfall | `astack-mode`, `mstack-plan` |
| Keep a decision trail | `show-me-your-work`, `mstack-handoff` |

## 2. Quality gap map by area

| Area | Present at baseline | Missing |
| --- | --- | --- |
| Static analysis | `py_compile`, ruff gate (`E4,E7,E9,B,F,I`), mypy on scripts/tests | type checking `adkit.py`, dead-code scan |
| Tests | 190 unit/smoke tests, parser fixtures, safety cases, HTTP handler and session-loop tests, help snapshots, in-process command tests | fuzz/property corpus, mutation tests |
| Coverage | measured at 79% | enforced floor 70, branch coverage, mutation testing |
| Runtime hygiene | atomic index writes, private files | unclosed SQLite connections surface as `ResourceWarning`; no warning-as-error gate |
| Security | redaction, quoting, origin/token/body guards, risk classes, bounded intake, automatic HTTP redirects refused | `bandit`/`pip-audit`, dependency pin review, secret scan |
| Performance | repeatable benchmark, 20% p50 budget on a dedicated runner | index-build timing |
| Release | wheel job, smoke tests, 3 Python versions | 3.11, checksum/signature, container, changelog |
| Docs | README, roadmap, man page, help snapshot test, ADR log, docs gate | troubleshooting page |
| Cross-platform | POSIX-first, PowerShell widget | Windows/macOS CI, path tests |
| Agent workflow | none | one verify command, stack mapping, "not verified" discipline |

## 3. Features grouped by importance, easiest first

**Remote intake hardening:** HTTP(S) artifact fetches do not follow redirects automatically. This prevents a trusted URL from silently pivoting the local fetch process to another host or a private service. Supply the final artifact URL explicitly after reviewing a redirect.

### Q0 — Trust the gate (release blockers)

**S — half day or less**

- **Q0-1 — One verify command.** `scripts/verify.sh` runs compile, lint, a
  medium-severity bandit pass, tests with a coverage floor, an index-free smoke
  path, whitespace, and the man page.
  PASS/FAIL per check; a missing tool is `NOT VERIFIED`, never a pass.
- **Q0-2 — CI uses the same gate.** Install `.[dev]`, run the script on every
  matrix entry, add Python 3.11.
- **Q0-3 — Coverage floor.** Measured 54% in shelf 1, 65% in shelf 2, 78% in
  shelf 3; the floor moved 0 → 50 → 60 → 70 only after each number was real.

**M — 1–2 days**

- **Q0-4 — Close SQLite connections.** Done: `connect()` tracks its
  connections and a reentrant decorator closes them on return, `SystemExit` or
  exception; pytest now fails on `ResourceWarning`.
- **Q0-5 — HTTP handler tests.** Done: 15 tests start the real server on an
  ephemeral port and cover 200/400/401/403/404/413/415/504, plan-bound command
  rejection and a stubbed run round trip. The first run found a real bug: POST
  compared the raw path, so `?token=` made `/api/run` return 404.

### Q1 — Daily confidence

**S — half day or less**

- **Q1-1 — Hostile-input property tests.** Done: 12 secrets × 3 quoting contexts
  parsed by a real shell with `set --`, never executed.
- **Q1-2 — Security scan.** Done for bandit: three High findings triaged —
  SHA1 was a cache fingerprint (`usedforsecurity=False`), the two `shell=True`
  sites are the tool's purpose and carry a documented `# nosec B602`. The gate
  blocks medium and above. `pip-audit` still needs a pinned lock to be useful;
  no runtime dependencies exist, so it stays backlog.
- **Q1-3 — Benchmark script.** Done: `scripts/bench.py` reports p50/p95 for
  search, ladder and path.
- **Q1-4 — Widen lint one rule family at a time.** Done for `B` (bugbear):
  three missing `raise ... from` chains fixed, two genuine closure bindings made
  explicit; the gate now includes `B`.

**M — 1–2 days**

- **Q1-5 — Session execution tests.** Done: 8 tests stub the ladder and runner
  and assert advance-on-evidence, failover reporting, timeout, declined prompt,
  scope skip, runbook redaction and the `--safe`/`--allow-changes` conflict.
- **Q1-6 — Web search/plan/run lifecycle test.** Done: one test plans a real
  `web_plan` over the miniature index, POSTs the exact offered command and
  asserts the ladder reaches `local_admin`.
- **Q1-7 — Man/help snapshot.** Done: `tests/help_snapshot.json` holds the flag
  set per subcommand; regenerate with `ADKIT_UPDATE_SNAPSHOTS=1`.

### Q2 — Prove it stays good

**M — 1–2 days**

- **Q2-1 — Coverage to 70%, branch on.** Done: 78% measured; in-process
  command tests cover parser wiring, `cmd_ad`, `cmd_validate` and `cmd_stats`.
  Branch coverage stays queued behind the mutation work.
- **Q2-2 — Performance budget.** Done: `bench.py --save/--check` fails on a
  >20% p50 regression, ignores sub-5 ms noise, and runs in the dedicated
  `perf.yml` job, never in the version matrix.
- **Q2-3 — Type checking.** Done for new code: `mypy` (with
  `check_untyped_defs`, imports skipped) type-checks `scripts/` and `tests/` in
  the gate. `adkit.py` stays out until it is annotated family by family.
- **Q2-4 — Docs verification.** Render the man page (done), check README
  commands still exist, and link-check local paths.

**L — 3–5 days**

- **Q2-5 — Mutation testing.** `mutmut` on the safety, evidence and ladder
  modules; use surviving mutants to choose tests, not to chase a score.
- **Q2-6 — ADR / decision log.** One short record per irreversible choice
  (single-file CLI, local tags file, confidence thresholds).

### Q3 — Polish

- **Q3-1 — Pre-commit hook.** Done: `.githooks/pre-commit` (install with
  `git config core.hooksPath .githooks`).
- **Q3-2 — Changelog.** Done: `CHANGELOG.md`, seeded by hand.
- **Q3-3 — Windows CI.** Done for a smoke scope: `test_cli.py` plus the
  PowerShell widget on `windows-latest`. macOS stays backlog.
- **Q3-4 — Dependency freshness.** Done as policy in §9; no automation.

## 4. Dependency spine

```text
Q0-1 verify ──> Q0-2 CI parity ──> Q2-2 performance budget
Q0-3 coverage floor ──> Q2-1 70% target ──> Q2-5 mutation testing
Q0-4 connection hygiene ──> warnings-as-errors
Q0-5 HTTP tests ──> Q1-6 web lifecycle
Q1-5 session tests ──> reliable coverage of failover/evidence
Q2-3 typing independence: start with new code, no prerequisite
```

Only two hard edges: **Q0-1 before Q0-2** (CI must run the same gate), and
**Q0-4 before warnings-as-errors** (otherwise the suite fails on noise).

## 5. Non-absolute workflow

- **Slice = one checkable outcome, ≤1 day.** If it grows, land the read-only
  half and stop.
- **WIP limit: one deep slice + one quick win.** The quick win keeps momentum
  while coverage or typing work is in flight.
- **Shelves, not gates.** Take the highest-value slice that fits the time. Only
  the two hard edges constrain order.
- **Every slice ships with its check.** A new test without a gate is a
  suggestion; a gate without a test is theater.
- **Verdicts only.** PASS, FAIL, NOT VERIFIED, BLOCKED. "It compiles" and "the
  tests probably cover it" are not verdicts.
- **Measure before claiming.** Any performance or coverage change includes the
  before/after number.
- **Cut line, not quality.** If a slice doubles its estimate, keep the
  user-visible half and move the rest to this backlog.

### Definition of done

1. `bash scripts/verify.sh` exits 0, or the failing check is explained.
2. New behavior has a test that fails when the behavior is removed.
3. No new runtime dependency; tooling stays in `.[dev]`.
4. Docs or help text updated in the same change.
5. Hostile input (quotes, newlines, `$()`, control characters) covered for any
   shell-facing change.

## 6. Phases

| Phase | Slices | Exit statement | Jump out |
| --- | --- | --- | --- |
| 0 — Gate | Q0-1, Q0-2, Q0-3 | one command runs everywhere; CI enforces it | done |
| 1 — Runtime truth | Q0-4, Q0-5, Q1-5, Q1-6 | handler and session paths are tested, not just helper functions | after Q0-4 |
| 2 — Breadth | Q1-1, Q1-2, Q1-4, Q1-7 | hostile inputs, security scan, help snapshots in CI | any slice independently |
| 3 — Proof | Q2-1, Q2-2, Q2-5 | coverage and performance cannot silently regress | after Q2-1 |
| 4 — Durability | Q2-3, Q2-4, Q2-6, Q3 | types on new code, decisions recorded, release automated | done |

## 7. Status (rolling)

Baseline measured after the remote-intake shelf: `verify.sh` 9/9, 226 tests,
79% coverage, 0 open security findings. Twenty-one of twenty-two slices are
landed; Q2-5 (mutation testing) is the one open item.

### 7.1 Done

| Slice | Evidence |
| --- | --- |
| Q0-1 verify command | `scripts/verify.sh`, 9 checks, 0 failed |
| Q0-2 CI parity + 3.11 | CI matrix 3.10–3.13 runs the script |
| Q0-3 coverage floor | 54% → 65% → 78% measured; floor 50 → 60 → 70 only after each number was real |
| Q0-4 connection hygiene | connections closed on every exit path; `error::ResourceWarning` in pytest config |
| Q0-5 HTTP handler tests | `tests/test_web.py`, 15 cases; found and fixed POST-with-query 404 |
| Q1-1 hostile-input property tests | 12 secrets × 3 contexts, real-shell parse |
| Q1-2 security scan | bandit medium+ gate; 3 High findings triaged, 0 open |
| Q1-3 benchmark script | search 1.3 ms p50, ladder 4.7 ms, path 35.0 ms (baseline) |
| Q1-4 lint breadth (bugbear) | `B` in the ruff gate; 8 findings fixed |
| Q1-5 session execution tests | `tests/test_session_exec.py`, 8 cases |
| Q1-6 web plan→run lifecycle | `tests/test_web.py::test_real_plan_survives_a_full_plan_run_round_trip`; 16 web tests |
| Q1-7 help snapshot | `tests/test_help_snapshot.py` + checked-in JSON; re-run stable |
| Q2-4 docs verification | `scripts/docs_check.py` in `verify.sh`: commands/flags against live `--help`, relative links; 0 problems on 3 files, negative control exits 1 |
| Q2-6 ADR log | `docs/adr/0001-single-file-cli.md`, `0002-tags-side-file.md`, `0003-evidence-confidence-thresholds.md` |
| Q2-1 coverage to 70% | `tests/test_commands.py` drives `main()`, `cmd_ad`, `cmd_validate`, `cmd_stats` in-process; 65% → 78%; `--cov-fail-under=70` holds |
| Q2-2 performance budget | `scripts/bench.py --save/--check`, `scripts/bench_baseline.json`, `.github/workflows/perf.yml` on `adkit-perf`; >20% p50 fails, <5 ms ignored |
| Q2-3 mypy on new code | `[tool.mypy]` skips imports; `scripts/` + `tests/` clean; gate prints NOT VERIFIED without mypy |
| Q3-1 pre-commit hook | `.githooks/pre-commit` runs compile, ruff, mypy, whitespace; 4/4 ok |
| Q3-2 changelog | `CHANGELOG.md` seeded in Keep a Changelog format from 0.1.0 to Unreleased |
| Q3-3 Windows CI | `windows-latest` job runs `test_cli.py` and checks the PowerShell widget |
| Q3-4 dependency policy | QUALITY.md §9: one runtime dependency, unpinned dev ranges, quarterly review |

### 7.2 Execution queue (remaining, easiest first inside each importance group)

Order is by importance group, then by difficulty. **Any row can be pulled next**:
the two hard edges (Q0-1→Q0-2, Q0-4→warnings-as-errors) are already satisfied, so
the graph left is unconstrained. Take the top eligible row that fits the time.

The original twelve-row queue is down to one row. **Q2-5 mutation testing** (`mutmut` on safety/evidence/ladder). It is a
3–4 day commitment that only pays off after a surviving mutant is triaged, and
the evidence/ladder thresholds are already test-locked. When it is picked up,
start with `tests/test_ladder.py` and `tests/test_safety.py`; a surviving mutant
there is a real gap, not a style comment.

Do not open a new shelf because the queue is empty. Open one when a real
failure, a surviving mutation, or a repeated review comment names the next gap.

### 7.3 Jump rules when a slice stalls

- Over estimate → land the read-only or report-only half, queue the enforcement
  half, move on. Never carry two unfinished enforcement slices.
- Needs a tool that isn't installed → mark **NOT VERIFIED** in `verify.sh`, keep
  the check, take the next rank.
- Blocked on cross-version behavior (Q1-7) → normalize the output first, ship the
  normalizer as its own commit-sized slice.
- Found a real bug mid-slice → fix it, add the regression test, and let it count
  as that slice's test; do not stack a second finding into the same slice.

## 8. What the stacks changed here

Not "installed and forgotten". The first shelf was chosen by asking what
`mstack-verify` and `pstack/correct` would actually demand:

- a single command that returns a verdict, instead of a list of commands in a
  README;
- a coverage number, not a claim that tests exist;
- an input corpus that a real shell parses, not a string comparison;
- a benchmark with numbers before any performance claim.

The next shelf should come from a real failure, a surviving mutation, or a
repeated review comment — not from adding another tool.

## 9. Dependency policy

- **Runtime:** one dependency, PyYAML. No transitive tree to audit. A new
  runtime dependency needs an ADR explaining why the feature cannot be built
  offline in the standard library.
- **Development:** version ranges in `.[dev]`, unpinned on purpose; CI resolves
  them fresh on every matrix entry, so a break caused by a new release shows up
  there. The trade-off is that a green run does not identify the exact version
  that was tested, which is acceptable for a tool with no deployment artifact
  beyond the wheel.
- **Review cadence:** quarterly, and on any `Dependabot` notice for PyYAML.
  `pip-audit` stays out of the gate until there is a lock file to audit, since
  auditing resolved ranges on every run duplicates CI's resolution.
- `verify.sh` reports a missing dev tool as NOT VERIFIED; it never treats an
  absent scanner as a pass.
