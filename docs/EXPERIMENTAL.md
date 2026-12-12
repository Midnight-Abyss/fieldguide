# adkit — New and Experimental Features: Gap Map and Rolling Plan

Status: working document, December 2026.
Companion to [ROADMAP.md](ROADMAP.md) (capability backlog) and
[QUALITY.md](QUALITY.md) (confidence backlog). This one covers **new and
experimental behavior only**, under three hard product claims:

1. **Standalone** — one artifact, no services, no network after `build`, and
   every external helper has a fallback instead of a traceback.
2. **Autonomous** — a whole ladder can run with no stdin, inside a bounded
   policy, with machine-readable progress and meaningful exit codes.
3. **Platform independent** — Linux, macOS and Windows behave the same; no
   POSIX-only syscall without a fallback, no bundled foreign binary, no
   platform-specific quoting.

A feature is only "done" when it has a check that fails when the feature is
removed. A claim is only "done" when `adkit selfcheck` proves it on this host.

## 1. Capability audit at v0.4.0

| Axis | True today | Missing |
| --- | --- | --- |
| Standalone | single `adkit.py`, SQLite index, wheel, no network after build | no install self-test; `bin/fzf` is a Linux ELF used on any OS; PyYAML is a hard import even for read-only commands; no offline demo dataset |
| Autonomous | `session --yes`, checkpoint on advance, resume, goal stop | no event journal, exit code 0 on stall, no step/time budget, no machine verdict, `input()` still reachable |
| Platform | clipboard covers wl/x11/pbcopy/clip.exe; PowerShell widget; Windows CI smoke | file lock imports `fcntl` only; shell always POSIX; no macOS CI; `0o600` is a no-op with no disclosure |
| Remote / cloud | — | no way to pull an artifact from a distant host or an object store; no provenance, retries or digest check |
| Experimental reach | — | ladder export (dot/mermaid), BloodHound overlay, HTML report, replay |

After the first shelf (v0.5.0), `selfcheck`, the portable lock, the
foreign-binary guard, the event journal, autonomous mode and exit codes are
landed; the remaining rows stand as written.

## 2. Features grouped by importance, easiest first

### X4 — Remote and cloud access (current priority)

Why first: the tool is only useful where the evidence is. A lab spans a DC, a
workstation, a jump host and an object store; adkit must be able to reach them
and bring bytes back **with provenance**, without becoming a scanner and
without adding a runtime dependency (stdlib HTTPS/SSH only).

**S — half day or less**

- **X4-1 — `adkit fetch URL`.** HTTPS GET with a size cap, timeout, optional
  `--sha256`, content-addressed storage and a JSONL provenance line. Landed.
- **X4-2 — SSH transport.** `fetch user@host:/path` uses OpenSSH in batch mode,
  checks host keys by default (`--trust-host` opts into `accept-new`), and
  shell-quotes the remote path. Landed.
- **X4-3 — Cloud object URIs.** `s3://`, `gs://` and `az://` map to their HTTPS
  endpoint; presigned URLs and their query strings are supported but redacted in
  every log and manifest line. Landed.
- **X4-4 — Reliability.** `--mirror` failover, `--retries` with exponential
  backoff, `--list`/`--json` manifest read-back. Landed.

**M — 1–2 days**

- **X4-5 — Merge remote results.** Fetch an adkit export/report and merge it into
  search plus the runbook with source provenance (`fetch --merge`).
- **X4-6 — Read-only cloud identity recon.** Explicit REST endpoint + `--token-env`
  against Entra/AWS/Azure APIs, normalized to the existing entry shape; never a
  credential attack, never a write.

**L — 3–5 days**

- **X4-7 — Scheduled sweep.** One `fetch` per target, one journal per run, diffed
  against the previous sweep (builds on X1-1/X1-3).
- **X4-8 — Report upload.** Signed PUT to a bucket, with the same redaction and
  digest rules as intake.

### X0 — Standalone (release blockers for the claim)

**S — half day or less**

- **X0-1 — `adkit selfcheck`.** One command proves the install: Python version,
  SQLite FTS5, index readability, config parse, clipboard backend, fzf source,
  lock backend, platform. PASS / WARN / MISSING per line, `--json`, exit 1 only
  on a hard failure.
- **X0-2 — Portable file lock.** Replace the bare `import fcntl` with a backend
  probe (`fcntl` → `msvcrt` → in-process), report it in `selfcheck`. Windows
  loses no locking guarantee.
- **X0-3 — Foreign-binary guard.** Use `bin/fzf` only when its magic matches the
  host (ELF/PE/Mach-O); otherwise fall back to `PATH`, then to a clear message.
  A checked-in Debian binary must never be executed on macOS or Windows.

**M — 1–2 days**

- **X0-4 — Read path without PyYAML.** When `yaml` is absent, read-only commands
  still work: the config/subset parser handles the shapes adkit writes, and
  `build`/plugins fail with one actionable sentence. `selfcheck` reports
  `yaml: missing (config-only)`.
- **X0-5 — `adkit demo`.** A tiny embedded fixture index so every command can be
  exercised with no clone and no network. Gives reviewers and CI a zero-setup
  path, and makes screenshots reproducible.

**L — 3–5 days**

- **X0-6 — Clean-room artifact test.** Build the wheel, install it into a fresh
  venv with `--no-index`, and run `selfcheck` + `demo` there. Proves the claim
  instead of asserting it.

### X1 — Autonomous

**S — half day or less**

- **X1-1 — Event journal.** `session --events PATH` appends JSONL:
  `{"ts","event","from","to","command","risk","code","evidence"}` with secrets
  redacted. Works with or without autonomy; it is the audit trail the other
  autonomy features consume.
- **X1-2 — Deterministic exit codes.** `0` goal reached, `3` stalled or
  budget exhausted, `4` policy-blocked, `2` usage error. Non-autonomous runs keep
  returning 0, so scripts do not change under operators.

**M — 1–2 days**

- **X1-3 — `session --autonomous`.** Implies `--yes`, never touches stdin,
  checkpoints after every step, and stops on goal, stall, `--max-steps` or
  wall-clock deadline. Resume picks up from the checkpoint plus the journal.
- **X1-4 — Policy envelope.** `--max-steps`, `--deadline`, `--stop-on-error`
  combined with the existing `--safe`/`--allow-changes`/`--targets`; every
  refusal is recorded as an event, never silently skipped.

**L — 3–5 days**

- **X1-5 — `adkit replay <journal>`.** Rebuild state transitions offline from an
  event journal; used to regression-test evidence parsing without a lab.
- **X1-6 — `adkit autopilot`.** Scheduled, dry-run-by-default loop over a lab
  with report diffs. Only after X1-1…X1-4 have run unattended for real.

### X2 — Platform independent

**S — half day or less**

- **X2-1 — Shell adapter.** One function decides `cmd.exe /c` vs `/bin/sh -c`
  and per-platform quoting; used by `session`, `validate` and `crack`. No
  `shell=True` call outside it.
- **X2-2 — Permission disclosure.** `0o600`/`0o700` stay best-effort; `selfcheck`
  states when the host cannot enforce them (Windows ACLs) instead of implying
  they were applied.

**M — 1–2 days**

- **X2-3 — PowerShell completion.** Generate and smoke-test `completion
  powershell` the way the widget is already tested.
- **X2-4 — Three-OS CI.** `ubuntu`/`macos`/`windows` run `selfcheck` + `demo` +
  CLI tests; network and index tests stay on Linux.

**L — 3–5 days**

- **X2-5 — Portable cache and config roots.** `LOCALAPPDATA`/`APPDATA` on
  Windows, `XDG_*` elsewhere, one resolver, tested by forcing each env var.

### X3 — Experimental reach (drop freely)

- **S** — `adkit ladder --format dot|mermaid` from the existing graph.
- **M** — `adkit report --format html` from a session journal; BloodHound JSON
  overlay on `path` (read-only).
- **L** — plugin sandbox (declarative sources only) and team mode.

## 3. Dependency spine

```text
X0-2 lock backend ──> X0-1 selfcheck reports it
X0-1 selfcheck ──> X0-6 clean-room proof
X1-1 journal ──> X1-3 autonomous ──> X1-5 replay
X1-1 journal ──> X3 html report
X2-1 shell adapter ──> X2-4 three-OS CI
```

Three hard edges only: **selfcheck before clean-room**, **journal before
autonomous**, **shell adapter before macOS/Windows CI**. Everything else is
independent; any row can be pulled next.

## 4. Non-absolute workflow

- **Slice = one checkable outcome, ≤1 day.** Land the read-only half first if it
  grows; queue the enforcement half.
- **WIP limit: one deep slice + one quick win.** The quick win is usually a
  `selfcheck` line or a warning that replaces a traceback.
- **Shelves, not gates.** Take the highest-value eligible row. The spine above
  is the only ordering constraint.
- **Every slice ships with its check.** New subcommand → CLI test; new fallback →
  a test that fails when the fallback is deleted; new claim → a `selfcheck` line.
- **Verdicts only.** PASS, FAIL, NOT VERIFIED, BLOCKED. "It should work on
  Windows" is NOT VERIFIED, not PASS.
- **Measure before claiming.** Exit codes, step budget and lock backend are
  observable and asserted, not described.
- **Cut line, not quality.** Double the estimate → keep the user-visible half,
  move the rest to §6.

### Definition of done

1. `bash scripts/verify.sh` exits 0, or the failing check is explained.
2. The new behavior has a test that fails when it is removed.
3. No new runtime dependency (stdlib only; PyYAML stays the single declared one).
4. Help, README and CHANGELOG updated in the same slice.
5. New flags appear in `tests/help_snapshot.json` and the docs gate passes.

## 5. Phases

| Phase | Slices | Exit statement | Jump out |
| --- | --- | --- | --- |
| A — Standalone proof | X0-1…X0-3 | `selfcheck` proves a clean install on this host | after X0-1 |
| B — Autonomy | X1-1, X1-2, X1-3, X1-4 | an unattended run produces a journal, a policy verdict and an exit code | after X1-1 |
| C — Parity | X2-1…X2-4 | the same tests pass on three OSes | after X2-1 |
| E — Remote | X4-1…X4-4 | an artifact crosses HTTPS/SSH/cloud and lands with provenance | after X4-1 |
| D — Reach | X0-5, X3 | demo + export without a lab | anytime |

## 6. Status (rolling)

Baseline: v0.5.0. Gate: `scripts/verify.sh` (9 checks).

| Slice | State | Evidence |
| --- | --- | --- |
| X0-1 selfcheck | landed | `adkit selfcheck [--json]`; `tests/test_selfcheck.py` |
| X0-2 portable lock | landed | `fcntl` → `msvcrt` → in-process; `lock_backend()` in selfcheck |
| X0-3 foreign fzf guard | landed | magic-byte check; falls back to `PATH` |
| X1-1 event journal | landed | `session --events PATH` JSONL, secrets redacted |
| X1-2 exit codes | landed | 0 goal, 3 stalled/budget, 4 policy, 2 usage |
| X1-3 autonomous | landed | `session --autonomous` never reads stdin; `--max-steps` |
| X1-4 policy envelope | partial | `--max-steps` + existing safe/allow-changes/scope; `--deadline` queued |
| X4-1 HTTPS fetch + provenance | landed | `adkit fetch`, `tests/test_fetch.py`, content-addressed store + JSONL |
| X4-2 SSH transport | landed | batch mode, host keys checked by default, quoted path |
| X4-3 cloud object URIs | landed | `s3://`, `gs://`, `az://` → HTTPS; query redacted |
| X4-4 mirrors + retries + listing | landed | `--mirror`, `--retries`, `--list --json` |
| X4-5 merge remote results | queued | — |
| X4-6 cloud identity recon | queued | — |
| X0-4 yaml-optional read path | queued | — |
| X0-5 demo index | queued | — |
| X0-6 clean-room artifact | queued | — |
| X2-1 shell adapter | queued | — |
| X2-2 permission disclosure | queued | — |
| X2-3 PowerShell completion | queued | — |
| X2-4 three-OS CI | queued | — |
| X3 exports | queued | — |

### 6.1 Jump rules when a slice stalls

- Windows-only code cannot be executed here → land the backend switch, mark the
  runtime path **NOT VERIFIED**, and add it to the Windows CI job.
- A fallback cannot be tested without uninstalling a real dependency → inject
  the failure (`sys.modules["yaml"] = None` or a `Path.exists` stub) and assert
  the degraded path, not the happy path twice.
- An experiment needs a lab → ship the journal/replay half, which is offline,
  and queue the live half.

## 7. Non-goals

- **Zero dependencies at build time.** Parsing the seven upstream YAML sources
  needs a real YAML parser; a subset parser would silently mis-parse technique
  data. The read path may degrade, the index build may not.
- **Daemon or always-on agent.** Autonomy is a bounded run with a verdict, not a
  background service.
- **Shipping per-platform binaries.** `bin/fzf` is a convenience for Linux
  checkouts only; every platform resolves its own tools.
- **Auto-running write/privilege steps.** Autonomous mode never widens policy;
  it obeys `--safe`/`--allow-changes`/`--targets` exactly as the operator set
  them.
- **A scanner.** `fetch` reads the exact object named by the operator. It does
  not enumerate, crawl, brute-force credentials or execute fetched content.
  Cloud recon (X4-6) is read-only against an explicitly supplied endpoint.
- **New runtime dependencies for transports.** HTTPS and SSH use `urllib`/`ssl`
  and the system `ssh`; no vendor SDKs.
