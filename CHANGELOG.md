# Changelog

All notable changes to adkit. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow the package's `__version__`.

## [0.5.0] — December 2026

### Added

- `adkit selfcheck [--json]`: proves this install here — Python, SQLite FTS5,
  index, config, data home, permission enforcement, lock backend, fzf,
  clipboard and shell — with PASS/WARN/FAIL and exit 1 only on a hard failure.
- `session --autonomous`: unattended runs that never read stdin, plus
  `--max-steps` and deterministic exit codes (0 goal, 3 stalled/budget,
  4 policy-blocked, 2 usage).
- `session --events PATH`: redacted JSONL journal of starts, executions,
  evidence, advances, skips and the final verdict.
- `adkit fetch`: pull an artifact over HTTPS, from an `s3://`/`gs://`/`az://`
  object URL, or over SSH (`user@host:/path`), with a size cap, timeout,
  optional `--sha256`, `--mirror` failover, retries, `--output`, `--list` and
  `--json`. Objects are stored content-addressed under `data/intake/` with a
  redacted JSONL provenance manifest.
- New-feature gap map and rolling plan in
  [docs/EXPERIMENTAL.md](docs/EXPERIMENTAL.md), including the remote/cloud
  intake group (X4).

### Changed

- Advisory file locks use `msvcrt` on Windows when `fcntl` is unavailable, and
  `selfcheck` reports which backend is active.
- A bundled `bin/fzf` is used only when its magic matches the host; otherwise
  adkit resolves `fzf` from `PATH`.
- `--version` is now `0.5.0`.

### Fixed

- A foreign-platform `bin/fzf` could be executed on macOS or Windows.

## [Unreleased]

### Added

- `adkit validate` probes a DC's ports and reports which ladder transitions are
  ready before a session runs.
- `adkit web` serves a local plan/run UI with an origin check, a per-run token,
  a body-size limit and plan-bound command execution.
- `adkit report` exports the runbook as Markdown, HTML or JSON, redacted.
- Config profiles: flag > environment > `--profile` > default.
- A reviewed command allowlist now gates the `session` and `web` runners
  (default-deny): only reviewed executables run, Python runs only reviewed
  script names (never `-c`, `-m` or stdin), and path-qualified executables,
  command substitution or unparseable quoting are refused. Blocked steps are
  skipped and recorded as policy events.

### Changed

- High-impact evidence must be corroborated: `domain_admin` needs 0.95
  confidence and `local_admin` 0.7, combined across independent signals
  ([ADR 0003](docs/adr/0003-evidence-confidence-thresholds.md)).
- Tags live in `data/tags.json`, so `build --full` cannot drop them
  ([ADR 0002](docs/adr/0002-tags-side-file.md)).

## [0.4.0] — December 2026

### Added

- Quality gate `scripts/verify.sh`: compile, ruff, bandit, mypy on new code,
  tests with a coverage floor, docs check, whitespace and man page.
- Help snapshot and in-process command tests; 195 tests, 78% statement coverage.
- `scripts/bench.py --save/--check` with a 20% p50 budget on a dedicated runner.
- ADR log under `docs/adr/`.

### Fixed

- POST compared the raw path, so `/api/run?token=` returned 404.
- SQLite connections are closed on every exit path, including `SystemExit`.
- Session evidence no longer advances on a single loose marker.

## [0.3.0]

- Ladder graph and `adkit path`, expanded AD states, session checkpoints.

## [0.2.0]

- Index sources, search/show/pick, runbook and tags.

## [0.1.0]

- Initial offline index and ladder.
