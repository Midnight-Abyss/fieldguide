# adkit — Missing Features and Rolling Plan

Status: working roadmap, December 2026.
Baseline: v0.4.0 — 19 commands, 15 ladder states, 7 upstream sources + local
plugins, 176 tests, wheel + CI, man page. Code-quality gaps and gates live in
[QUALITY.md](QUALITY.md); new and experimental features under the standalone /
autonomous / platform-independent constraints live in
[EXPERIMENTAL.md](EXPERIMENTAL.md).
"Missing" means not present at this baseline, not necessarily planned upstream.

This is deliberately **not a waterfall**. Impact tiers say what matters; effort
estimates say what fits in a sitting; phases are shelves you can take work from
in any order. Only the safety dependencies in [Hard edges](#hard-edges) impose
ordering.

## Status (rolling)

Implemented in the current tree:

| Slice | State | Notes |
| --- | --- | --- |
| P0-1 redaction | done | `redact_command`, private runbooks, `--no-redact` |
| P0-2 quoting | done | context-aware quoting, target validation |
| P0-3/7 web guards | done | origin check, optional token, 64 KiB cap, JSON-only POST |
| P0-8 fetch redirect safety | done | automatic HTTP redirects refused; operator must supply the final URL explicitly |
| P0-4 atomic index | done | staging DB + `os.replace`, `schema_version` |
| P0-5 change classes | done | risk classes, `--safe`, `--allow-changes`, `--targets` |
| P0-6 runbook hygiene | done | `0600`, locked appends |
| P1-1 config/profiles | done | YAML config, `ADKIT_*`, `--profile` |
| P1-2 completions | done | bash/zsh/fish generator |
| P1-3 JSON contracts | done | ladder/session/stats/facets/search/report, schema v1 |
| P1-4 search controls | done | repeatable filters, offset, sort, exact, count |
| P1-5 graph + path | done | risk-weighted Dijkstra, `adkit path` |
| P1-6 expanded ladder | done | ACL, delegation, trust, local/domain admin, ADCS, service accounts |
| P1-7 checkpoint | done | `data/sessions/*.json`, `--resume`, `--list-sessions` |
| P1-8 evidence | done | signal registry, confidence scoring, high-impact gate |
| P1-9 multi-target | done | first reachable DC/host + retry-on-failure |
| P1-10 canonicalization | done | alias lookup, `--dedupe`, section/timeline data |
| P1-11 web parity | partial | search + history APIs/UI; streaming remains |
| P1-12 diagnostics | done | `doctor --json`, `validate --json` |
| P1-13 operator docs | partial | README + roadmap; man page remains |
| P2-1 report export | partial | md/html/json + sections; artifact timeline remains |
| P2-3 cross-platform | partial | PowerShell widget; Windows path tests remain |
| P2-4 tags | done | `adkit tag`, local tags, `search --tag` |
| P2-8 plugins | done | declarative YAML/JSON `plugins/` sources |
| P2-14 incremental build | done | per-source cache, `build --full` |
| P3-1 typo suggestions | done | close-match hint on unknown ladder states |

Remaining work starts at P1-11 (web streaming), P1-13 (troubleshooting page),
P2-1 (artifact timeline), and the unstarted P2/P3 items.

## How to read this

**Impact**

| Tier | Meaning | Consequence |
| --- | --- | --- |
| **P0** | Credential/target safety, data integrity, release blockers | Do before encouraging real engagements |
| **P1** | Core promise gaps: daily friction, incomplete ladder, weak session flow | Target for v0.2 |
| **P2** | Differentiation and reach: plugins, reports, TUI, integrations | v0.3+ |
| **P3** | Polish; drop without guilt | Opportunistic |

**Effort** (one experienced maintainer, including tests and docs)

| Size | Budget | Rule of thumb |
| --- | --- | --- |
| S | ≤ 0.5 day | One function + one test file |
| M | 1–2 days | New flag/endpoint with edge cases |
| L | 3–5 days | New subsystem or schema change |
| XL | 1–2 weeks | Only start with a thin slice and a flag |

## 1. Gap map by area

| Area | Present today | Missing |
| --- | --- | --- |
| Search | FTS5 + LIKE fallback, one source filter, facets, JSON on `search`/`show` | Multi-value filters, pagination, ranking controls, MITRE/context search, dedup, alias resolution |
| Ladder | Fixed 8-state `NEXT_STEPS`, one-hop display, ADCS/RBCD/shadow templates | Graph model, pathfinding to a goal, more states/edges, risk scoring, multi-credential inventory |
| Session | Sequential run, evidence parsing, goal stop, `--dry-run`, `--crack` | Resume/checkpoint, artifact vault, multi-target/failover, richer evidence, per-step policy |
| Safety | Loopback web, plan-bound web commands, generic confirmation | Secret redaction, shell-safe interpolation, destructive-step classes, target allowlist, CSRF/token, file permissions |
| Web | Plan + run + evidence, auto re-plan | Search/show/history, streaming output, runbook view, auth, accessibility, tests |
| Data/build | Full rebuild, pinned commits, source counts, atomic-free delete | Schema version, atomic swap, incremental parse, plugin sources, extra sources |
| Config/UX | Flags, env `ADKIT_HOME`, shell widget | Config file/profiles, completions, pager, color, favorites/history, typo suggestions |
| Packaging | Wheel, console script, CI jobs | PyPI/trusted publish, container, signed checksums, 3.11 matrix, cross-platform widget |
| Quality | 190 tests, `verify.sh` (8 checks), ruff critical rules, 70% coverage floor (78% measured), hostile-input corpus, web handler and session-loop tests, help snapshots, docs gate, benchmark | typecheck, mutation tests, performance budget |

## 2. Features grouped by importance, then difficulty

Each tier is ordered **easiest first**. IDs are stable and can be used as issue
titles.

### P0 — Trust, safety, integrity (release blockers)

**S — half day or less**

- **P0-3 — Web origin + token guard.** Reject cross-origin POSTs, require
  `Origin`/`Sec-Fetch-Site` checks, add optional `--token`, and warn when
  `--bind` is not loopback. Today any page can POST a planned command to
  `127.0.0.1:8765`.
- **P0-6 — Runbook hygiene.** Create runbooks with `0600`, append atomically
  (temp file + replace), and keep a per-file lock so two sessions cannot
  interleave sections.
- **P0-7 — Web input hardening.** Cap request body size, require JSON content
  type, bound `timeout`, and reject unknown fields. Prevents local memory/log
  abuse and accidental command sourcing from malformed payloads.

**M — 1–2 days**

- **P0-1 — Redact persisted commands.** `session` and `pick` write plaintext
  passwords and NT hashes into `runbook.md`. Persist placeholders (`<password>`,
  `<nthash>`, `<ccache>`) and keep a redacted audit line; add `--no-redact` for
  labs that explicitly want the literal command. Never redact what is printed
  for execution.
- **P0-2 — Context-aware value quoting.** `fill_vars` substitutes `--password`,
  `--user`, `--domain`, and `--pfx` into command strings that `session` runs
  with `shell=True`. A password containing `'` or `;` becomes command
  injection. Add a per-template quoting helper (quote inside existing quotes,
  reject control characters) and tests for spaces, quotes, `$()`, newlines.
- **P0-4 — Atomic, versioned index.** `build_index` deletes `adkit.db` before
  parsing; a failed clone/parse leaves no index. Build to `adkit.db.tmp`, record
  `schema_version` and source hashes in `meta`, then `os.replace`. Add a
  `busy_timeout` and a clear "index is from an older schema" error.

**L — 3–5 days**

- **P0-5 — Change classes, scope guard, safe mode.** Classify steps as
  `read`, `credential`, `write`, `privilege` (DCSync, shadow credentials, RBCD,
  ADCS request, secretsdump). Require explicit `--allow-changes` (or a typed
  confirmation) for `write`/`privilege`; add `--safe` to show only read steps and
  `--targets <cidr,domain>` to refuse commands outside an allowlist. This is the
  main guard against an accidental production DCSync.

### P1 — Core workflow gaps

**S — half day or less**

- **P1-2 — Shell completions.** Generate bash/zsh/fish completion for
  subcommands, flags, sources, ladder states, and live facet values. Add
  `adkit completion <shell>`; document `source <(adkit completion bash)`.
- **P1-3 — Stable JSON everywhere.** Add `--json` to `ad --next`, `facets`,
  `stats`, `validate`, and `session --dry-run`, with a `schema_version` field.
  Web/TUI/report work all depend on this.
- **P1-12 — `doctor --json` + diagnostics bundle.** Machine-readable tool,
  port, index, and source status; `--bundle` writes a redacted support archive.
  Reduces "works on my box" triage.

**M — 1–2 days**

- **P1-1 — Config file and profiles.** `~/.config/adkit/config.yml` (PyYAML is
  already required, unlike TOML on 3.10) for domain, DC, host, user, service,
  runbook path, color, and defaults. `adkit config get/set/list`, named
  profiles (`--profile goad`), and one-line precedence: flag > env > profile >
  default. Removes the repeated flag tax from every command.
- **P1-4 — Search controls.** Repeatable `--source`, `--offset`, `--sort
  rank|name|source`, `--exact`, `--mitre`, repeatable `--context`, and search
  over `kind`/`contexts`/`mitre` in addition to name/body. Add a `--count-only`
  path. Cap and disclose token expansion.
- **P1-9 — Multi-target session and failover.** `session --dc a,b` currently
  uses the first DC; try each endpoint on connection failure and record which
  one answered. Same for `--host` lists.
- **P1-10 — Entry canonicalization.** Deduplicate the same tool across sources
  (for example `certutil` in LOLBAS and HackTricks) at index time, expose
  aliases, and make `show` return one grouped view with source/provenance. Keep
  `--json` raw records and `show --all-sources` available.
- **P1-13 — Operator docs.** Man page, generated CLI reference, a
  troubleshooting page, and a "first 10 minutes" lab walkthrough. Keep the
  README as the landing page.

**L — 3–5 days**

- **P1-5 — Ladder graph + `adkit path`.** Replace the nested `NEXT_STEPS`
  lists with explicit nodes/edges (state, target, recipes, template,
  prerequisites, risk, cost). Keep the current output as a view. Add
  `adkit path --from no_creds --to domain_admin [--avoid write,privilege]` using
  Dijkstra/A* over edge cost (risk × effort), and a `--explain` trace per edge.
- **P1-6 — Expand the ladder.** Add states and edges for `local_admin`,
  `service_account`, `domain_admin`, `acl`, `delegation`, `adcs`, `trust`, and
  `session`. Fill the largest real gaps: NT hash cracking to password, GPP/
  unattended files, ACL abuse (GenericAll/WriteDACL/ForceChangePassword),
  unconstrained/constrained delegation, trust keys, and ADCS ESC1/4/8
  follow-through. Every new edge needs a safe example and a risk class.
- **P1-7 — Session checkpoint + artifact inventory.** Persist
  `data/sessions/<id>.json` (0600) with state, supplied values, completed edges,
  artifacts (`ccache`, `hash`, `pfx`, `tgt`), and runbook path. Add
  `--resume [id|last]`, `--list-sessions`, and existence checks on artifacts
  before they are reused.
- **P1-8 — Evidence parser registry + confidence.** Move regexes into a tested
  registry and add parsers for certipy (`pfx`, NT hash, TGT), delegation flags,
  local-admin markers, trust keys, and credential files. Return
  `{kind, value, confidence, raw}` and require two independent signals before an
  automatic state change for high-impact transitions.
- **P1-11 — Web parity.** Add search/show, a step history timeline, runbook
  view/download, and streaming command output (SSE or chunked). Reuse the same
  JSON plan contract as the CLI. Keep loopback + origin guard + plan-bound
  commands.

### P2 — Differentiation and reach

**S — half day or less**

- **P2-5 — `--explain` on ladder output.** One line per step: why this recipe
  was chosen (credential variant, service rank, fallback), so operators can
  trust the output.
- **P2-6 — Local frecency/history.** Optional local history for `search`,
  `show`, and `pick`; boost recently used entries. No telemetry, no network;
  `--no-history` disables.
- **P2-7 — Color, pager, `NO_COLOR`.** Consistent styling with a plain
  fallback and `--pager` for long `show`/`search` output.

**M — 1–2 days**

- **P2-1 — Report export.** `adkit report --format md|html|json` from a
  runbook + session: timeline, commands (redacted), evidence, artifacts, and
  target metadata. This is the client-facing artifact the runbook already wants
  to become.
- **P2-2 — Distribution.** PyPI trusted publishing, a container image,
  checksums/signatures, and an install smoke test. Add Python 3.11 to CI.
- **P2-3 — Cross-platform surface.** PowerShell widget for Windows, fish
  completion, and path handling tests on macOS. Keep the tool POSIX-first but
  stop assuming a Debian clipboard.
- **P2-4 — Favorites, tags, bookmarks.** Local tags on entries and ladder
  steps, `adkit tag`, and filter syntax. Useful for engagement-specific
  shortlists.

**L — 3–5 days**

- **P2-8 — Plugin source loader.** `~/.local/share/adkit/plugins/*.py` and
  declarative YAML/JSON sources, loaded with `--allow-plugins`. Start with
  declarative entries (name, description, commands, facets) before arbitrary
  Python. Add `adkit source add/remove/list`.
- **P2-9 — Additional sources.** MITRE ATT&CK techniques, Certipy/ADCS docs,
  BloodHound docs, ADSecurity, ired.team, and SpecterOps posts. Each adapter
  needs a license check, a fixture, and graceful upstream-change failure.
- **P2-10 — Lab profiles and autodetect.** Detect GOAD/Vulnlab/HTB-style
  domains from DNS/LDAP and prefill config; `adkit profile goad`. Never probe
  beyond the supplied DC unless `--discover` is explicit.
- **P2-11 — Textual TUI.** Full-screen search/ladder/runbook panes, command
  preview, run with confirmation, session timeline. Optional extra
  (`pip install adkit[tui]`) so the base install stays stdlib + PyYAML.
- **P2-14 — Incremental index build.** Hash each source tree, reparse only what
  changed, and merge into the staging database before the atomic swap. A full
  offline `build` should stay available as `--full`.

**XL — 1–2 weeks (thin slice first)**

- **P2-12 — BloodHound/SharpHound import.** Parse JSON exports, map
  GenericAll/WriteDACL/ForceChangePassword/AddMember/delegation edges, and use
  them as graph overlays next to the curated ladder. Start read-only: show
  paths, do not auto-run.
- **P2-13 — Team/remote mode.** Shared index and session store behind an
  authenticated API. Only worth it after local JSON contracts, redaction, and
  change classes are stable.

### P3 — Polish (drop freely)

**S**

- **P3-1 — Typo suggestions:** "no ladder for `has`; did you mean `hash`?"
- **P3-2 — `adkit docs [topic]`:** open the local README/man page.
- **P3-3 — Changelog/release notes** generated from phase slices.
- **P3-4 — `adkit demo`:** a tiny bundled fixture index for screenshots and
  onboarding without cloning 440 MB.

**M**

- **P3-5 — Accessibility pass** on the web UI: labels, focus states, keyboard
  navigation, mobile layout.
- **P3-6 — Benchmark suite:** index build, search latency, ladder planning;
  fail CI on a >20% regression.
- **P3-7 — i18n scaffolding** for CLI strings, only if translators appear.

## 3. Dependency spine

Most features are independent. These edges are real constraints:

```text
P0-4 atomic/versioned index ──> P2-8 plugins, P2-14 incremental build
P0-1 redaction ──────────────> P2-1 report export, P2-13 team mode
P0-2 quoting + P0-5 classes ─> any unattended/session expansion
P1-3 JSON contract ──────────> P1-11 web parity, P2-11 TUI, P2-13 remote
P1-5 graph model ────────────> P1-6 expanded ladder, P1-5 path, P2-12 BloodHound
P1-7 artifact vault ─────────> P1-8 evidence confidence, P2-1 report
P1-1 config ─────────────────> profiles, P1-9 multi-target defaults, P2-10 lab profiles
```

### Hard edges

Only these are non-negotiable:

1. P0-1/P0-2/P0-5 before exposing `session` or `web` beyond your own loopback.
2. P0-4 before any plugin or incremental-build work.
3. P1-3 before web/TUI/report work that consumes plans as data.
4. P1-5 before P1-6 or BloodHound overlays; do not grow the nested-list model.

Everything else can interleave.

## 4. Non-absolute workflow

### Operating rules

- **Slice = one demoable outcome, ≤ 1 day.** If it grows past two days, land a
  read-only or `--json` slice behind a flag and stop.
- **WIP limit: one deep slice + one quick win.** Quick wins keep momentum while
  a graph or parser rewrite is in flight.
- **Phases are shelves, not gates.** Take the highest-leverage slice that fits
  the time you have. Only the hard edges above constrain order.
- **Ship each slice.** Green tests, help text, and docs go with the code. Do not
  accumulate a branch of half-features.
- **Feature flags for behavior changes.** `ADKIT_EXPERIMENTAL=1` or a hidden
  `--beta` flag; default output stays stable.
- **Cut line, not scope creep.** When a slice doubles its estimate, keep the
  user-visible half and move the rest to the backlog.

### Definition of done (any slice)

1. CLI `--help` and README/roadmap updated in the same change.
2. Unit test plus an index-free smoke path; no network or 440 MB clone in CI.
3. `python -m pytest` green; `python -m py_compile adkit.py` for CLI changes.
4. No new runtime dependency; optional extras are acceptable for TUI/plugins.
5. Manual dry-run against GOAD (or fixture) recorded in the PR description.
6. Redaction/safety behavior tested with hostile inputs (quotes, newlines,
   hashes, empty values).

### Cadence

- **Daily:** one quick win, then one deep slice; end green and demoable.
- **Weekly:** pick a theme from one phase, demo it, re-rank the next week. Move
  at most one item between tiers.
- **Per release:** run the index-free CI suite, wheel install, and a real
  `build` + `stats` + ladder smoke on a lab.

### Six fast paths (start here)

| Time available | Do this | Why |
| --- | --- | --- |
| 30–60 min | P0-3, P0-6, or P1-2 | Isolated, testable, immediate value |
| 2 hours | P0-1 redaction | Stops credential leakage into reports |
| Half day | P1-1 config + P1-3 JSON | Removes daily flag tax and unlocks surfaces |
| One day | P0-2 quoting + tests | Closes the command-injection path |
| A weekend | P1-5 graph refactor + `path` | Highest-leverage core change |
| A week | P1-7 resume + P1-8 evidence + P1-11 web | Turns the ladder into a session product |

## 5. Phases

Phases are batches, not a sequence. Start any phase when its entry condition is
true; leave when its exit statement is true or the timebox expires.

### Phase 0 — Guardrails (must-do first)

**Slices:** P0-3, P0-6, P0-7 → P0-1, P0-2, P0-4 → P0-5.
**Entry:** none.
**Exit:** persisted output is redacted, values are quoted, web POSTs are
origin-bound, index swaps atomically, and destructive steps require opt-in.
**Ship:** v0.1.x patch. **Jump out:** after the three S slices, the tool is
already safer; P0-5 can wait for Phase 2 if needed.

### Phase 1 — Daily driver

**Slices:** P1-1 config, P1-2 completions, P1-3 JSON, P1-4 search controls,
P1-13 docs, P1-12 diagnostics.
**Entry:** any; config and JSON are independent.
**Exit:** `adkit` with no flags uses a profile; completions install in one line;
every machine-readable command has a versioned JSON contract.
**Ship:** v0.2. **Jump out:** JSON alone unblocks Phase 3.

### Phase 2 — Path intelligence

**Slices:** P1-5 graph model, then P1-6 edges, P1-7 session checkpoint,
P1-8 evidence, P1-9 multi-target, P1-10 canonicalization.
**Entry:** can start from current `NEXT_STEPS`; no Phase 1 dependency.
**Exit:** `adkit path --from no_creds --to domain_admin` returns a ranked,
explainable route; `session --resume` continues a real engagement; new edges
have risk classes.
**Ship:** v0.3. **Jump out:** graph model + path is a shippable read-only
feature on its own.

### Phase 3 — Surfaces

**Slices:** P1-11 web parity, P2-1 report export, P2-7 color/pager.
**Entry:** P1-3 JSON contract and P0-1 redaction.
**Exit:** web can search, plan, run, stream, and show history; a runbook exports
to a redacted report.
**Ship:** v0.3.x. **Jump out:** report export can ship before web parity.

### Phase 4 — Data platform

**Slices:** P2-8 plugin loader, P2-9 extra sources, P2-10 lab profiles,
P2-14 incremental build.
**Entry:** P0-4 atomic/versioned index.
**Exit:** adding a source does not require editing `adkit.py`, and a refresh
reparses only changed sources.
**Ship:** v0.4. **Jump out:** declarative YAML sources are a useful slice without
Python plugins.

### Phase 5 — Reach

**Slices:** P2-11 TUI, P2-12 BloodHound import, P2-2 distribution, P2-3
cross-platform, P2-4 tags, P2-13 team mode.
**Entry:** P1-3 JSON, P1-5 graph; for BloodHound also P2-12 read-only overlay.
**Exit:** the tool is installable, inspectable, and shareable without a source
checkout.
**Ship:** v1.0 candidate. **Jump out:** skip team mode until there is demand.

### Phase 6 — Polish

**Slices:** P3 items only, chosen by user feedback.
**Entry:** nothing blocks; drop any item that does not pay for itself.

## 6. Deliberate non-goals

- No exploit/C2 execution engine; adkit plans and runs documented credential
  transitions, not payload delivery.
- No credential vault encryption until P1-7 defines what must be stored; prefer
  not storing secrets at all.
- No mandatory LLM/natural-language layer; if added, it must be optional and
  local-first.
- No telemetry. Local history is opt-out and never leaves the host.
- No multi-user server before redaction, change classes, and JSON contracts are
  stable.

## 7. Success measures

- **Time to first command:** install → useful ladder output under 60 seconds
  with a built index.
- **Automation coverage:** share of ladder transitions `session` can complete
  without manual placeholder filling.
- **Session completion:** percentage of `no_creds → hash` runs that reach the
  goal without a dead end.
- **Safety:** zero plaintext secrets in generated runbooks/reports by default;
  one test per hostile-input class.
- **Quality:** CI green on 3.10/3.11/3.12/3.13; wheel install smoke; web and
  session-execution paths covered.


## Implementation update — 2026-12-13 (IPv6 scope enforcement)

- Scope checks now inspect valid IPv6 literals in rendered commands as well as IPv4 literals and explicit endpoint/domain values.
- IPv4-mapped IPv6 addresses are treated as one IPv6 target, avoiding a false out-of-scope result from separately matching the embedded IPv4 portion.
- Regression coverage includes allowed and denied IPv6 CIDRs and mapped-address handling.
