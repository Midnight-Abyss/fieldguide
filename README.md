# Fieldguide

An offline command-line reference and workflow guide for Active Directory security assessment.


**One offline command line for offensive AD and privilege-escalation reference
material.** adkit clones seven upstream knowledge bases, flattens them into a
single SQLite index, and walks a curated credential ladder from *no credentials*
to domain admin — printing every command rewritten for the tools actually
installed on your box.

[![CI](https://github.com/Midnight-Abyss/fieldguide/actions/workflows/ci.yml/badge.svg)](https://github.com/Midnight-Abyss/fieldguide/actions/workflows/ci.yml)
![python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab)
![offline after build](https://img.shields.io/badge/network-offline%20after%20build-4c1)

![adkit ad --have hash --next renders the ladder with your lab's domain, DC and host substituted](docs/ladder.png)

## Install

```bash
pipx install git+https://github.com/Midnight-Abyss/fieldguide.git
adkit build                     # clones the seven sources, builds the index
adkit ad --have no_creds --next  # where to start
```

Or from a checkout if you want the bundled `fzf` (used by `adkit pick`):

```bash
git clone https://github.com/Midnight-Abyss/fieldguide.git
cd Fieldguide
python3 -m pip install --user pyyaml     # only Python dependency
python3 adkit.py build
python3 adkit.py ad --have no_creds --next
```

That `build` takes ~15s on a decent link and produces a ~15 MB index; after it,
everything works with no network. A checkout keeps `sources/` and the index
next to the code, while a `pip`/`pipx` install writes them to
`~/.local/share/adkit` (override with `ADKIT_HOME`). An installed copy has no
bundled `fzf`, so `adkit pick` and `Ctrl-G` need `apt install fzf`; the pip
install itself pulls in PyYAML, the only Python dependency.

## Authorized-use boundary

The indexed material and generated command examples are reference content, not proof that a technique is appropriate or safe for a particular environment. Use them only against systems and identities covered by explicit authorization. Confirm the engagement scope, target identity, operational impact and cleanup requirements before running any generated command or session workflow. Tool availability checks and command substitution do not validate authorization or guarantee that a command is correct for the target.

Then point it at your lab:

```bash
# you hold an NT hash; show what it unlocks, filled in for GOAD's first DC
adkit ad --have hash --next \
    --domain sevenkingdoms.local --dc 192.168.56.10 --host 192.168.56.50

adkit search kerberoast      # full-text over all seven sources
adkit doctor                 # is the tooling on this host?
```

Keep the lab defaults in `~/.config/adkit/config.yml` so you stop repeating
flags:

```bash
adkit config set domain sevenkingdoms.local
adkit config set dc 192.168.56.10
adkit config set profiles.goad.host 192.168.56.50

adkit --profile goad ad --have hash --next
adkit --profile goad session --have hash --yes
```

Precedence is flag > `ADKIT_*` environment variable > profile > default. The
file is written `0600`; `adkit config path|list|get|set|unset` manages it.
`--config` points at a different file.

`fzf` ships in `bin/fzf` (Debian package, extracted locally — no root needed).
`pick` falls back to `fzf` on `PATH` if that file is missing.

Shell completion is generated, not installed behind your back:

```bash
source <(adkit completion bash)    # bash; use zsh or fish for the others
```

Put it on your `PATH`:

```bash
chmod +x adkit.py && ln -s "$PWD/adkit.py" ~/.local/bin/adkit
```

![adkit search kerberoast --limit 2 shows HackTricks and The Hacker Recipes side by side](docs/search.png)

## Why adkit

- **One query instead of seven tabs.** GTFOBins, LOLBAS, WADComs, HackTricks,
  PayloadsAllTheThings, InternalAllTheThings and The Hacker Recipes behind one
  FTS5 index — `adkit search`, `adkit show`, `adkit export`.
- **A ladder, not a list.** `ad --have X --next` answers "what does this
  credential get me next?", with ADCS, shadow credentials, RBCD and PKINIT paths
  WADComs does not cover.
- **Commands that fit your box.** WADComs ships `python3 getTGT.py`; adkit prints
  the `impacket-getTGT` wrapper you actually have, and labels Windows-only
  binaries instead of pretending they will run.
- **A runbook as you go.** `--save` writes a checkbox-per-transition report, and
  `session` logs every command it executes.
- **Read-only.** It queries a local database and, apart from `session`/`validate`,
  runs nothing. No telemetry, no network after `build`.

## Sources

| source | covers | entries | snippets |
| --- | --- | --- | --- |
| [GTFOBins](https://gtfobins.github.io/) | Unix binaries abused for privesc (sudo/suid/capabilities) | 478 | 822 |
| [LOLBAS](https://lolbas-project.github.io/) | Windows living-off-the-land binaries | 254 | 501 |
| [WADComs](https://wadcoms.github.io/) | Active Directory / Windows attack commands | 104 | 104 |
| [HackTricks](https://github.com/hacktricks-wiki/hacktricks) | AD, Windows and web methodology | 1,014 | 9,936 |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | payload and technique cheat sheets | 87 | 807 |
| [InternalAllTheThings](https://github.com/swisskyrepo/InternalAllTheThings) | AD and internal pentest cheatsheets | 127 | 883 |
| [The Hacker Recipes](https://github.com/The-Hacker-Recipes/The-Hacker-Recipes) | AD (ADCS, ACL, delegation, Kerberos), web, evasion, infra | 175 | 894 |

All seven are cloned into `sources/`, parsed, and flattened into a single SQLite
database at `data/adkit.db` (2,239 entries / 13,947 techniques) with full-text
search over names, descriptions and command lines. `adkit stats` prints the
totals and the pinned commit of each source:

![adkit stats prints per-source counts, pins and the most common technique kinds](docs/stats.png)

## Usage

### Start from what you have (the AD workflow)

```bash
adkit facets                      # what "have" values exist
adkit ad --have hash              # everything doable with an NTLM hash
adkit ad --have tgt --service kerberos
adkit ad --service smb --attack enumeration
adkit ad kerberoast               # free-text over AD techniques
```

`--have` accepts the WADComs vocabulary: `Username`, `Password`, `Hash`, `TGS`,
`TGT`, `PFX`, `Shell`, `PowerShell`, `No_Creds`. Matching is case-insensitive
and substring based.

### Chain to the next credential

```bash
adkit ad --have hash --next
adkit ad --have tgt --next --service SMB
adkit ad --have no_creds --next
adkit ad --have hash --next --domain sevenkingdoms.local --dc 192.168.56.10
```

Every transition carries a risk class — `read`, `credential`, `write` or
`privilege`. `--safe` hides the last two, and `ad --next --json` exposes the
whole plan with its classes:

```bash
adkit ad --have hash --next --safe
adkit ad --have hash --next --json | jq '.steps[] | {target, risk}'
```

### Find a route, not just the next hop

`adkit path` treats the ladder as a risk-weighted graph and returns the cheapest
route to a goal:

```bash
adkit path --to hash
adkit path --to domain_admin
adkit path --from no_creds --to shell --avoid write,privilege
adkit path --to tgs --commands --domain sevenkingdoms.local --dc 192.168.56.10
```

Costs are `read=1`, `credential=2`, `write=5`, `privilege=8`, so a quiet route
beats a destructive shortcut. `--safe` excludes write/privilege edges, and
`--json` returns the edges and total cost.

Each step names the WADComs recipe that performs the transition and prints its
command, e.g. `hash -> TGT` gives `Impacket-getTGT` / `Rubeus-AskTGT`. Steps WADComs does not cover fall back to a plain command template (`hashcat -m 13100`
for `tgs -> password`). `--service` reorders the suggestions so the matching
transport (SMB, WinRM, WMI) comes first. Ladder states: `no_creds`, `username`,
`password`, `hash`, `tgt`, `tgs`, `shell`, `pfx`, `service_account`, `adcs`,
`acl`, `delegation`, `local_admin`, `trust`, `domain_admin`.

ACL abuse, delegation (S4U), trust keys, local-admin escalation and ADCS
enumeration each have their own state, so `adkit path --to domain_admin` can
chain them instead of stopping at the next credential.

The ladder covers modern AD paths beyond WADComs: `password`/`hash`/`tgt`
reach certificate credentials (`pfx`) through ADCS (`certipy req`, ESC1/ESC4),
`certipy shadow auto` turns a writable account into its NT hash, and `hash`
reaches `shell` over RBCD (`impacket-rbcd`). These templates name the CA
(`CA_IP`, `CA_NAME`), template and target account (`TARGET`, `CONTROLLED$`,
`MACHINE$`) — placeholders you fill from your enumeration; `session` skips a
step until they are supplied.

WADComs writes its recipes against fixtures (`test.local`, `10.10.10.1`).
`--domain` and `--dc` substitute your lab's values into every printed command,
and the runbook heading records the target they were generated for:

```
python3 GetNPUsers.py test.local/ -dc-ip 10.10.10.1     # no flags
impacket-GetNPUsers sevenkingdoms.local/ -dc-ip 192.168.56.10   # --domain ... --dc ...
```

Machine-account names such as `DC01$` are left alone, and the remaining
placeholders (`user`, `PASS`, `NTHASH`, `users.txt`) are still yours to fill.

Shell transitions target a workstation, not the DC, so they take `--host`:

```bash
adkit ad --have hash --next --domain sevenkingdoms.local \
    --dc 192.168.56.10 --host 192.168.56.50
# TGT step still says -dc-ip 192.168.56.10
# Shell step becomes: evil-winrm -i 192.168.56.50 -u ...
```

`--host` fills the `HOST` placeholder in the fallback templates and replaces
the machine target in every Shell transition (psexec, wmiexec, evil-winrm,
lsassy, Snaffler). DC steps keep `--dc`.

Both flags take comma-separated lists (spaces work too), and each command is
printed once per endpoint — a three-DC GOAD run is one invocation:

```bash
adkit ad --have hash --next --domain sevenkingdoms.local \
    --dc 192.168.56.10,192.168.56.11,192.168.56.12 --host 192.168.56.50
```

### Keep a runbook of the path you take

```bash
adkit ad --have hash --next --save
adkit ad --have tgt --next --service SMB --save --runbook engagement.md
```

`--save` appends a dated `##` section to `data/runbook.md` (or `--runbook`) with
one `- [ ]` checkbox per transition, the recipe names, and the commands under
each. Tick them off as you go — the file reads as a report. Running it as you
move hash -> tgt -> tgs leaves a chronological path.

Runbooks are created `0600` and appended under a lock. Passwords and hashes are
written as `<redacted>` by default; `session --no-redact` keeps the literal
command for a disposable lab. Export the result as a report:

```bash
adkit report --format md                  # redacted Markdown
adkit report --format html -o report.html
adkit report --session last --format json # include checkpoint metadata
```

`adkit pick` logs the command you actually yank the same way, so the runbook
reflects what you really used: `--no-save` disables it, `--runbook` redirects it.

### Resume a session

`session` checkpoints state, supplied values, artifacts and the runbook after
each advance under `data/sessions/<id>.json` (`0600`):

```bash
adkit session --list-sessions
adkit session --resume last --yes
adkit session --resume 20261210-120000 --allow-changes --yes
```

With multiple `--dc`/`--host` endpoints, session picks the first reachable one
and retries the remaining endpoints when a command fails, recording which one
answered. High-impact evidence needs corroboration: a lone privilege marker or
a dump banner does not automatically move the ladder to `local_admin` or
`domain_admin`. Write/privilege steps are blocked unless
you pass `--allow-changes`; `--safe` blocks them unconditionally. `--targets`
accepts CIDRs or domains and refuses commands whose IPs fall outside them.
Every command also passes a reviewed, default-deny executable allowlist before
the shell runs it: unreviewed binaries or Python scripts are skipped and
recorded, never executed:

```bash
adkit session --have hash --domain lab.test --dc 10.0.0.1 \
    --targets 10.0.0.0/24 --yes
```

### Unattended runs

`--autonomous` is the unattended contract: it implies `--yes`, never reads
stdin, and turns the outcome into an exit status — `0` goal reached, `3` stalled
or `--max-steps` exhausted, `4` every step blocked by policy, `2` usage error.
`--events` writes a redacted JSONL journal for the audit trail or a later
replay:

```bash
adkit session --have hash --domain lab.test --dc 10.0.0.1 \
    --targets 10.0.0.0/24 --autonomous --max-steps 20 \
    --events data/sessions/lab.jsonl
```

Autonomy never widens policy: `--safe`, `--allow-changes` and `--targets` apply
exactly as the operator set them.

### Fetch from a remote host or the cloud

Labs are spread out: a DC, a workstation, a jump host, a bucket. `fetch` pulls
one named artifact and records where it came from — it does not scan, enumerate
or execute anything it downloads. HTTPS and SSH use the standard library and
the system `ssh`, so there is no new dependency:

```bash
adkit fetch https://10.0.0.20/session.jsonl --output data/remote-session.jsonl
adkit fetch s3://lab-loot/2026/report.json --sha256 <digest>
adkit fetch ops@10.0.0.30:/var/log/adkit/lab.jsonl --transport ssh
adkit fetch https://primary/report.json --mirror https://backup/report.json
adkit fetch --list --json
```

- Objects land content-addressed under `data/intake/<sha256>` (`0600`) with one
  redacted JSONL provenance line per fetch, so a mirrored or retried download
  never duplicates bytes.
- `--max-bytes` (25 MiB default), `--timeout`, `--retries` with backoff, and
  `--sha256` verification bound what a remote endpoint can do to you.
- TLS verification is on; `--insecure` prints a warning. Plain `http://` needs
  `--allow-http` and is meant for an isolated lab segment. HTTP redirects are
  refused rather than followed, so a URL cannot silently pivot the local fetch
  process to another host or private service; inspect the redirect and provide
  the final URL explicitly. SSH checks host keys unless `--trust-host` is explicit.
- Secrets stay out of logs: signed-URL query strings are redacted, and tokens
  come from `--token-env VAR` rather than argv.

### Browse and yank a command

```bash
adkit pick                        # every entry
adkit pick kerberos               # pre-filtered
adkit pick -s wadcoms --have hash
adkit pick --no-copy              # print instead of using the clipboard
```

Two stages: pick an entry, then pick one of its commands. The right pane
previews the full command, context variants and notes. The chosen command goes
to the clipboard (`wl-copy`, `xclip`, `xsel`, `pbcopy`, `clip.exe`) and to
stdout, so `cmd=$(adkit pick)` works too.

Commands shown in the preview and the command you yank both go through the same
host rewrite the ladder uses (`python3 getTGT.py` becomes the installed
`impacket-getTGT`), and the runbook records that resolved form.

### Yank a command with a keypress (Ctrl-G)

```bash
adkit widget --shell zsh      # or bash / powershell
```

Prints a widget that opens the picker and inserts the chosen command at the
cursor. Add it to your shell once:

```bash
eval "$(adkit widget --shell zsh)"     # ~/.zshrc
```

The snippet carries the absolute interpreter and script paths, so it works
from any directory. Change the keybinding by editing `bindkey '^G'` /
`bind -x '"\C-g"'`.

### Check this host has the tooling the ladder needs

```bash
adkit doctor
adkit doctor --dc 192.168.56.10     # GOAD's first DC
adkit doctor --json
adkit validate --dc 192.168.56.10 --json
```

Reports python/pyyaml/fzf/clipboard/index state, whether the PKINIT scripts
(`gettgtpkinit.py`, `getnthash.py`) resolve, then every executable the ladder
references — including the fallback templates (`certipy`, `impacket-rbcd`) —
with its resolved path, and — with `--dc` — whether 88, 389 and 445
answer. `--dc` takes a comma-separated list.

`selfcheck` is the standalone proof rather than a tool inventory: Python,
SQLite FTS5, index, config, data home, file-permission enforcement, lock
backend, fzf, clipboard and shell, each PASS / WARN / FAIL. It exits 1 only on
a hard failure, so it is safe to use as a post-install gate:

```bash
adkit selfcheck
adkit selfcheck --json
```

A missing helper is a WARN with a fallback (for example `pick` falls back to
`PATH`), and a bundled `bin/fzf` built for another OS is ignored instead of
executed.

### Guided session (source -> sink)

```bash
adkit session --have no_creds --domain sevenkingdoms.local --dc 192.168.56.10 \
    --user john --hash <nthash> --users-file users.txt
adkit session --have tgt --domain sevenkingdoms.local --dc 192.168.56.10 \
    --ccache john.ccache --goal hash --yes
adkit session --have no_creds --domain sevenkingdoms.local --dc 192.168.56.10 --dry-run
```

Unlike every other command, `session` **executes** what it prints: it walks the
ladder from your starting state, runs each step, reads the output, and advances
when it finds evidence of a new credential — a ccache path, an NT hash, a
TGS hash or an SMB `(Pwn3d!)`.

- It fills `user`, `password`, `NT hash`, `ccache`, `users.txt` and `*.pfx` from
the flags, and skips steps whose values you have not supplied.
- Interactive tools (`psexec`, `wmiexec`, `evil-winrm`) and offline crackers
  (`hashcat`, `john`) are never run — do those yourself.
- Stops at `--goal tgt|hash|shell` (default `hash`), or when the ladder runs out
  of steps it can complete. Every command it runs is logged to the runbook.
- `--no-save` disables logging, `--yes` skips the per-command confirmation,
  `--dry-run` prints the plan without executing anything.
- `--crack --wordlist /usr/share/wordlists/rockyou.txt` cracks an AS-REP or TGS
  hash with hashcat (modes 18200/13100) and continues with the recovered
  password instead of stopping.

### Browser UI

```bash
adkit web                     # http://127.0.0.1:8765
adkit web --token s3cret      # open http://127.0.0.1:8765/?token=s3cret
adkit web --allow-changes     # enable write/privilege Run buttons
```

A local page (no display server needed) where you enter domain/DC/host and what
you hold, then see the next transitions with one Run button per command. Search
uses the same index as the CLI. Output and parsed evidence appear below; when
the evidence means a new credential, the page re-plans itself. It binds to
loopback only, refuses any command that is not in the plan it just rendered,
rejects cross-origin POSTs, caps request bodies at 64 KiB, and blocks
write/privilege steps unless `--allow-changes` is set. `--targets` applies the
same scope check as session, and commands must also pass the same reviewed
executable allowlist.

### Validate every step against the lab

```bash
adkit validate --dc 192.168.56.10,192.168.56.11,192.168.56.12 --domain sevenkingdoms.local
adkit validate --dc 192.168.56.10 --have hash
```

Probes 88/135/389/445/5985 on each DC, then walks every ladder transition and
reports `ready`, `blocked: port N`, `missing tool` or `windows-only` for the
best-fitting command, with a `ready X/Y transitions` line per DC. Exits
non-zero if anything is not ready. It only opens TCP connections — no
credentials are sent.

Ladder commands are rewritten at print time to match the host: WADComs ships
`python3 getTGT.py`, while Kali exposes `impacket-getTGT` and keeps the raw
script under `/usr/share/doc/python3-impacket/examples`. adkit prints the
wrapper that actually exists, leaves unknown scripts untouched, and labels
`.exe` entries `windows-only` instead of missing. The same rewrite applies to
every command adkit prints — ladder steps, `pick`, `search` and `show`, plus
`VAR=value`-prefixed and `;`-chained lines; `--json` keeps the upstream text.

The PKINIT scripts (`gettgtpkinit.py`, `getnthash.py`) come from
[PKINITtools](https://github.com/dirkjanm/PKINITtools); `adkit build` clones
them into `sources/pkinit`, and the `pfx` steps resolve to that absolute path.

### Look things up

```bash
adkit search certutil                      # LOLBAS + anything else that matches
adkit search "reverse shell" -s gtfobins -c suid
adkit search -k Download -p windows -n 30  # every Windows download primitive
adkit search dcsync -s hacktricks -s internal
adkit search --mitre T1059 --sort name
adkit search "reverse shell" --offset 15 -n 15
adkit search certutil --exact --count-only
adkit search certutil --dedupe             # one result per tool across sources
adkit show python                          # every function + context variants
adkit show gawk                            # resolves GTFOBins aliases
adkit show certutil --json
```

`--source`, `--context` and `--mitre` are repeatable; `--sort rank|name|source`,
`--offset`, `--exact`, `--dedupe`, `--count-only` and the versioned `--json`
contract make the output scriptable.

- `-s/--source` `gtfobins|lolbas|wadcoms|hacktricks|payloads|internal|hackerrecipes`
- `-p/--platform` `linux|windows`
- `-k/--kind` technique kind (`shell`, `file-read`, `Download`, `AWL Bypass`, a doc heading, …)
- `-c/--context` GTFOBins context (`sudo`, `suid`, `capabilities`, `unprivileged`)
- `--have/--service/--attack` WADComs facets
- `--tag` repeatable local tag filter
- `--json` on `search`/`show`, `export` for the whole index

Keep engagement-specific shortlists with local tags (stored in
`data/tags.json`, never sent anywhere):

```bash
adkit tag add certipy adcs engagement
adkit tag add nxc smb
adkit tag list --json
adkit search --tag adcs
adkit tag remove certipy engagement
```

### Housekeeping

```bash
adkit stats                    # counts, commit pins, top technique kinds
adkit stats --json             # same, machine-readable
adkit facets --json
adkit build                    # reuse the per-source parse cache
adkit build --refresh          # git pull every source and rebuild
adkit build --full             # ignore the parse cache
adkit export -o data/ad.json   # machine-readable dump
```

Local sources live in `~/.local/share/adkit/plugins/*.yml` (or next to a
checkout's `data/` sibling at `plugins/`). They are declarative — no Python is
imported — and are indexed as their own `source`:

```yaml
source: my-lab
entries:
  - name: LabTool
    platform: windows
    description: Custom lab helper.
    commands:
      - kind: shell
        command: LabTool.exe --enum
```

## What the index contains

Each `entry` is one binary, recipe or documentation page; each `technique` is
one documented use of it:

- **GTFOBins** — functions (`shell`, `file-read`, `file-write`, `inherit`,
  `library-load`, `download`, `upload`, `reverse-shell`, …) with the contexts
  they work in, capability requirements, version bounds and per-context code
  variants. MITRE IDs come from upstream `_data/functions.yml`.
- **LOLBAS** — every `Commands` block with its category, usecase, required
  privileges and OS, plus the known `Full_Path` locations.
- **WADComs** — one command per recipe, tagged with `items` (what you already
  have), `services` and `attack_types`.
- **HackTricks / PayloadsAllTheThings / The Hacker Recipes** — one entry per
  markdown page, one technique per fenced code block, kinded by the nearest
  heading (or mkdocs `=== UNIX-like` / `=== Windows` tab). Only pages that
  contain code are indexed; blocks over 3,000 chars and non-command languages
  (mermaid, diff, json, html, …) are skipped, first 60 blocks per page.

Descriptions are the upstream text, so the tool is only as current as the
pinned commits shown by `adkit stats`. HackTricks (`src/`) and The Hacker
Recipes (`docs/src`) are cloned sparse to keep images out.

Note: PayloadsAllTheThings moved its AD pages to InternalAllTheThings, which is
indexed separately as `-s internal`. PAT still keeps its web/payload content,
so both are useful; the PAT AD entry itself is a stub.

## Scope

This is a read-only reference: it queries a local database and runs nothing.
The commands it prints are for hosts and networks you are authorized to test —
labs, CTFs, your own VMs, or a signed engagement.

## Layout

```
ad-toolkit/
├── adkit.py                       # CLI, parsers, SQLite schema, ladder (stdlib + PyYAML)
├── pyproject.toml                 # packaging + the `adkit` console script
├── LICENSE                        # MIT
├── bin/fzf                        # bundled fzf binary
├── docs/                          # screenshots + ROADMAP.md
├── tests/                         # pytest suite, needs no network or index
├── .github/workflows/ci.yml       # unit tests on 3.10/3.12/3.13 + wheel build
├── sources/                       # shallow clones, gitignored
├── scripts/                       # verify.sh quality gate, bench.py timings
├── plugins/                       # optional declarative local sources
└── data/                          # index, cache, runbook, sessions (gitignored)
```

## Tests

`pytest` covers the parsers (GTFOBins, LOLBAS, WADComs, the markdown sources),
the index build and queries, and the ladder logic — target substitution,
placeholder filling, readiness verdicts and evidence parsing. It also covers
the safety rails (redaction, shell quoting, origin/token checks, risk classes),
search pagination/filters, pathfinding, session checkpoints and the session
loop, the web UI's HTTP handlers (started on an ephemeral port), and report
export.
The parsers are exercised against a miniature source tree in
`tests/conftest.py`, so the suite needs no network, no index and no ~440 MB of
clones; the full index is still checked with `adkit stats` after a local
`build`.

```bash
python3 -m pip install -e '.[dev]'
bash scripts/verify.sh          # compile, lint, mypy, bandit, tests+coverage, smoke, docs, man page
python3 -m pytest               # or just the tests
python3 scripts/bench.py        # search/ladder/path timings (needs a built index)
python3 scripts/bench.py --save  # record a baseline on the stable runner
python3 scripts/bench.py --check # fail on >20% p50 regression vs the baseline
```

`verify.sh` prints PASS/FAIL per check and treats a missing tool as
NOT VERIFIED, never a pass. The coverage floor is 70% today (measured 79%); the
gap map and rolling plan live in [docs/QUALITY.md](docs/QUALITY.md).

CI runs the same gate on Python 3.10, 3.11, 3.12 and 3.13, plus the index-free
CLI smoke tests (the ladder, `session --dry-run`, the runbook writer and the
missing-index error), and builds and installs the wheel to check the console
script and the XDG data directory.

## License

MIT — see [LICENSE](LICENSE). The index is assembled at build time from
third-party projects (GTFOBins, LOLBAS, WADComs, HackTricks,
PayloadsAllTheThings, InternalAllTheThings, The Hacker Recipes); none of their
content is redistributed here.


## Offline index transfer

Create a portable, versioned JSON bundle from an existing index:

```sh
adkit export --out adkit-offline.json
```

On another machine, install the bundle without cloning sources or making network requests:

```sh
adkit import adkit-offline.json
adkit search awk
```

Import validates the bundle format/version, its SHA-256 corruption checksum, all supported upstream source records, entry provenance consistency, and bounded entry/technique fields before building a temporary SQLite database. It runs SQLite `integrity_check` and atomically replaces the active index only after the staged database is complete. A failed import leaves the current index untouched.

The checksum detects accidental corruption; it is not a digital signature and does not authenticate the bundle publisher. Obtain bundles through a trusted channel when provenance authenticity matters. Import is offline and does not execute imported commands.


## Signed offline bundles

Offline exports can optionally be authenticated with an Ed25519 publisher key. Install the signing extra:

```sh
pip install '.[security]'
adkit export --out adkit-bundle.json --signing-private-key ./publisher-private.pem
adkit import adkit-bundle.json --trusted-public-key ./publisher-public.pem
```

The import path verifies the signature against independently provisioned trusted public keys. Repeat `--trusted-public-key` to support a bounded key-rotation overlap. Signed bundles are rejected unless at least one trusted key is supplied; supplying trusted keys also rejects unsigned bundles. Keep private keys outside the repository and distribute public keys through an authenticated channel. The bundle SHA-256 checksum remains a corruption check, not a publisher identity mechanism.

### Rotation and emergency revocation

1. Generate a replacement Ed25519 key pair in a protected environment; do not commit either key.
2. Distribute the replacement public key through the authenticated trust-distribution channel and verify its fingerprint out of band.
3. During the transition, import with both keys trusted:

   ```sh
   adkit import adkit-bundle.json \
     --trusted-public-key ./retiring-public.pem \
     --trusted-public-key ./replacement-public.pem
   ```

4. Switch publishers to the replacement private key. After consumers have migrated, remove the retiring public key from their trusted-key configuration.
5. If a private key is suspected compromised, remove its public key from every import trust set immediately and distribute the updated trust set through the authenticated channel. Bundles signed only by the revoked key will then fail verification.

The importer has no online certificate-revocation service or automatic trust-store synchronization. Revocation is enforced by the public keys supplied at import time; operators must distribute and maintain that trust set. Keep a protected record of key fingerprints and rotation dates.
