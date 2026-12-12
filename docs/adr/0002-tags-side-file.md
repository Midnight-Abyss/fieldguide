# ADR 0002 — tags live beside the index, not inside it

Status: accepted, December 2026.

## Context

Entry tags ("shortlist for this engagement") are the one piece of state the user
authors. Everything else in `data/adkit.db` is derived: `adkit build` can drop
and recreate it at any time, and `--full` deliberately ignores the parse cache.

## Decision

Store tags in `data/tags.json`, keyed by casefolded entry name, with
`{"version": 1, "entries": {...}}`. The index never stores them. Filtering by
tag happens in Python after the query (`_wanted_list` / `load_tags`), not in SQL.

## Consequences

- `adkit build --full` cannot lose a user's shortlist; there is no migration to
  run and no schema bump when tag semantics change.
- The file is written atomically and with private permissions, like the session
  checkpoints.
- A tag filter cannot narrow the SQL scan, so `--tag` costs a Python pass over
  the matched rows. Acceptable at this corpus size (a few thousand entries);
  it would not be at a million.
- Tag and entry names can drift: a renamed upstream entry keeps its old tag
  until the user re-tags it. The alternative — silent re-keying — was rejected
  as worse.

## Revisit when

The corpus or the tag set grows enough that the post-filter pass shows up in
`scripts/bench.py`.
