# ADR 0001 — one file, no runtime dependencies

Status: accepted, December 2026.

## Context

`adkit` is used on engagement hosts and lab jump boxes where installing a package
tree is friction, and where the network is often the thing being tested. The
tool must work from a copy of a single file plus a local index. It also has to
be readable by whoever inherits the box.

## Decision

Keep the CLI in one module, `adkit.py`, with only the standard library plus
PyYAML at build time. Tests, benchmarks and gates live outside it in `tests/`
and `scripts/`.

## Consequences

- `scp adkit.py target:` is a complete deployment.
- No dependency resolution, no lockfile drift, no `pip-audit` surface at runtime
  (which is why Q1-2's pip-audit stays backlog rather than being faked).
- Costs are real: 3,700 lines in one module makes coverage and mutation work
  coarser, and `mypy` over it would be a big-bang change, so Q2-3 applies to new
  code only.
- `shell=True` appears twice by design; both sites carry `# nosec B602` and the
  gate blocks new ones.

## Revisit when

The file passes ~5,000 lines, a second entry point appears, or two people need
to change disjoint areas at once.
