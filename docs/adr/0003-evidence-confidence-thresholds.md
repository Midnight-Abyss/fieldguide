# ADR 0003 — high-impact evidence needs corroboration

Status: accepted, December 2026.

## Context

`session` reads command output and decides whether the ladder advances. Some
transitions are cheap to reverse, like `no_creds -> username`; others change what
the tool claims the operator holds. Claiming `local_admin` or `domain_admin` on a
loose string match is both wrong and dangerous: the next suggested steps are
`secretsdump`/DCSync-class commands, and a false claim sends the run down a path
the operator is not entitled to.

Two kinds of mistake are possible. A dump banner (`Dumping domain credentials`)
appears in output that failed, was truncated, or came from an unrelated tool; a
single privilege name (`SeImpersonatePrivilege enabled`) appears in enumeration
that was never exploited.

## Decision

`evidence_signals()` emits independent signals, each with a confidence:

| Signal | Kind | Confidence |
| --- | --- | --- |
| `krbtgt:<rid>:<lm>:<nt>` hash line | `domain_admin` | 0.97 |
| `Dumping domain credentials` banner | `domain_admin` | 0.6 |
| `SeDebugPrivilege`, `SeImpersonatePrivilege`, ... | `local_admin` | 0.5 each |
| privilege marker plus `NT AUTHORITY\SYSTEM` | `local_admin` | 0.5 each |

`evidence_confidence()` treats the signals for a kind as independent evidence:
it returns `1 - product(1 - c)`, rounded to three places. Two 0.5 markers give
0.75; the krbtgt hash alone gives 0.97; banner plus hash gives 0.988.

`session` only moves the ladder to a high-impact state when that score clears a
per-state floor:

- **`domain_admin`: 0.95.** One krbtgt hash line clears it; a banner alone (0.6)
  does not. The goal-reached message for `domain_admin` uses the same 0.95, so
  the report and the ladder cannot disagree.
- **`local_admin`: 0.7.** One privilege name (0.5) does not clear it; two
  independent markers (0.75) or a marker plus SYSTEM context does. A lone
  `whoami` saying `SYSTEM` quotes are weak evidence, not proof of an
  administrator *context* the operator controls.

Below the floor the signal is still recorded in the evidence dict and printed
(`... evidence is weak (0.60 < 0.95); keeping hash`), so nothing is hidden — it
just does not advance the claim.

## Consequences

- The model is deliberately simple: no Bayesian priors, no calibration data.
  Adding a signal means choosing a confidence and accepting that it combines
  multiplicatively with the existing ones.
- Correlated signals can overstate confidence: two rules that both match the same
  banner are not independent, and the product treats them as if they were. The
  mitigation is rule design — each `add()` call should test a distinct string —
  not a more complex model.
- Thresholds are policy, not measurements. They are test-locked
  (`tests/test_ladder.py::test_evidence_confidence_combines_independent_signals`)
  so a change has to be deliberate.
- A user who genuinely holds `domain_admin` from a source adkit does not parse
  sees no advance. `--state domain_admin` is the explicit override; adkit does not
  guess.

## Revisit when

A real engagement produces a false positive or negative that the current rule set
cannot express with a confidence value, or the signal list grows enough that
"independent" is no longer true for the high-impact kinds.
