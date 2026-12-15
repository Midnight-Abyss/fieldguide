# Fieldguide Engineering Roadmap

## Objective

Make Fieldguide a dependable offline reference and assessment workflow for authorized Active Directory labs. Preserve its offline-first model: source ingestion may use the network during an explicit build/update, while search and reference workflows remain usable offline. Never turn reference material into unattended attack execution.

## Reconnaissance baseline

The current README documents:
- Seven upstream knowledge sources indexed into SQLite/FTS5.
- Offline search and credential-ladder guidance after the index is built.
- Tool-aware command rewriting and environment/profile configuration.
- Optional session execution and local run logging.
- Generated shell completion and a packaged CLI.

The following gaps are engineering targets, not claims that the features are entirely absent. Confirm each against implementation and tests before changing behavior.

## Priority map — easiest to hardest within each tier

### P0 — Safety, integrity and correctness

1. Expand deterministic tests for CLI parsing, configuration precedence, profile isolation and path handling.
2. Audit every command-rendering path for shell injection, unsafe quoting, untrusted source text and platform-specific argument handling. Prefer argument-vector execution over shell interpolation.
3. Make session execution preview the exact command and target, require explicit per-session approval, and keep non-executing reference commands as the default. Redact secrets from logs.
4. Make index builds atomic: build into a temporary database, run SQLite integrity and schema checks, then replace the active index only after validation. Preserve the last known-good index on failure.
5. Pin each source snapshot to a revision or content digest; record source URL, revision, retrieval time, license metadata and digest in a manifest.
6. Add a safe recovery path for interrupted builds and malformed or incompatible local databases.

### P1 — Knowledge quality and evidence

1. Attach source provenance and revision metadata to search results and exported entries.
2. Add source freshness reporting and explicit stale/missing-source states.
3. Improve search ranking and add useful filters for source, platform, technique and tool availability.
4. Model credential-ladder transitions as explicit prerequisites, expected evidence, decision branches and stop conditions.
5. Validate command substitutions against fixtures for domain, DC, host, username and credential state; never silently emit unresolved placeholders.

### P2 — Workflow usability and portability

1. Improve profile validation, diagnostics and actionable error messages.
2. Add reproducible offline index export/import with manifest verification.
3. Add compatibility tests for supported Python versions, Linux distributions and shells.
4. Add structured session reports with timestamps, command provenance, exit status and redaction.
5. Improve accessibility and terminal UX without changing command semantics.

### P3 — Extensibility and advanced capabilities

1. Define a versioned source-adapter interface with bounded parsing and deterministic normalization.
2. Support optional signed source bundles for air-gapped environments.
3. Add source-diff review and curated update approval before replacing a trusted offline index.
4. Add extension hooks only after plugin permissions, provenance and execution boundaries are specified.

## Non-linear implementation workflow

Use independent vertical slices rather than a rigid waterfall:

1. Select the smallest unblocked task with high risk reduction or user value.
2. Reproduce the behavior with a deterministic fixture before changing implementation.
3. Implement the complete slice, including error paths and regression tests.
4. Run focused tests, then the full test suite and package/build checks.
5. Update the README or this roadmap only when observed behavior changes.
6. Commit directly to main after validation. Keep each commit narrow and attributable.
7. If a source provider, platform or integration is blocked, continue independent CLI, SQLite, provenance or test work.

## Safety and release gates

- CI must never execute active AD reconnaissance, credential operations or user-supplied commands.
- Tests use synthetic lab domains, fake credentials and mocked subprocesses.
- No secrets, session databases, customer data or generated runtime indexes are committed.
- Any command execution path must be opt-in, previewable, scoped and auditable.
- A release is complete only when index integrity, source provenance, offline behavior and command-safety tests pass.


## Implementation update — 2026-12-13

### SQLite index integrity
- Run SQLite integrity_check against the staged index before replacing the active database, preserving the existing index if validation fails.

This slice is committed to `main`. CI and regression-test status are tracked in the implementation batch report; unresolved higher-priority roadmap items remain open.


## Implementation update — 2026-12-13 (source provenance manifest)

- Each successful index build now records a source manifest in SQLite metadata with the upstream URL, full Git commit revision, Git tree digest, retrieval timestamp, and hashes of discovered LICENSE/COPYING/NOTICE files.
- Non-Git source snapshots use a deterministic SHA-256 content fingerprint instead of the previous path/size/mtime SHA-1 cache fingerprint.
- License status is explicit: available license metadata is hashed and listed; absent files are marked `not-found` rather than inferred.
- Added regression coverage for manifest completeness and digest shape. Fieldguide quality/compatibility CI run 25 passed across Python 3.10–3.13, Windows path/PowerShell checks, and wheel build/install.


## Implementation update — 2026-12-13 (search provenance)

- Added source provenance to JSON search and local web-search results, including source URL, pinned revision, retrieval timestamp, content digest, and recorded license metadata.
- Provenance is read from the index build manifest; legacy or malformed indexes return an explicit null provenance value rather than fabricating source metadata.
- Added regression assertions for CLI JSON and web-search provenance.


## Implementation update — 2026-12-13 (export provenance)

- JSON exports now carry the matching source manifest record on every entry, including source URL, pinned revision, retrieval timestamp, content digest and recorded license metadata.
- Legacy or malformed source manifests retain an explicit null provenance value; export does not fabricate source identity.
- Added CLI regression coverage for exported revision and digest presence. Verified offline import with manifest validation remains open; this change only improves export evidence.


## Implementation update — 2026-12-13 (verified offline index import)

- Export now produces a versioned `adkit-offline-index` envelope containing schema version, export timestamp, complete source manifest and entries. A canonical JSON SHA-256 checksum detects accidental modification or truncation.
- Import validates the checksum, exact supported upstream URLs, unique source-manifest records, revision/digest formats, retrieval timestamps, license metadata, and entry-to-manifest provenance consistency.
- Duplicate JSON keys, malformed types, unsafe manifest license paths, oversized bundles, excessive entry/technique counts and oversized fields are rejected before database creation.
- The importer reconstructs entries, techniques, FTS rows and metadata into a unique staging SQLite file; it runs `PRAGMA integrity_check`, fsyncs the staged database, then atomically replaces the active index. Failed validation/builds leave the existing index untouched.
- Regression coverage includes export checksum/manifest, import round-trip and searchable FTS data, tampered content, a modified source URL with a recomputed checksum, duplicate JSON keys, and preservation of the prior index.
- The checksum is an integrity/corruption check, not a signature or publisher-authentication mechanism. Imported bundles remain untrusted data and imported commands are never executed.


### Offline import portability follow-up
- The importer now fsyncs the staged SQLite database through a read/write file handle, matching Windows flush semantics. Private file-mode application tolerates platforms without `os.fchmod`, relying on inherited Windows ACLs.
- Expanded the Windows CI job to run the in-process command suite, including export/import round-trip and failed-import preservation tests, in addition to CLI smoke tests.


## Release note — adkit 0.6.0

- Added versioned offline index bundles with source-manifest validation, SHA-256 corruption detection and atomic SQLite import.
- Added cross-platform regression coverage for offline export/import, including Windows CI.
- The bundle checksum is not a publisher signature; authenticity still depends on a trusted distribution channel.


## Remaining release phases — 2026-12-14

- **P0 — Bundle authenticity:** add optional Ed25519 signing and independent trusted-public-key verification to the existing offline bundle format. The current SHA-256 checksum detects corruption but does not authenticate the publisher.
- **P1 — Source trust:** pin upstream revisions, retain license/provenance records, and reject unknown or mismatched sources before import.
- **P2 — Operational integrity:** test import rollback, disk-full behavior, filesystem replacement semantics and Windows/macOS portability.
- **P3 — Content safety:** preserve offline-by-default behavior, label imported commands as untrusted reference material, and never execute bundle content during import.


## Implementation update — 2026-12-14 (offline bundle authenticity)

- Added optional Ed25519 signing for exported offline bundles and independent trusted-public-key verification during import. Signing metadata includes an identifier derived from the public key; verification accepts a bounded set of trusted keys for rotation overlap.
- Private key loading rejects symlinks, non-regular/oversized files and POSIX group/other permissions. Signed bundles are rejected without an explicit trusted key; supplying trusted keys rejects unsigned bundles. Existing SHA-256 checksum remains corruption detection, not authentication.
- Added deterministic tests for trusted signer, untrusted signer, tampering, missing trust, duplicate/excessive trusted keys and unsafe private-key paths. Signing is available through the optional `security` extra.


## Cloud experimentation plan — 2026-12-14

A project-specific alternatives matrix and prioritized, non-linear implementation path is maintained in [docs/EXPERIMENTAL_ALTERNATIVES.md](docs/EXPERIMENTAL_ALTERNATIVES.md). The plan separates low-risk local contract work, opt-in cloud prototypes, and production-only validation. No paid AWS resources or external provider accounts were provisioned as part of this planning commit. Local/offline behavior remains the baseline; provider migrations require parity tests and explicit operational approval.


## Cloud experiment implementation — 2026-12-14

- Added an optional S3 transport for signed offline bundles with SHA-256 integrity checks and safe object keys. Bundle signature/trust verification remains local and mandatory; no cloud dependency was added to offline import.


## Implementation update — 2026-12-14 (bounded S3 bundle transport)

- Added configurable bundle-size ceilings (64 MiB default, 512 MiB hard maximum) for uploads and downloads.
- Download reads are bounded to maximum+1 bytes, declared ContentLength is validated, body length is checked, and streaming bodies are closed on success or failure.
- Tightened S3 bucket and prefix validation to reject malformed names and empty/traversal path segments.
- Added regression tests for upload/download size limits, body closure and invalid storage configuration. Signature verification remains a separate mandatory local trust step after retrieval.

## Implementation update — 2026-12-14 (signature encoding strictness)

- Tightened Ed25519 bundle verification to require the canonical Base64 encoding of exactly 64 signature bytes before cryptographic verification. Malformed Base64 and validly encoded values with an invalid signature length are rejected explicitly.
- Added regression tests for malformed encoding and wrong-length signatures. This supplements the existing trusted-key, signer-identity, tampering and key-file permission tests; it does not change trust-key distribution or rotation governance.


## Implementation update — 2026-12-15 (bounded offline signer trust input)

- Offline bundle verification now consumes at most 17 trusted-key path entries before rejecting inputs above the 16-key policy limit. Lazy or unbounded iterables can no longer force unbounded list materialization.
- String/bytes inputs are rejected as malformed path collections rather than being iterated character-by-character.
- Added regression coverage proving a million-entry generator is stopped after the seventeenth item and string inputs fail closed.
- Trusted publisher identity, key distribution, rotation and revocation remain governance requirements; this change only bounds verifier input processing.


## Implementation update — 2026-12-15 (S3 metadata type validation)

- S3 download responses now fail with the adapter's explicit integrity error when the response or user metadata is not a mapping, or when the SHA-256 metadata value is not a string in the expected lowercase hexadecimal format.
- Added regression cases for null/list/string/integer metadata, malformed digest value types, and a non-mapping response.
- This closes an error-path gap where malformed SDK/test responses could escape as incidental AttributeError or TypeError. It does not authenticate S3 metadata: the bundle's Ed25519 verification remains mandatory after retrieval.


## Implementation update — 2026-12-15 (offline import rollback validation)

- Added failure-injection tests for both staged-index creation and the final atomic replacement step.
- Each test starts with an existing index, forces the selected failure, and verifies the prior index bytes remain unchanged and the temporary import database is removed.
- This validates application-level rollback/cleanup for those two failure points. It does not simulate every filesystem's power-loss behavior, guarantee directory-entry durability after sudden power failure, or replace Windows/macOS filesystem qualification.



## Implementation update — 2026-12-15 (offline provenance timestamp validation)

- Offline bundle export timestamps and source-manifest retrieval timestamps now require an explicit UTC offset or timezone. Previously, naive ISO-8601 timestamps were accepted even though the provenance contract represents point-in-time events.
- Added regressions for naive source retrieval timestamps and a signed bundle carrying a naive export timestamp.
- This tightens provenance consistency; it does not independently prove that a publisher's claimed retrieval time is truthful. Signature trust and upstream source verification remain separate controls.

## Implementation update — 2026-12-15 (offline import cleanup failure handling)

- Offline import now preserves the primary staging/replace exception if closing the staging database or removing its temporary file also fails.
- Cleanup failures emit a warning to stderr instead of masking the original failure and its cause.
- Added a regression proving the existing index remains byte-identical, the primary replacement error is retained, and a failed temporary-file removal is reported.
- A cleanup warning means the temporary file may remain for operator cleanup; this does not claim guaranteed removal when the filesystem refuses it.

## Implementation update — 2026-12-15 (offline bundle file identity)

- Offline import now opens the bundle through a file descriptor, rejects non-regular files and symlinks where the platform supports O_NOFOLLOW, and compares the pre-open and opened file identities before reading.
- Size validation is performed against the opened descriptor and the read remains capped at the configured import limit.
- Added regression tests for symlink and directory inputs. Platform-specific filesystem semantics still require CI validation.


## Implementation update — 2026-12-15 (offline bundle JSON complexity bounds)

- Added iterative structural validation before checksum canonicalization and schema traversal, with explicit maximum nesting depth and aggregate JSON-node count.
- The offline bundle reader now converts JSON parser recursion exhaustion into a controlled validation error instead of leaking a raw `RecursionError` through the CLI boundary.
- Added regressions for over-depth structures and parser recursion failures.
- This complements the byte, entry and technique ceilings. The JSON parser still materializes the bounded input bytes before structural validation; this is not a streaming parser or a complete memory quota.


## Validation update — 2026-12-15 (offline JSON node-budget boundary)

- Added a deterministic boundary test for the iterative offline JSON complexity validator.
- The exact configured node budget is accepted; one additional node is rejected with the structural-limit error.
- The test lowers the module limit locally rather than allocating a multi-million-node fixture, exercising the real boundary logic without excessive CI memory use.


## Implementation update — 2026-12-15 (S3 bucket-name validation)

- Tightened S3 bucket configuration validation to reject IPv4-address-shaped names, adjacent periods, period-hyphen adjacency, invalid length, uppercase and invalid edge characters before any client operation.
- Added positive and negative constructor tests for DNS-compatible bucket names.
- This validates local configuration only; AWS-side bucket existence, ownership, policy, region and access controls remain external deployment checks.


## Implementation update — 2026-12-15 (S3 artifact streaming reads)

- S3 artifact downloads now accumulate short body reads in bounded 64 KiB chunks until EOF instead of assuming one `read(max_bytes + 1)` call returns the complete object.
- The reader requests at most the remaining byte budget plus one sentinel byte, aborts immediately when the configured maximum is exceeded, and closes the response body on every exit path.
- Added tests for short-read accumulation, declared-length verification, over-limit streams and body closure.
- The adapter still provides transport digest verification only; Ed25519 signature verification remains the authenticity boundary.


## Validation update — 2026-12-15 (offline signing-key rotation)

- Added a regression for an overlapping trust window: a bundle signed by the replacement Ed25519 key verifies while both retiring and replacement public keys are trusted, then fails when only the retired key remains.
- This validates key-ID selection and trust-set rotation behavior. It does not define an operational key-distribution, revocation, or emergency-compromise procedure; those remain deployment responsibilities.


## Security update — 2026-12-15 (signing-key special-file handling)

- The offline signing-key loader now opens with nonblocking semantics where the platform exposes `O_NONBLOCK`, before checking the opened descriptor with `fstat`.
- This prevents a malicious or accidental FIFO supplied as a signing-key path from hanging the importer before the regular-file check executes.
- Added a POSIX FIFO regression test. This does not replace platform-specific handle-based no-follow qualification on Windows or filesystems with unusual open semantics.


## Documentation update — 2026-12-15 (offline publisher key operations)

- Documented a staged Ed25519 rotation procedure, including authenticated public-key distribution, overlap with both trust keys, publisher cutover, and removal of the retiring key.
- Added emergency compromise guidance: remove the compromised key from all import trust sets and redistribute the updated trust configuration.
- Explicitly documented that the importer has no online revocation or automatic trust-store synchronization; verification is determined by the public keys supplied at import time.
