# Production Readiness Assessment

**Status: NOT TIER 4 QUALIFIED**  
**Assessment scope:** public repository, default branch `main`.

## What is established
- Active session and web execution fail closed without an explicit `--targets` allowlist; `--autonomous` requires a separate `--yes` acknowledgement.
- Non-loopback web listeners require a token. Browser tokens are supplied in a URL fragment, moved into an authorization header and removed from the visible URL; responses include anti-framing, no-sniff and no-referrer headers.
- Query-string tokens are rejected; web API tests verify header-based authentication and rejection of query credentials.
- Risk classification, target-scope checks, command-plan validation and operator prompts are present in the execution workflow.
- The local web UI renders indexed/upstream/session data through text nodes rather than `innerHTML`, closing a stored-XSS sink.
- Session files are written with restrictive file permissions on POSIX systems.
- Assessed source revision: `047fc2b5eb19d27b1d7a09296149b6e7c0fa0304`.

## Remaining Tier 4 gates
1. Treat every command and plugin artifact as untrusted; add signed source provenance and a reviewed command allowlist.
2. Isolate command execution and strengthen autonomous-mode approval so scope, impact class, budget and authorization are independently enforced.
3. Extend scope enforcement to the network boundary: resolve each command destination, ensure every resolved address is within the approved scope, and prevent DNS rebinding/TOCTOU from changing the destination between validation and connection. The current scope check validates supplied domain/DC/host values and IP literals found in commands; it does not itself pin DNS answers or enforce egress at the socket/network layer.
4. Qualify Windows ACL, reparse-point and no-follow behavior for session, artifact and signing-key paths.
5. Complete web API rate limiting, request lifecycle controls and authentication/session rotation; the fragment-based token handling is a mitigation, not a full identity system.
6. Add independent end-to-end red-team validation, secret-redaction verification, dependency/SBOM controls and operator incident runbooks.

## Release boundary
This is a high-impact Active Directory assessment toolkit. Shell execution remains an intentional capability and must only be used within written authorization and the explicitly configured scope. Passing unit tests does not establish safety for every external command or plugin.
