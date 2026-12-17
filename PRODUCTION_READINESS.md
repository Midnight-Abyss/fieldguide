# Production Readiness Assessment

**Status: NOT TIER 4 QUALIFIED**  
**Assessment scope:** public repository, default branch `main`.

## What is established
- Active session and web execution fail closed without an explicit `--targets` allowlist; `--autonomous` requires a separate `--yes` acknowledgement.
- Commands executed by the session and web run paths pass a reviewed, default-deny executable allowlist before the shell starts: unreviewed binaries, unreviewed Python scripts, `python -c`/`-m`/stdin, path-qualified executables, command substitution, heredocs and unparseable quoting are refused. The allowlist covers the tool families the ladder references; extending it requires review in `adkit.py`. Gate 1's signed source provenance is still open.
- Command scope validation now inspects direct URLs and up to two nested URL-valued query parameters, rejects malformed URL authorities, empty port delimiters and out-of-range ports, and bounds candidate URL and query-field counts to avoid parser exhaustion. Domain matching canonicalizes case, trailing dots and IDNA names to prevent Unicode/punycode and DNS case mismatches. New regression tests cover encoded and direct redirect destinations, malformed authorities/ports and parser bounds. Exact-head CI run `49660607250` passed across Python 3.10–3.13, Windows path/widget smoke tests and wheel build/install, including empty-port URL rejection.
- Non-loopback web listeners require a token. Browser tokens are supplied in a URL fragment, moved into an authorization header and removed from the visible URL; responses include anti-framing, no-sniff and no-referrer headers.
- Query-string tokens are rejected; web API tests verify header-based authentication and rejection of query credentials.
- Risk classification, target-scope checks, command-plan validation and operator prompts are present in the execution workflow.
- Explicit HTTP(S), LDAP(S), FTP and SMB URL hostnames embedded in generated command strings are now checked against the configured target allowlist; session tests verify both rejection of an out-of-scope URL and acceptance of an in-scope subdomain.
- The local web UI renders indexed/upstream/session data through text nodes rather than `innerHTML`, closing a stored-XSS sink.
- Session files are written with restrictive file permissions on POSIX systems.
- Exact-head CI run `49649392798` passed across Python 3.10–3.13, Windows path/widget smoke tests and wheel build/install.
- Assessed source revision: `3af8b7b00a96e9847214e658a8087c1ae85a2080`.

## Remaining Tier 4 gates
1. Treat every command and plugin artifact as untrusted; add signed source provenance and a reviewed command allowlist.
2. Isolate command execution and strengthen autonomous-mode approval so scope, impact class, budget and authorization are independently enforced.
3. Extend scope enforcement to the network boundary: resolve each command destination, ensure every resolved address is within the approved scope, and prevent DNS rebinding/TOCTOU from changing the destination between validation and connection. URL hostname checks do not pin DNS answers or enforce egress at the socket/network layer.
4. Qualify Windows ACL, reparse-point and no-follow behavior for session, artifact and signing-key paths.
5. Complete web API rate limiting, request lifecycle controls and authentication/session rotation; the fragment-based token handling is a mitigation, not a full identity system.
6. Add independent end-to-end red-team validation, secret-redaction verification, dependency/SBOM controls and operator incident runbooks.

## Release boundary
This is a high-impact Active Directory assessment toolkit. Shell execution remains an intentional capability and must only be used within written authorization and the explicitly configured scope. Passing unit tests does not establish safety for every external command or plugin.
