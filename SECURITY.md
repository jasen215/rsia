# Security Policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's Security Advisories
("Report a vulnerability" on this repository's Security tab). Do not open a
public issue for a security report.

Include: what is affected (component, version, platform), how to reproduce it,
and the impact you assess. Do not include real credentials, keychain values, or
session data; a minimal synthetic reproduction is enough.

The flow is: private report, confirmation of receipt, fix, release, then public
disclosure. Coordinated disclosure after the fix ships is the default.

## Security model

rsia is a local-first, single-user agent runtime. Untrusted model output runs
inside a sandbox whose coverage is shell-only, the daemon is the single
supervised process per data root, and provider credentials live in the system
keychain rather than in config or logs. The kernel is immutable to agents;
they may change only configuration, memory, and artifacts. Snapshot, evaluation,
and rollback are design targets, not yet enforced.
