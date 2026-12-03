---
title: Security model
description: The trust boundaries, capability model, six ordered checks, approval and permission presets, write-before-read, shell policy, sandbox backends, credential storage, and emergency stop in rsia.
---

# Security model

Model output, tool output, channel messages, and plugins are all treated as untrusted input. Safety is enforced by the runtime, not by instructions in a prompt. This page describes the boundaries the daemon applies to every Turn and every tool call.

## Trust layers

| Boundary | Mechanism | Failure |
|---|---|---|
| Process | Client, daemon, and external processes are separate; the socket is mode 0600 | Connection refused |
| Identity | Client identity and token hash bound to an agent | `Unauthorized` |
| Capability | Grant plus capability plus resource pattern | `Forbidden` |
| Workspace | Normalized roots, each `read_only` or `read_write`, explicit grants, write lease | `WorkspaceBusy` / `Forbidden` |
| File write | Read-before-write with content hash comparison | `FileNotRead` / `StaleRead` |
| Command | Argument vector first, allow and forbid lists, path checks | `CommandBlocked` |
| Execution | OS sandbox detection and enforcement report | `SandboxUnavailable` |
| Approval | Permission preset, per-tool `always_ask`, timeout denies | `ApprovalDenied` |
| Result | Truncation, secret redaction, signed receipt, audit | Redacted or `BlockedByPolicy` |
| Stop | Persisted emergency stop | `EstopActive` |

A model response, a file it reads, a web page a tool fetches, a chat message from a paired channel, and a plugin manifest all cross into the kernel the same way: as untrusted data that must pass the checks below before it can affect the system.

## Capabilities

The runtime reasons about explicit capabilities rather than roles:

- `fs.read`: read workspace roots, with symlink escapes rejected.
- `fs.write`: write only `read_write` roots and the Turn's private temporary directory.
- `tool.invoke`: call a registered and visible tool.
- `config.write`: change configuration only through a transaction.
- `memory.write`: write only in this agent's namespace.
- `net.egress`, `mcp.connect`, `code.execute`, `agent.peer`: denied by default and granted explicitly.

Configuration, evaluator, and key directories are never writable by a tool, regardless of which workspace is active.

## Six checks, fixed order

Checks run in a fixed order and short-circuit. A rejection at one layer means later layers do not run, and every rejection is audited with the layer, policy, rule ID, and an input digest.

| Layer | Where | Checks |
|---|---|---|
| 1 Channel access | Inbound message | Pairing, allowlist, signature, deduplication |
| 2 Identity and binding | Gateway and session | Client identity, attachment, agent and workspace binding |
| 3 Autonomy and approval | Before the tool wrapper | Preset, `always_ask`, approval routing, timeout |
| 4 Workspace and capability | Tool wrapper | Capability, roots, normalization, read-before-write |
| 5 Command and sandbox | Before execution | Shell policy, sandbox backend, environment allowlist |
| 6 Result and evidence | After execution | Truncation, leak detection, receipt, audit |

The layer number names responsibility, not the order of user-visible prompts. Pure denials in layers 4 and 5 are evaluated before an approval prompt is shown, so a call that is already forbidden or outside the workspace is refused without asking the user.

## Approval and permission presets

A preset pairs a sandbox mode with an approval policy:

| Preset | Sandbox mode | Approval |
|---|---|---|
| `read-only` | ReadOnly | Ask |
| `workspace-write` | WorkspaceWrite | Ask |
| `danger-full-access` | DangerFullAccess | Never |

A tool marked `always_ask` outranks a `Never` policy; a preset cannot silently bypass a per-tool requirement. Approval requests expire, and an expired request is a denial. Persistent decisions are managed with `rsia permissions list`, `rsia permissions add`, and `rsia permissions revoke`.

## Write-before-read

Before writing a file, the kernel checks that this session has read it and that the content still matches what was read. The read record holds the canonical path, the content hash, the time, and the ranges that were read.

| Situation | Result |
|---|---|
| Target does not exist | Creation allowed if the parent is inside a root |
| Exists and not read by this session | `FileNotRead` |
| Read but the hash changed | `StaleRead` |
| Read, hash matches, target is in a `read_write` root | Write allowed |
| Delete or rename | Requires a prior read or stat, plus confirmation |

Only one session may write a given workspace at a time. A write lease defaults to 30 minutes and renews while active; a conflicting session gets `WorkspaceBusy` with the holder named. After a write, other sessions that read the file receive `file.changed` and their read records are invalidated.

## Shell policy

Shell execution is governed by a command policy rather than a free-form string:

- `argv` and `command` are mutually exclusive. When `argv` is provided, it is executed directly without a shell.
- A shell is used only when shell operators are explicitly allowed and the call is approved.
- When an allowlist is non-empty, only matching command basenames run automatically; otherwise unknown commands follow the configured approval requirement.
- The forbid list always wins over the allowlist and over approval.
- Every path argument and the working directory must stay inside the workspace roots after normalization; the most specific forbidden path rule wins.
- Privilege escalation and host control commands are denied by default: `sudo`, `doas`, `su`, `chroot`, `unshare`, `nsenter`, `mount`, `umount`, `systemctl`, `launchctl`, `docker`, `podman`, and `kubectl`.
- Destructive patterns are denied by default, including recursive deletion of the filesystem root, fork bombs, and piping downloaded or decoded content into a shell.
- Only allowlisted environment variables are passed through; provider keys, channel tokens, and bootstrap variables are never inherited.
- The shell binary must be an absolute path or a bare name on `PATH`, not a relative path.
- Timeouts, output caps, process-group termination, and auditing match every other tool.

## OS sandbox backends

| Platform | Backend selection |
|---|---|
| Linux | bubblewrap, then none |
| macOS | Seatbelt (`sandbox-exec`), then none |

::: warning v1 coverage is shell-only
In v1 the OS sandbox wraps shell execution only. Not every tool runs inside the sandbox. File tools enforce the workspace rules described above in the kernel, but they are not additionally confined by bubblewrap or Seatbelt. Read this page with that boundary in mind: the sandbox is one layer, not a blanket around every action.
:::

Within a shell sandbox, roots are mounted according to their mode: a `read_only` root is mounted read-only, a `read_write` root is mounted writable, and nothing outside the roots is mounted. Each execution gets a private temporary directory exported as `TMPDIR`, with `HOME` and the XDG variables pointed into it; the host temporary directory is not a writable root. Configuration, key, evaluator, and event-log directories are never in the writable set.

Network egress is denied by default. Enabling egress is an explicit configuration decision, and when enabled the sandbox no longer carries the network boundary; the host firewall, proxy, or enterprise policy does. A restricted proxy mode narrows the sandbox to a single local proxy endpoint rather than granting general egress.

If no sandbox backend is available, tools that require full isolation fail closed with `SandboxUnavailable`. Relaxing that requirement is possible only under `danger-full-access` and produces a high-risk audit record.

## Credentials and leakage

Provider credentials live in the system keychain, not in the configuration file, the event log, or the audit trail. The data root stores references only. Login flows such as `rsia provider login` and `rsia mcp login` write tokens to the keychain as well.

Tool output and streamed model output pass through leak detection before they are persisted or displayed. Deterministic patterns cover API key prefixes, private key blocks, JWTs, bearer tokens, connection strings, cloud credentials, and `password=` style assignments; a high-entropy heuristic catches unlabelled secrets. Streaming output holds back a short window so a match can be trimmed before sending. The default action is to redact, replacing the secret with a typed marker; the matched text itself is never written to logs, events, or audit, only its kind, location, and a hash prefix.

## Emergency stop

The emergency stop can target the whole runtime, one session, or one agent. Engaging it cancels active Turns and tool calls immediately: child process groups receive `SIGTERM`, then `SIGKILL` after two seconds. The stop is persisted and survives a restart. New calls return `EstopActive`. Resuming is explicit through `security.resume`, and when a one-time code is configured it is required. A stop never deletes events, files, or memory.

## Reporting a vulnerability

Report security issues privately through GitHub Security Advisories: use the "Report a vulnerability" button on the repository's Security tab at <https://github.com/jasen215/rsia/security>. Do not open a public issue for a security report.

Include what is affected (component, version, platform), how to reproduce it, and the impact you assess. Do not include real credentials, keychain values, or session data; a minimal synthetic reproduction is enough. The flow is private report, confirmation of receipt, fix, release, then public disclosure. Coordinated disclosure after the fix ships is the default.

## Related pages

- [Architecture](/guide/architecture)
- [Tools and MCP](/guide/tools-and-mcp)
- [CLI reference](/reference/cli)
