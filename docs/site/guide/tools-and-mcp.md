---
title: Tools and MCP
description: The built-in tool families rsia gives the model, how workspace roots and permission rules constrain them, and how to connect MCP servers.
---

# Tools and MCP

The model does not act by itself. It asks for tools, and rsia decides whether each call is
allowed, runs it, and returns a structured result. This page covers the built-in tool
families, the roots and rules that bound them, and how to connect external tools through the
Model Context Protocol.

## Built-in tool families

rsia ships a small set of built-in tools, grouped by what they do:

- **Filesystem read** covers reading and listing files inside the workspace.
- **Filesystem write** covers creating and editing files, with checks that the model has read
  what it is about to change.
- **Shell execution** runs a command and captures bounded output.
- **Search** finds files, text, and tools without reading everything.
- **Todo** maintains the per-session task list the model uses to track multi-step work.
- **Task delegation** lets one agent hand a bounded piece of work to another and collect the
  result.
- **Memory** reads and writes durable notes that persist across sessions.
- **Skills** loads reusable instructions and assets by name, on demand.

Tool calls and their results are part of the session event log like any other step. A tool
failure is returned to the model as a structured error, so the model can adjust and continue.
The turn is not aborted just because one tool call failed.

## Workspace roots and modes

Every workspace is a set of roots. Each root is either read-only or read-write:

```bash
rsia workspace add <path> --mode ro
rsia workspace add <path> --mode rw
```

A read-only root can be read and searched but never written. A read-write root is the only
place file writes may land. Roots are normalized when they are registered, and a path that
escapes a root through `..` or a symlink is rejected rather than followed.

For a single turn you can add a temporary root without changing the workspace:

```bash
rsia ask --add-dir <path> "summarize the files here"
rsia ask --add-dir <path>:rw "apply the fixes"
```

A turn-scoped root is read-only unless it carries the `:rw` suffix. It applies to that turn
only and is not registered for later sessions.

## Permissions and approvals

Before a tool runs, rsia checks three things: whether the current preset grants the required
capability, whether the path is inside an allowed root with a compatible mode, and whether the
call needs approval. Approval policy can be `ask`, `deny`, or `allow` for a run, and a
persistent rule can answer the same question in advance.

Persistent rules have a scope, project or user, and an effect: allow, ask, or deny. Inspect
them, add one, and revoke one:

```bash
rsia permissions list
rsia permissions list --scope project
rsia permissions add -- cargo test
rsia permissions add --effect deny -- rm -rf
rsia permissions add --allow-path /srv --write
rsia permissions add --effect ask -- ssh <host>
rsia permissions revoke last
rsia permissions revoke --all --scope user
```

A command rule is written after a literal `--` so the words belong to the rule and are not
parsed as flags. `--allow-path` creates a path rule; add `--write` when the rule should cover
writes to that path. Effects are explicit: an `allow` rule skips the prompt, an `ask` rule
always prompts, and a `deny` rule blocks the call.

`--session <id>` inspects or revokes grants made for one session. Approval decisions that are
remembered for a session do not silently become project-wide rules.

Rules answer the approval question. They do not widen a capability the preset does not grant,
and they do not make a path writable when its root is read-only.

None of this applies to MCP tool calls: a configured server's tools never prompt, so an `ask`
rule added for one has no effect. A `deny` rule on the same tool still blocks it.

## What the sandbox covers

Only shell execution runs under the operating system sandbox. The sandbox constrains the
command's filesystem view and its write targets according to root modes.

Other built-in tools are not sandboxed processes. They run in the daemon and are constrained
by capability checks, root containment, and path rules. Read tools cannot leave the allowed
roots; write tools cannot write to a read-only root. Do not read this page as a claim that
every tool executes inside an OS sandbox. It does not.

MCP servers are separate processes or remote endpoints and carry their own trust
considerations, described below.

## MCP servers

The Model Context Protocol lets rsia expose tools implemented by another program. Servers are
declared in `config.toml` under `[mcp.servers.<name>]`:

```toml
[mcp.servers.github]
command = ["npx", "-y", "@modelcontextprotocol/server-github"]
```

A remote server uses a URL instead of a child process:

```toml
[mcp.servers.remote]
transport = "http"
url = "https://mcp.example.com/mcp"
bearer_token = "keychain:remote"
```

Each server can be enabled or disabled, can expose only an allowlist of tools, and can hide a
denylist. A server that speaks HTTP can carry its own transport settings. Up to eight servers
can be declared.

MCP configuration is cold: changing it requires a daemon restart before the new set of
servers is used. A live configuration apply reports that a restart is required instead of
pretending the change took effect.

MCP child processes are bounded. Each server has a call timeout and an output ceiling; output
beyond the ceiling is truncated and marked, not buffered without limit. When a turn is
cancelled, the child process group is asked to stop and is killed shortly after if it does not
exit. A server that fails to start or times out affects its own tool calls; the rest of the
turn continues.

A server you declare in `config.toml` and that passes configuration validation is trusted:
rsia does not ask for approval when it starts the server, lists its tools, or calls one. That
holds under every approval policy, including `ask` and `always`. Writing the entry was the
approval. What still applies is everything that constrains the call: an explicit `deny` rule
blocks the tool, the session must hold the `mcp.connect` capability, an HTTP server must also
hold `net.egress`, and the network, sandbox, argument, timeout, cancellation, and circuit
breaker limits are unchanged. None of those turn into a prompt — they refuse or they fail.

## MCP credentials

OAuth and static bearer tokens are managed separately:

```bash
rsia mcp login github
rsia mcp login github --manual
rsia mcp set-key github --from-env MCP_TOKEN
rsia mcp clear-key github
rsia mcp logout github
```

`mcp login` starts an OAuth flow and waits for authorization; `--manual` lets you paste the
callback URL when no browser can be opened. `mcp set-key` writes or rotates the server's
static bearer token and reads the value from an environment variable or a masked prompt.
`mcp clear-key` deletes the stored token idempotently. `mcp logout` forgets the stored OAuth
session while keeping a static token in place.

The static token must correspond to a `bearer_token` reference already declared for that
server. Credential commands do not edit the server definition, so the reference and the
stored value cannot drift apart silently.

## Failure behavior

Tool failures are data, not crashes. A denied call, a timeout, a non-zero exit, or a malformed
response is returned to the model as a tool result with an error flag. The model can retry,
choose another tool, or explain the failure. The turn ends normally unless the budget is
exhausted or you cancel it.

Large outputs are truncated at a configured byte limit and labeled as truncated, so a noisy
command cannot exhaust the context window. The full output is not silently injected later.
