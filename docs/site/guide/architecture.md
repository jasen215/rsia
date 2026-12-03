---
title: Architecture
description: "How rsia is put together: client and daemon processes, crate layering, the per-root data store, the lifecycle of one Turn, and the immutable kernel boundary."
---

# Architecture

rsia is a local-first agent runtime. A small client talks to one supervised daemon, the daemon owns all durable state, and the kernel that schedules work is separate from the tools and model adapters it calls. This page describes the static shape: which processes exist, how the crates stack, where data lives, what happens during one Turn, and what an agent is allowed to change.

## Process topology

```text
rsia (CLI, TUI, chat)
  |
  |  JSON-RPC over a Unix domain socket
  |  one JSON object per line, socket mode 0600
  v
rsia-daemon
  |
  +-- SQLite (WAL)        session index, rebuildable
  +-- JSONL event log     append-only, one file set per session, fsynced
  +-- blob store          content-addressed, sharded by hash prefix
  |
  +-- provider adapter    HTTPS, credentials from the system keychain
  +-- MCP servers         subprocesses over stdio
  +-- shell processes     argument vector, OS sandbox, own process group
  `-- channel workers     inbound messages, pairing and allowlists
```

The daemon is the only writer. Clients hold a connection, not a database handle. By default the daemon listens only on a Unix domain socket in its data root; it does not open a TCP port. Remote access is not part of the default deployment.

One daemon runs per data root. A file lock in the root makes a second instance fail immediately with exit code 6 and the PID of the current holder. Persistence is delegated to the platform service manager (launchd on macOS, systemd on Linux), so there is no hand-rolled daemonizing.

## Crate layering

| Crate | Responsibility | Depends on |
|---|---|---|
| `rsia-protocol` | Wire envelope, methods, notifications, identifiers, events, error codes | nothing |
| `rsia-client` | Client SDK and transport for the socket | protocol |
| `rsia-extension` | Seam traits plus tools, MCP host, WASM and skills | protocol |
| `rsia-core` | Kernel: sessions, turns, loop, context pipeline, permissions, budget | protocol, extension |
| `rsia-storage` | Event log, SQLite index, blobs, snapshots | core, protocol |
| `rsia-provider` | OpenAI-compatible provider adapter and stream decoding | extension, core, protocol |
| `rsia-testkit` | In-memory transport, scripted provider, temporary roots | all crates, dev-dependency only |
| `rsia-daemon` | The daemon library and its service entry point | all backend crates |
| `rsia-cli` | The `rsia` binary: argument parsing and terminal surfaces | client, protocol, daemon (daemon subcommands only) |

Dependencies point one way. The protocol crate is pure types and depends on nothing; the extension seam is called by the kernel, never the reverse; storage implements traits the kernel declares; the provider crate is the only module that speaks to a model endpoint; and the daemon wires everything together. A workspace boundary check fails the build when a crate depends on something its row does not allow, when a workspace member is unclassified, or when the testkit appears as a normal dependency.

Clients do not embed the kernel. The CLI links the daemon crate only so that `rsia daemon run` and `rsia daemon gc` can execute in-process; kernel and storage code enter through that library path, not through a client-side copy. The TUI renders events and sends input. It never opens the database or runs its own inference loop.

## The data root

All durable state lives under one data root, selected by `--root` or the platform default. It contains the socket, the lock file, the event log, the SQLite index, blobs, snapshots, configuration, and credentials references.

- The event log is the source of truth: each session appends JSONL segments, and a write is acknowledged only after it is flushed.
- The SQLite index accelerates listing and lookup. It can always be rebuilt from the event log and is never the authority.
- Blobs are addressed by content hash and stored under a prefix of that hash.
- Snapshots are manifests plus content-addressed references; rolling back switches a pointer rather than rewriting history.
- Credentials are not stored here. Provider secrets live in the system keychain, and the root holds only references to them.

`rsia init` writes the configuration and registers a workspace. `rsia config apply` publishes changes to the daemon as a new generation, so saved and applied configuration are distinct states that can be inspected.

## One Turn, end to end

1. The client sends `turn.start` over the socket. The gateway validates the session attachment and the workspace binding, then the kernel appends a `turn.start` event.
2. The context pipeline builds segments in a fixed order from system instructions, workspace files, memory, and recent conversation. Each segment fits a token budget, truncation is deterministic, and the result is snapshotted as the context for this Turn.
3. The loop calls the provider and streams the response. Text deltas are appended as `message` events as they arrive, so an interrupted Turn still has a complete prefix on disk.
4. If the model asks for a tool, the call enters the tool wrapper: schema validation, capability check, approval, sandboxed execution, output truncation, secret redaction, audit record, and a signed receipt. The result returns to the loop as a tool message.
5. The loop continues until the model stops, a budget is exhausted, or the Turn is cancelled. The kernel appends a `turn.end` event, updates the index, and the client receives the full sequence by `seq`.

A client that disconnects mid-Turn can reconnect and resume from its last sequence number. The daemon keeps working; the Turn is not tied to the connection that started it.

## The immutable kernel boundary

Agents can change configuration, memory, and artifacts. They cannot change the kernel. Every change an agent makes to its own behavior goes through a controlled path: write a candidate, evaluate it against a recorded baseline, and roll back if the result is worse or fails validation.

The following are outside an agent's reach at runtime:

- kernel source and the running binary;
- permission rules, sandbox configuration, and resource limits;
- evaluator definitions and their thresholds;
- channel authorization and promotion rules;
- log redaction and retention policy;
- the audit trail and the rollback mechanism;
- key storage and any cross-agent grant.

This boundary is what makes self-modification safe to attempt: the mechanism that decides whether a change is acceptable is not itself part of the change.

## Related pages

- [Security model](/guide/security-model)
- [Sessions and turns](/guide/sessions-and-turns)
- [Tools and MCP](/guide/tools-and-mcp)
