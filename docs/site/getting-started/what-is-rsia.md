---
title: What is rsia
description: rsia is a local-first, protocol-first agent runtime with a small immutable kernel and replayable sessions. Learn what it does and what it deliberately leaves out.
---

# What is rsia

rsia is an agent runtime that runs on your own machine. You install one executable, start a local service, and work with agents through the CLI or the terminal UI. Sessions, configuration, memory, and artifacts live in a data directory under your control, not behind a hosted account.

The design rests on four ideas, and each one constrains the others.

## Local-first data

All state belongs to your machine: the event log of every session, the SQLite index used for listing and search, blobs, and snapshots. The daemon runs locally and the CLI talks to it over the protocol.

There is no cloud account to create and no hosted service to reach. The only network traffic rsia makes is what you configure: model provider endpoints and any MCP servers you add. When you stop the service, nothing about your sessions depends on a remote system being available.

## Protocol-first boundary

Every client speaks the same wire protocol to the daemon. The CLI, the terminal UI, and the client SDK are peers across that boundary instead of special cases inside the kernel.

This keeps the client surface replaceable. A new interface can be built against the protocol without changing how sessions, permissions, or storage work, and the daemon remains the single owner of that state.

## A small, immutable kernel

The kernel handles sessions, turns, the loop, context assembly, and permissions. It is deliberately small, and it does not rewrite itself to gain capabilities.

What an agent may change is narrower: configuration, memory, and artifacts. Those changes go through snapshot, evaluation, and rollback, so a change that makes things worse has a path back to the state before it. The kernel is the stable part; the mutable parts are explicit and reversible.

## Replayable sessions

Every session is an append-only event log. Turns, tool calls, approvals, and results are recorded in order as they happen. The readable transcript is a projection of those events.

Because the log is the source of truth, a session can be replayed from its first event with `rsia session attach`. Inspecting what happened does not depend on a separate summary written after the fact.

## Non-goals

rsia v1 deliberately does not do these things:

- **No cloud account.** There is no rsia account or sign-in, no sync service, and no remote workspace.
- **No hosted service.** You run the daemon yourself, on your own machine.
- **No Windows runtime package in v1.** Windows has a compile gate in CI only. Released packages cover macOS and Linux.
- **No IDE extension or plugin marketplace.** Tools and MCP servers are configured directly, not installed from a store.

Sandbox coverage in v1 is limited to shell execution, not every tool. The runtime does not claim that all tool calls run inside an operating system sandbox.

## Where to go next

- [Installation](/getting-started/installation) explains the four packages and how to install one.
- [Quick start](/getting-started/quick-start) takes you from a fresh install to a replayed session.
