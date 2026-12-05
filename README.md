<div align="center">
  <img src="docs/readme/logo.png" width="128" alt="RSIA logo"><br>
  <h1>RSIA</h1>
  <p><strong>A local-first coding agent and personal assistant in one Rust binary.</strong></p>
  <p>
    <strong>English</strong> |
    <a href="docs/readme/README.zh-CN.md">简体中文</a>
  </p>
  <p>
    <a href="https://github.com/jasen215/rsia/actions/workflows/ci.yml"><img src="https://github.com/jasen215/rsia/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
    <a href="https://github.com/jasen215/rsia/releases"><img src="https://img.shields.io/github/v/release/jasen215/rsia" alt="Release"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
    <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-blue" alt="Platform">
    <img src="https://img.shields.io/badge/rust-1.93%20%C2%B7%20edition%202024-orange?logo=rust" alt="Rust 1.93, edition 2024">
  </p>
</div>

## Status

> [!NOTE]
> RSIA is pre-1.0. The wire protocol is v1 and may change before 1.0.
> It is built for a single user on one machine: the daemon listens on a Unix
> socket, and there is no multi-tenant isolation. Published builds cover macOS
> and Linux; Windows has a compile gate but no published build.

RSIA runs on your machine and keeps its state there. One daemon owns sessions, the
event log, and credentials; clients attach over a Unix socket. The kernel is meant
to stay small, and the binary is meant to start fast and keep a low memory
footprint: agents change configuration, memory, and artifacts, never the kernel
itself.

<p align="center">
  <img src="docs/readme/screenshot-tui.png" width="80%" alt="RSIA TUI running a turn">
</p>

## What you get

- **One binary.** `rsia` is the CLI, the TUI, and the daemon entry point. The daemon
  runs as a user service and clients reach it over a Unix socket.
- **Replayable sessions.** An append-only JSONL event log plus a SQLite index; any
  client can replay a session from its first event, and a reconnect resumes at
  `last_seq`. Several clients can attach to the same session.
- **Bring your own model.** Multiple providers, OAuth, a Keychain or encrypted
  credential store, candidate-based routing, and a separate path for quota 429s.
- **Boundaries before the tool runs.** Capability, approval, and timeout checks;
  a workspace write lease; sandbox backend probing; and an egress policy.
- **Extend without forking.** MCP over stdio, Streamable HTTP, and OAuth, with a
  circuit breaker; skills from three roots; subagents; cron jobs.
- **Where you already are.** Feishu and Telegram channels with approval cards; a TUI
  with Markdown, attachments, `/model`, and `/effort`.
- **Long sessions stay usable.** Compaction, budget warnings, in-turn steering,
  output-cap continuation, and `MEMORY.md`.

## Quick start

**Requirements:** macOS or Linux; no Node.js, Python, or other runtime is needed;
the install directory must be on your `PATH`.

One path: install → init → ask → replay.

One line installs the latest release for your platform into
`${RSIA_INSTALL_DIR:-${PREFIX:-$HOME/.local}/bin}`:

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | sh
```

Pin a version, or install a prerelease, by setting `RSIA_VERSION`:

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | RSIA_VERSION=<version> sh
```

Or download a package manually and run the packaged installer (the four suffixes are
`macos-arm64`, `macos-amd64`, `linux-amd64`, `linux-arm64`):

```bash
tar xzf rsia-<version>-<platform>-<arch>.tar.gz
cd rsia-<version>-<platform>-<arch>
./install.sh        # installs rsia into ${PREFIX:-$HOME/.local}/bin
```

The install directory must be on your `PATH`; when it is not, `install.sh` prints
the exact line to add. Rerun the same command to upgrade; set `RSIA_VERSION` to an
earlier published tag to roll back. If the daemon is running, stop it with
`rsia daemon stop` so the next command uses the new binary. To uninstall, run
`rsia service uninstall`, then delete `$RSIA_INSTALL_DIR/rsia` (default
`$HOME/.local/bin/rsia`).

```bash
rsia service install   # writes and starts the user service unit
rsia init              # prompts for provider, model, key, and workspace; writes the config
rsia ask "hello"       # one turn, prints the reply
rsia session list      # find the session id of that turn
rsia session attach <id>   # replay the transcript from the first event
```

Diagnose with `rsia doctor`; every failure names a copyable command. Runtime errors carry
`data.code`, `data.message`, `data.class`, and `data.retryable`; the catalog is in
`crates/rsia-protocol/src/catalog.rs`. The security model is in `SECURITY.md`.

## Security

Every tool call passes capability, approval, and timeout checks before it runs.
Approvals are scoped to an operation and a target, and can be remembered for the
session. A workspace write lease keeps two sessions from writing the same checkout.
The sandbox probes its backend and reports what it enforces, and network egress is
policy-driven. An approval requested from a channel can be approved or denied in that
channel.

The trust model and its limits are in [SECURITY.md](SECURITY.md) and the
[security guide](https://jasen215.github.io/rsia/guide/security-model).

## Documentation

- [What is RSIA](https://jasen215.github.io/rsia/getting-started/what-is-rsia)
- [Installation](https://jasen215.github.io/rsia/getting-started/installation)
- [Quick start](https://jasen215.github.io/rsia/getting-started/quick-start)
- [Architecture](https://jasen215.github.io/rsia/guide/architecture)
- [Security model](https://jasen215.github.io/rsia/guide/security-model)
- [Ecosystem landscape](https://jasen215.github.io/rsia/ecosystem/agents/general-agent-frameworks)

## Layout

| Path | Role |
|---|---|
| `crates/rsia-protocol` | wire protocol, identifiers, events, error codes |
| `crates/rsia-client` | client SDK |
| `crates/rsia-core` | kernel: sessions, turns, loop, context, permissions |
| `crates/rsia-storage` | event log, SQLite index, blobs, snapshots |
| `crates/rsia-extension` | tools, MCP, WASM, skills |
| `crates/rsia-testkit` | in-memory transport, scripted provider, temp dirs (dev-dependency only) |
| `services/rsia-daemon` | daemon library; dev debug bin (not in releases) |
| `clients/rsia-cli` | CLI source; builds the `rsia` binary |
| `xtask/` | repository task runner, not in `default-members` |

## Development

`just ci` runs the CI checks that run locally: format, lint, test, boundary,
audit, and installer. Build and test only the packages you touched. Changes start on a branch
in a worktree, never on `main`.

| Command | Does |
|---|---|
| `just ci` | format, lint, test, boundary, audit, installer |
| `cargo xtask --help` | task runner usage |
| `cargo bound` | dependency boundary check |
| `cargo test-all` | tests of every member |

## License

MIT. See [LICENSE](LICENSE).
