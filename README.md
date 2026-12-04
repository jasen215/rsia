# rsia

A local-first, protocol-first agent runtime. The kernel stays small and immutable;
agents may change only configuration, memory, and artifacts, always through
snapshot, evaluation, and rollback.

Website and documentation: <https://jasen215.github.io/rsia/>

## Quick start

One path: install → init → ask → replay.

One line installs the latest release for your platform into
`${RSIA_INSTALL_DIR:-${PREFIX:-$HOME/.local}/bin}`:

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | sh
```

Pin a version, or install a prerelease, by setting `RSIA_VERSION`:

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | RSIA_VERSION=v0.1.0 sh
```

Or download a package manually and run the packaged installer (the four suffixes are
`macos-arm64`, `macos-amd64`, `linux-amd64`, `linux-arm64`):

```bash
tar xzf rsia-0.1.0-<platform>-<arch>.tar.gz
cd rsia-0.1.0-<platform>-<arch>
./install.sh        # installs rsia into ${PREFIX:-$HOME/.local}/bin
```

The install directory must be on your `PATH`; `install.sh` prints the line to add if it is not.
Rerun the same command to upgrade; pin an older tag with `RSIA_VERSION` to roll back.
To uninstall, delete `$RSIA_INSTALL_DIR/rsia` (default `$HOME/.local/bin/rsia`).

```bash
rsia service install   # writes and starts the user service unit (the only daemon path)
rsia init              # prompts for provider, model, key, and workspace; writes the config
rsia ask "hello"       # one turn, prints the reply
rsia session list      # find the session id of that turn
rsia session attach <id>   # replay the transcript from the first event
```

Diagnose with `rsia doctor`; every failure names a copyable command. Runtime errors carry
`data.code`, `data.message`, `data.class`, and `data.retryable`; the catalog is in
`crates/rsia-protocol/src/catalog.rs`. The security model is in `SECURITY.md`.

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

## Commands

| Command | Does |
|---|---|
| `cargo check --workspace --all-targets` | type-check every member |
| `cargo fmt-all` | format every member |
| `cargo lint` | clippy over default members, warnings denied |
| `cargo test-all` | run tests of every member |
| `cargo xtask --help` | task runner usage |
| `cargo bound` | dependency boundary check (feature 11) |

`fmt` and `test` are deliberately not offered as aliases; see `.cargo/config.toml`.

## License

MIT. See [LICENSE](LICENSE).
