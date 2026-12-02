# `rsia doctor` checklist

`rsia doctor` runs every check in a fixed order and prints one
`<status> <name> <detail>` line per check. The status is one of:

- `ok` — the check passed.
- `warn` — usable, but something needs attention; never changes the exit code.
- `fail` — the check failed; the command exits 1.
- `unavailable` — a source this install cannot serve (the daemon is not
  reachable, or a Linux-only check on macOS); never fails the command.

Exit codes: any `fail` → 1; otherwise `socket` reporting `unavailable` → 3;
otherwise 0. Every failure names a copyable command (spec 74 §4).

| Check | What it reads | Statuses | Failure hint |
|---|---|---|---|
| `data_dir` | whether `<root>` exists and accepts a probe write | ok / fail | `<root> is not writable; repair with: chmod u+rwx <root>` |
| `config` | `<root>/config.toml`: existence, readability, parseability | ok / warn / fail | field path plus `run rsia config validate for the offending field` |
| `keychain` | every declared consumer's state from `credential.status` | ok / warn / unavailable | `store the missing secret with: rsia provider login` |
| `secrets` | the managed store's own entries from the same view | ok / warn / unavailable | the daemon's error wording |
| `disk` | free space on `<root>`'s volume (Unix; fails below 256 MiB) | ok / fail / unavailable | `<MiB> MiB free on <root>; free space on this volume — rsia needs room for the event log and SQLite index` |
| `userns` | whether the kernel allows unprivileged user namespaces (Linux only) | ok / warn / unavailable | proxy sandbox cannot build its network namespace |
| `socket` | `daemon.health` over the root's socket | ok / fail / unavailable | `start it with rsia daemon start (or rsia init to install the service)` |
| `agents` | config, the workspace list, and `agent.get` cross-references | ok / warn / unavailable | names each dangling or mismatched reference |
| `workspace_memory_over_budget` | the memory scan in `daemon.health` | ok / warn / unavailable | `compress or remove entries` |
| `sandbox` | the daemon's cached probe in `security.status` | ok / warn / unavailable | names the backend, the enforcement level, and `install bubblewrap (Linux)` where it applies |
| `mcp` | the MCP server states in `security.status` | ok / warn / unavailable | `rsia mcp login <name>` |
| `cron` | `cron.status`: ticker, bad rows, paused jobs, expired claims | ok / warn / fail / unavailable | names the fault, from the tick error down to the claim counts |
| `version` | the `daemon.lock` record's version against this client build | ok / fail / unavailable | `client <v> but daemon <w>; restart the daemon: rsia daemon stop && rsia daemon start` |

Order on macOS: `data_dir`, `config`, `keychain`, `secrets`, `disk`, `socket`,
`agents`, `workspace_memory_over_budget`, `sandbox`, `mcp`, `cron`, `version`.
Linux inserts `userns` after `disk`. A daemon that never ran leaves `version`
`unavailable` (`no readable daemon.lock version`) — start the daemon, then run
`rsia doctor` again.

<!-- p191 docs-only probe -->
