---
title: CLI reference
description: The rsia command groups, one row per group, with the purpose of each. The rsia --help output is authoritative for flags.
---

# CLI reference

`rsia --help` is authoritative for flags, defaults, and argument forms; this page gives one row per command group and does not reproduce option lists.

Run `rsia` with no command on a terminal to open the TUI. Global options such as `--root`, `--socket`, `--workspace`, and `--approval` are accepted by the commands below; `rsia <command> --help` shows the exact set for a group.

| Command | Purpose |
|---|---|
| `rsia init` | Create `config.toml` and register the first workspace. |
| `rsia ask` | Run a single Turn with the prompt words and print the reply. |
| `rsia chat` | Start an interactive line-mode chat in the current terminal. |
| `rsia tui` | Open the full-screen terminal UI. |
| `rsia status` | Show daemon health and the data-root lock record. |
| `rsia doctor` | Diagnose the local installation and name a fix command for each failure. |
| `rsia session` | List, attach to, remove, or restore sessions. |
| `rsia workspace` | List, add, update, rename, reorder, or remove registered workspaces. |
| `rsia agent` | List Agents or create one by appending an agent entry to the configuration. |
| `rsia provider` | List providers, switch the default, test a model, and manage provider credentials. |
| `rsia config` | Print the config path, show saved and applied generations, validate, and apply. |
| `rsia skills list` | List the skills the daemon sees, one canonical name per line. |
| `rsia permissions` | List, add, and revoke persistent permission rules. |
| `rsia channel` | Pair a conversation and manage group bindings, tools, memory, members, and bot credentials. |
| `rsia mcp` | Sign in to an MCP server or manage its stored credentials. |
| `rsia daemon` | Run the daemon in-process or control it through the installed service. |
| `rsia service` | Install, uninstall, start, or stop the per-user service that runs the daemon. |

## Typical sequences

A first setup writes configuration, starts the service, and exercises one Turn:

```bash
rsia service install
rsia init
rsia ask "summarize this workspace"
rsia session list
rsia doctor
```

Inspect or change configuration and providers:

```bash
rsia config path
rsia config status
rsia config validate
rsia config apply
rsia provider list
```

## Related pages

- [Quick start](/getting-started/quick-start)
- [Providers and models](/guide/providers-and-models)
- [Tools and MCP](/guide/tools-and-mcp)
- [Error codes](/reference/error-codes)
