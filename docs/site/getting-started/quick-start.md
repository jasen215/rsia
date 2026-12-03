---
title: Quick start
description: Go from a fresh rsia install to a replayed session in six commands, then open the terminal UI and check your setup.
---

# Quick start

This page takes you from a fresh install to a replayed session. Before you start, [install rsia](/getting-started/installation) and have the credentials for a model provider ready; `rsia init` asks for them.

## 1. Install the background service

```bash
rsia service install
```

This writes and starts the user service unit. `rsia init` can also install the service when you answer yes to its prompt; other interactive commands may start an installed service but never install one.

## 2. Configure rsia

```bash
rsia init
```

The command prompts for a provider, a model, a key, and a workspace, then writes the configuration. The workspace is the directory agents work in; pick one you are comfortable letting them read.

## 3. Run a first turn

```bash
rsia ask "hello"
```

`rsia ask` sends one turn and prints the reply. Underneath, the CLI talks to the daemon over the protocol, and the daemon records the turn in the session event log.

## 4. Find the session

```bash
rsia session list
```

The list shows the sessions on this machine with their ids. Copy the id of the turn you just ran; you need it in the next step.

## 5. Replay the session

```bash
rsia session attach <id>
```

Replace `<id>` with the id from the list. The command replays the transcript from the first event, so you see the turn as it was recorded rather than as a summary.

## 6. Check your setup

```bash
rsia doctor
```

`rsia doctor` checks the local setup and reports what is wrong. Every failure names a command you can copy and run to fix it.

## Open the terminal UI

```bash
rsia tui
```

In a terminal, `rsia tui` opens the interactive interface. If the installed service is stopped, it starts it; it never installs a service. Pass `--no-start` if you want to connect only and leave the service as it is.

The same applies to a bare `rsia` and to `rsia chat`: they start the installed service when it is not running.

## Stop the service

```bash
rsia daemon stop
```

This stops the background service. The next interactive command may start it again, so stopping it is not a permanent setting.

## Where to go next

- [What is rsia](/getting-started/what-is-rsia) explains the local-first and protocol-first design behind these commands.
- [Installation](/getting-started/installation) covers the four packages and how to upgrade.
