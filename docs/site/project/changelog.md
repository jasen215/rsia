---
title: Changelog
description: Where to find rsia release notes.
---

# Changelog

Release notes are published on [GitHub Releases](https://github.com/jasen215/rsia/releases).
Each release lists its changes and links to the pull requests.

## Unreleased

Positive `session_budget` limits for input tokens, output tokens, tool calls, and
wall time now end a turn with `budget_exceeded` when reached. Existing
configurations gain enforcement at the next turn checkpoint. The 80% warning
still applies. Omit a dimension or set it to zero for unlimited usage.
