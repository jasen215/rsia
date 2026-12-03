---
layout: home
title: rsia
description: A local-first, protocol-first agent runtime with a small immutable kernel and replayable sessions.
hero:
  name: rsia
  text: A local-first, protocol-first agent runtime
  tagline: The kernel stays small and immutable. Agents change only configuration, memory, and artifacts, and every change goes through snapshot, evaluation, and rollback.
  actions:
    - theme: brand
      text: Get started
      link: /getting-started/what-is-rsia
    - theme: alt
      text: Quick start
      link: /getting-started/quick-start
    - theme: alt
      text: GitHub
      link: https://github.com/jasen215/rsia
features:
  - title: Local-first data
    details: Sessions, configuration, memory, and artifacts live in a data directory on your machine. There is no cloud account and no hosted service.
  - title: Protocol-first boundary
    details: The CLI, the terminal UI, and the client SDK all speak the same wire protocol to the daemon, which owns sessions, permissions, and storage.
  - title: Small immutable kernel
    details: The kernel is deliberately small. Agents may change configuration, memory, and artifacts only through snapshot, evaluation, and rollback.
  - title: Replayable sessions
    details: Every session is an append-only event log. The transcript you read is a projection, and a session can be replayed from its first event.
---
