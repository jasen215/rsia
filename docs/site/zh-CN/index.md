---
layout: home
title: rsia
description: 本机优先、协议优先的 Agent 运行时，内核小而不可变，会话可回放。
hero:
  name: rsia
  text: 本机优先、协议优先的 Agent 运行时
  tagline: 内核保持小而不可变。Agent 只修改配置、记忆与产物，且每次修改都要经过快照、评估与回滚。
  actions:
    - theme: brand
      text: 开始使用
      link: /zh-CN/getting-started/what-is-rsia
    - theme: alt
      text: 快速上手
      link: /zh-CN/getting-started/quick-start
    - theme: alt
      text: GitHub
      link: https://github.com/jasen215/rsia
features:
  - title: 数据留在本机
    details: 会话、配置、记忆与产物都保存在你机器上的数据目录里，不需要云账号，也不依赖托管服务。
  - title: 协议优先的边界
    details: CLI、终端界面与客户端 SDK 都通过同一套线上协议与 daemon 通信，会话、权限与存储由 daemon 统一持有。
  - title: 小而不可变的内核
    details: 内核刻意保持很小。Agent 只能通过快照、评估与回滚来修改配置、记忆与产物。
  - title: 会话可回放
    details: 每个会话都是一份只追加的事件日志。你看到的对话记录是事件的投影，会话可以从第一个事件开始回放。
---
