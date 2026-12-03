---
title: 快速上手
description: 用六条命令从全新安装走到回放一次会话，然后打开终端界面并检查本机配置。
---

# 快速上手

本文带你从全新安装走到回放一次会话。开始之前，请先[安装 rsia](/zh-CN/getting-started/installation)，并准备好模型 Provider 的凭据；`rsia init` 会向你询问。

## 1. 安装后台服务

```bash
rsia service install
```

这条命令会写入并启动用户服务单元。在 `rsia init` 的提示中回答 yes 也可以安装服务；其他交互式命令只会启动已安装的服务，绝不会替你安装服务。

## 2. 配置 rsia

```bash
rsia init
```

命令会依次询问 Provider、模型、密钥与工作区，然后写入配置。工作区是 Agent 工作的目录，请选择一个你愿意让它读取的目录。

## 3. 跑第一个回合

```bash
rsia ask "hello"
```

`rsia ask` 发送一个回合并打印回复。底层上，CLI 通过协议与 daemon 通信，daemon 把这个回合记录进会话的事件日志。

## 4. 找到这个会话

```bash
rsia session list
```

列表会显示本机上的会话及其 id。复制你刚才那个回合的 id，下一步会用到。

## 5. 回放会话

```bash
rsia session attach <id>
```

把 `<id>` 换成列表里的 id。命令会从第一个事件开始回放对话记录，所以你看到的是当时记录下来的回合，而不是事后的摘要。

## 6. 检查配置

```bash
rsia doctor
```

`rsia doctor` 检查本机配置并报告问题。每个失败项都会给出一条可以直接复制运行的修复命令。

## 打开终端界面

```bash
rsia tui
```

在终端里，`rsia tui` 会打开交互界面。如果已安装的服务处于停止状态，它会启动服务；它绝不会安装服务。如果你只想连接、不改动服务状态，可以传 `--no-start`。

直接运行 `rsia` 以及运行 `rsia chat` 也是同样的行为：服务没有运行时，它们会启动已安装的服务。

## 停止服务

```bash
rsia daemon stop
```

这条命令会停止后台服务。下一条交互式命令可能会再次启动它，所以停止服务并不是一个永久设置。

## 下一步

- [什么是 rsia](/zh-CN/getting-started/what-is-rsia)解释这些命令背后的本机优先与协议优先设计。
- [安装](/zh-CN/getting-started/installation)介绍四个安装包以及如何升级。
