<div align="center">
  <img src="logo.png" width="128" alt="RSIA logo"><br>
  <h1>RSIA</h1>
  <p><strong>本机优先、以单个 Rust 二进制运行的编码 Agent 与个人助手。</strong></p>
  <p>
    <a href="../../README.md">English</a> |
    <strong>简体中文</strong>
  </p>
  <p>
    <a href="https://github.com/jasen215/rsia/actions/workflows/ci.yml"><img src="https://github.com/jasen215/rsia/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
    <a href="https://github.com/jasen215/rsia/releases"><img src="https://img.shields.io/github/v/release/jasen215/rsia" alt="Release"></a>
    <a href="../../LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
    <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-blue" alt="Platform">
    <img src="https://img.shields.io/badge/rust-1.93%20%C2%B7%20edition%202024-orange?logo=rust" alt="Rust 1.93, edition 2024">
  </p>
</div>

## 状态

> [!NOTE]
> RSIA 处于 1.0 之前，线上协议为 v1，1.0 前仍可能变更。
> 它面向单用户、单机：daemon 只监听 Unix socket，不提供多租户隔离。
> 发布物覆盖 macOS 与 Linux；Windows 只有编译门禁。

RSIA 在你的机器上运行，状态也留在本机。会话、事件日志与凭据由同一个 daemon 持有，
客户端通过 Unix socket 附加。内核的目标是保持小，整个二进制以启动快、内存占用低为目标：
Agent 只能修改配置、记忆与产物，不能修改内核本身。

<p align="center">
  <img src="screenshot-tui.png" width="80%" alt="RSIA TUI running a turn">
</p>

## 能力清单

- **一个二进制。** `rsia` 同时是 CLI、TUI 与 daemon 入口。daemon 作为用户服务运行，
  客户端通过 Unix socket 访问。
- **可重放的会话。** 追加写入的 JSONL 事件日志加一个 SQLite 索引；任何客户端都能从
  第一个事件起重放会话，重连时从 `last_seq` 继续。多个客户端可以附加同一会话。
- **接入你自己的模型。** 多 Provider、OAuth、Keychain 或加密凭据库、按候选顺序路由，并为配额
  型 429 单独处理。
- **工具运行之前先定边界。** 能力、审批与超时检查；工作区写租约；沙箱后端探测；出网
  策略。
- **不 fork 也能扩展。** stdio、Streamable HTTP 与 OAuth 的 MCP，带熔断；三个来源的
  技能；子 Agent；cron 任务。
- **留在你已经在用的界面里。** 飞书与 Telegram 渠道，带审批卡；支持 Markdown、附件、
  `/model` 与 `/effort` 的 TUI。
- **长会话仍然可用。** 压缩、预算告警、回合内 steer、输出截断续跑，以及 `MEMORY.md`。

## 快速开始

**环境要求：** macOS 或 Linux；不需要 Node.js、Python 或其它运行时；安装目录需要在 `PATH` 中。

一条路径：安装 → 初始化 → 提问 → 重放。

一行安装当前平台的最新版本到 `${RSIA_INSTALL_DIR:-${PREFIX:-$HOME/.local}/bin}`：

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | sh
```

固定版本或安装预发布，设置 `RSIA_VERSION`：

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | RSIA_VERSION=<version> sh
```

也可以手动下载安装包并运行包内安装器（四个后缀为
`macos-arm64`、`macos-amd64`、`linux-amd64`、`linux-arm64`）：

```bash
tar xzf rsia-<version>-<platform>-<arch>.tar.gz
cd rsia-<version>-<platform>-<arch>
./install.sh        # 安装到 ${PREFIX:-$HOME/.local}/bin
```

安装目录需要在 `PATH` 中；不在时，`install.sh` 会打印需要添加的那一行。
重复同一命令即升级；把 `RSIA_VERSION` 设为更早的已发布 tag 即回滚。daemon 在运行时，
先用 `rsia daemon stop` 停止它，下一条命令会使用新二进制。卸载时先运行
`rsia service uninstall`，再删除 `$RSIA_INSTALL_DIR/rsia`（默认 `$HOME/.local/bin/rsia`）。

```bash
rsia service install   # 写入并启动用户服务单元
rsia init              # 依次询问 Provider、模型、密钥与工作区，写入配置
rsia ask "hello"       # 运行一个回合，打印回复
rsia session list      # 找到该回合的会话 id
rsia session attach <id>   # 从第一个事件起重放对话
```

用 `rsia doctor` 诊断；每个失败项都会给出可复制的修复命令。运行时错误带
`data.code`、`data.message`、`data.class` 与 `data.retryable`，目录见
`crates/rsia-protocol/src/catalog.rs`。安全模型见 `../../SECURITY.md`。

## 安全

每次工具调用在执行前都要通过能力、审批与超时检查。审批绑定到具体操作与目标，可以在本
会话内记住。工作区写租约防止两个会话写同一个 checkout。沙箱会探测可用后端并报告实际
强制的范围，出网由策略控制。从渠道发起的审批请求可以在该渠道里批准或拒绝。

信任模型及其边界见 [SECURITY.md](../../SECURITY.md) 与
[安全指南](https://jasen215.github.io/rsia/zh-CN/guide/security-model)。

## 文档

- [什么是 RSIA](https://jasen215.github.io/rsia/zh-CN/getting-started/what-is-rsia)
- [安装](https://jasen215.github.io/rsia/zh-CN/getting-started/installation)
- [快速上手](https://jasen215.github.io/rsia/zh-CN/getting-started/quick-start)
- [架构](https://jasen215.github.io/rsia/zh-CN/guide/architecture)
- [安全模型](https://jasen215.github.io/rsia/zh-CN/guide/security-model)
- [生态全景](https://jasen215.github.io/rsia/zh-CN/ecosystem/agents/general-agent-frameworks)

## 目录结构

| 路径 | 职责 |
|---|---|
| `crates/rsia-protocol` | 线上协议、标识、事件、错误码 |
| `crates/rsia-client` | 客户端 SDK |
| `crates/rsia-core` | 内核：Session、Turn、Loop、上下文、权限 |
| `crates/rsia-storage` | 事件日志、SQLite 索引、Blob、快照 |
| `crates/rsia-extension` | 工具、MCP、WASM、Skill |
| `crates/rsia-testkit` | 内存传输、脚本化 Provider、临时目录（只可作为 dev-dependency） |
| `services/rsia-daemon` | daemon 库；dev 调试 bin（不进发布物） |
| `clients/rsia-cli` | CLI 可执行文件 |
| `xtask/` | 仓库任务器，不在 `default-members` 中 |

## 开发

`just ci` 运行可在本地执行的 CI 检查：格式、lint、测试、依赖边界、审计与安装器。只构建并测试
你改动的包。改动从 worktree 的分支开始，不直接改 `main`。

| 命令 | 作用 |
|---|---|
| `just ci` | 格式、lint、测试、依赖边界、审计、安装器 |
| `cargo xtask --help` | 查看任务器用法 |
| `cargo bound` | 依赖边界检查 |
| `cargo test-all` | 运行全部成员的测试 |

## 许可证

MIT。见 [LICENSE](../../LICENSE)。
