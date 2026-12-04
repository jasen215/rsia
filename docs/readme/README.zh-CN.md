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
> RSIA 处于 1.0 之前（v0.1.1），wire 协议为 v1，1.0 前仍可能变更。
> 它面向单用户、单机：daemon 只监听 Unix socket，不提供多租户隔离。
> 发布物覆盖 macOS 与 Linux；Windows 只有编译门禁。

RSIA 在你的机器上运行，状态也留在本机。会话、事件日志与凭据由同一个 daemon 持有，
客户端通过 Unix socket 附加。内核的目标是保持小，整个二进制以启动快、内存占用低为目标：
Agent 只能修改配置、记忆与产物，不能修改内核本身。

## 快速开始

一行安装当前平台的最新稳定版：

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | sh
```

固定版本或安装预发布：

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | RSIA_VERSION=v0.1.0 sh
```

安装目录是 `${RSIA_INSTALL_DIR:-${PREFIX:-$HOME/.local}/bin}`，需要把它加入 `PATH`。卸载只需删除 `$RSIA_INSTALL_DIR/rsia`。手动下载安装包见[安装](https://jasen215.github.io/rsia/zh-CN/getting-started/installation)，安装后的初始化与服务步骤见[快速上手](https://jasen215.github.io/rsia/zh-CN/getting-started/quick-start)。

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

## 常用命令

| 命令 | 作用 |
|---|---|
| `cargo check --workspace --all-targets` | 对全部成员做类型检查 |
| `cargo fmt-all` | 格式化全部成员 |
| `cargo lint` | 对默认成员运行 clippy，警告视为错误 |
| `cargo test-all` | 运行全部成员的测试 |
| `cargo xtask --help` | 查看任务器用法 |
| `cargo bound` | 依赖边界检查（功能 11） |

`fmt` 与 `test` 刻意不作为别名提供；原因见 `.cargo/config.toml`。
