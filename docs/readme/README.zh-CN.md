[English](../../README.md) | 中文

# rsia

本机优先、协议优先的 Agent 运行时。内核保持小而不可变；Agent 只能修改配置、记忆与产物，
且所有修改都要经过快照、评估与回滚。

官网与文档：<https://jasen215.github.io/rsia/>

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
