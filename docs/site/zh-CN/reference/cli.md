---
title: CLI 参考
description: rsia 的命令分组，每组一行并说明用途。各 flag 以 rsia --help 的输出为准。
---

# CLI 参考

`rsia --help` 是 flag、默认值和参数形式的权威来源；本页每个命令分组只列一行，不复述选项列表。

在终端上不带子命令运行 `rsia` 会打开 TUI。下面这些命令都接受 `--root`、`--socket`、`--workspace`、`--approval` 等全局选项；某个分组的确切选项集合请查看 `rsia <command> --help`。

| 命令 | 用途 |
|---|---|
| `rsia init` | 创建 `config.toml` 并注册第一个 workspace。 |
| `rsia ask` | 用给定的提示词运行一次 Turn 并打印回复。 |
| `rsia chat` | 在当前终端启动交互式行模式聊天。 |
| `rsia tui` | 打开全屏终端界面。 |
| `rsia status` | 显示 daemon 健康状况和数据根锁记录。 |
| `rsia doctor` | 诊断本机安装，并为每个失败项给出可复制的修复命令。 |
| `rsia session` | 列出、附着、删除或恢复会话。 |
| `rsia workspace` | 列出、添加、更新、重命名、调整顺序或移除已注册的 workspace。 |
| `rsia agent` | 列出 Agent，或通过向配置追加 agent 条目来创建一个 Agent。 |
| `rsia provider` | 列出 Provider、切换默认项、测试模型，并管理 Provider 凭据。 |
| `rsia config` | 打印配置路径，显示已保存与已生效的 generation，校验并发布配置。 |
| `rsia skills list` | 列出 daemon 可见的 skill，每行一个规范名称。 |
| `rsia permissions` | 列出、添加和撤销持久化权限规则。 |
| `rsia channel` | 配对会话，并管理群组绑定、工具、记忆、成员与 bot 凭据。 |
| `rsia mcp` | 登录 MCP server，或管理其已保存的凭据。 |
| `rsia daemon` | 在当前进程运行 daemon，或通过已安装的服务控制它。 |
| `rsia service` | 安装、卸载、启动或停止运行 daemon 的用户级服务。 |

## 常用流程

首次安装会写入配置、启动服务，并跑通一次 Turn：

```bash
rsia service install
rsia init
rsia ask "summarize this workspace"
rsia session list
rsia doctor
```

查看或修改配置与 Provider：

```bash
rsia config path
rsia config status
rsia config validate
rsia config apply
rsia provider list
```

## 相关页面

- [快速上手](/zh-CN/getting-started/quick-start)
- [Provider 与模型](/zh-CN/guide/providers-and-models)
- [工具与 MCP](/zh-CN/guide/tools-and-mcp)
- [错误码](/zh-CN/reference/error-codes)
