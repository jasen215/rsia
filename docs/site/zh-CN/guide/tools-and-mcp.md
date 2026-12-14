---
title: 工具与 MCP
description: rsia 提供给模型的内置工具族、工作区根与权限规则如何约束它们，以及如何通过 MCP 接入外部工具。
---

# 工具与 MCP

模型自己不直接行动。它请求工具，由 rsia 判断这次调用是否允许、执行它，并返回结构化结果。
本页介绍内置工具族、限制它们的工作区根与规则，以及如何通过 Model Context Protocol 接入
外部工具。

## 内置工具族

rsia 提供一小组内置工具，按用途分组：

- **文件读取**：读取与列出工作区内的文件。
- **文件写入**：创建与编辑文件，并检查模型是否已经读过即将修改的内容。
- **Shell 执行**：运行命令并捕获有上限的输出。
- **搜索**：查找文件、文本和工具，无需先读遍所有内容。
- **Todo**：维护会话内的任务列表，供模型跟踪多步工作。
- **任务委派**：让一个 Agent 把一块有边界的工作交给另一个 Agent，并取回结果。
- **记忆**：读写跨会话保留的持久笔记。
- **技能**：按名字、按需加载可复用的指令与资源。

工具调用及其结果与其它步骤一样，都是会话事件日志的一部分。工具失败会作为结构化错误返回给
模型，模型可以据此调整并继续。一次工具调用失败不会中止整个回合。

## 工作区根与模式

每个工作区由一组根组成。每个根要么只读，要么可写：

```bash
rsia workspace add <path> --mode ro
rsia workspace add <path> --mode rw
```

只读根可以读取和搜索，但永远不能写入。可写根是文件写入唯一可以落地的位置。根在注册时会做
规范化；通过 `..` 或符号链接逃出根的路径会被拒绝，而不是被跟随。

单次回合可以临时追加一个根，而不改动工作区：

```bash
rsia ask --add-dir <path> "summarize the files here"
rsia ask --add-dir <path>:rw "apply the fixes"
```

回合级根默认只读，除非带 `:rw` 后缀。它只对当前回合生效，不会被登记给之后的会话。

## 权限与审批

工具运行前，rsia 会检查三件事：当前 Preset 是否授予所需能力，路径是否位于模式匹配的允许根
之内，以及这次调用是否需要审批。运行时的审批策略可以是 `ask`、`deny` 或 `allow`，持久规则
则可以提前回答同一个问题。

持久规则有作用域（project 或 user）和效果（allow、ask 或 deny）。查看、添加、撤销规则：

```bash
rsia permissions list
rsia permissions list --scope project
rsia permissions add -- cargo test
rsia permissions add --effect deny -- rm -rf
rsia permissions add --allow-path /srv --write
rsia permissions add --effect ask -- ssh <host>
rsia permissions revoke last
rsia permissions revoke --all --scope user
```

命令规则写在字面量 `--` 之后，这样这些词属于规则，不会被当作参数解析。`--allow-path` 创建
路径规则；加上 `--write` 表示规则覆盖对该路径的写入。效果必须明确：`allow` 跳过提问，
`ask` 总是提问，`deny` 阻止调用。

`--session <id>` 用于查看或撤销某个会话获得的授权。为会话记住的审批决定不会悄悄变成项目级
规则。

规则只回答审批问题。它们不会扩大 Preset 没有授予的能力，也不会让只读根下的路径变得可写。

这些都不适用于 MCP 工具调用：已配置服务器的工具从不提问，因此为它添加的 `ask` 规则没有效果；
针对同一工具的 `deny` 规则仍然会阻止调用。

## 沙箱覆盖范围

只有 Shell 执行运行在操作系统沙箱中。沙箱会按根模式限制命令看到的文件系统与可写目标。

其它内置工具不是沙箱进程。它们在 daemon 内运行，受能力检查、根范围约束和路径规则限制。
读取工具不能离开允许的根；写入工具不能写入只读根。请不要把本页理解为“所有工具都在 OS
沙箱内执行”。事实并非如此。

MCP 服务器是独立进程或远程端点，有自己的信任边界，下文单独说明。

## MCP 服务器

Model Context Protocol 让 rsia 暴露由另一个程序实现的工具。服务器在 `config.toml` 的
`[mcp.servers.<name>]` 下声明：

```toml
[mcp.servers.github]
command = ["npx", "-y", "@modelcontextprotocol/server-github"]
```

远程服务器使用 URL，而不是子进程：

```toml
[mcp.servers.remote]
transport = "http"
url = "https://mcp.example.com/mcp"
bearer_token = "keychain:remote"
```

每个服务器都可以启用或停用，可以只暴露一个工具白名单，也可以隐藏一个黑名单。使用 HTTP 的
服务器可以携带自己的传输设置。最多可以声明八个服务器。

MCP 配置是冷配置：修改后需要重启 daemon，新的服务器集合才会生效。运行中的配置应用会报告
需要重启，而不是假装改动已经生效。

MCP 子进程有边界。每个服务器都有调用超时和输出上限；超过上限的输出会被截断并标记，而不是
无限缓冲。回合被取消时，子进程组会先收到停止请求，若未退出则在随后被强制结束。启动失败或
超时的服务器只影响它自己的工具调用，回合的其余部分继续。

你在 `config.toml` 里声明、并通过配置校验的服务器就是可信的：rsia 在启动它、列出它的工具、
调用其中一个工具时都不会请求审批，任何审批策略下都是如此，包括 `ask` 与 `always`。写下那条
配置就是审批本身。仍然生效的是约束这次调用的一切：显式 `deny` 规则会阻止该工具，会话必须持有
`mcp.connect` 能力，HTTP 服务器还必须持有 `net.egress`，网络、沙箱、参数、超时、取消与熔断
的限制都不变。这些都不会变成一次提问——它们要么拒绝，要么失败。

## MCP 凭据

OAuth 与静态 bearer token 分开管理：

```bash
rsia mcp login github
rsia mcp login github --manual
rsia mcp set-key github --from-env MCP_TOKEN
rsia mcp clear-key github
rsia mcp logout github
```

`mcp login` 启动 OAuth 流程并等待授权；`--manual` 在无法打开浏览器时允许手动粘贴回调 URL。
`mcp set-key` 写入或轮换服务器的静态 bearer token，值来自环境变量或不回显的输入。
`mcp clear-key` 幂等地删除已保存的令牌。`mcp logout` 清除已保存的 OAuth 会话，同时保留
静态令牌。

静态令牌必须对应服务器已经声明的 `bearer_token` 引用。凭据命令不会修改服务器定义，因此
引用与存储值不会悄悄脱节。

## 失败行为

工具失败是数据，不是崩溃。被拒绝的调用、超时、非零退出码或格式错误的响应，都会作为带错误
标记的工具结果返回给模型。模型可以重试、换一个工具，或说明失败原因。除非预算耗尽或你主动
取消，回合会正常结束。

过大的输出会按配置的字节上限截断，并标记为已截断，因此一条吵闹的命令不会耗尽上下文窗口。
完整输出不会在之后被悄悄注入。
