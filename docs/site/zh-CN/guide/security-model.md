---
title: 安全模型
description: rsia 的信任边界、能力模型、固定顺序的六层检查、审批与权限预设、写前读、shell 策略、沙箱后端、凭据存储与紧急停止。
---

# 安全模型

模型输出、工具输出、渠道消息和插件都按不可信输入处理。安全由运行时强制执行，而不依赖提示词里的自我约束。本页描述 daemon 在每次 Turn 和每次工具调用中施加的边界。

## 信任分层

| 边界 | 机制 | 失败行为 |
|---|---|---|
| 进程 | 客户端、daemon 与外部进程相互分离；socket 权限为 0600 | 拒绝连接 |
| 身份 | 客户端身份与 token 哈希绑定到 agent | `Unauthorized` |
| 能力 | Grant、capability 与资源模式共同判定 | `Forbidden` |
| 工作区 | 规范化 roots，每个根为 `read_only` 或 `read_write`，显式授权，写 lease | `WorkspaceBusy` / `Forbidden` |
| 文件写 | 写前读，并比对内容哈希 | `FileNotRead` / `StaleRead` |
| 命令 | 优先使用 argv，allow 与 forbid 列表，路径校验 | `CommandBlocked` |
| 执行 | 探测 OS 沙箱并报告 enforcement | `SandboxUnavailable` |
| 审批 | 权限预设、工具级 `always_ask`、超时即拒绝 | `ApprovalDenied` |
| 结果 | 截断、脱敏、签发回执、写审计 | 脱敏或 `BlockedByPolicy` |
| 停止 | 持久化的紧急停止 | `EstopActive` |

模型回复、模型读到的文件、工具抓取的网页、来自已配对渠道的聊天消息以及插件清单，都以同一种方式进入内核：作为不可信数据，必须先通过下面的检查才能影响系统。

## 能力模型

运行时以显式能力为单位进行判定，而不是按角色：

- `fs.read`：读取 workspace roots，拒绝符号链接逃逸。
- `fs.write`：只写 `read_write` roots 和本次 Turn 的私有临时目录。
- `tool.invoke`：调用已注册且对当前会话可见的工具。
- `config.write`：只能通过事务修改配置。
- `memory.write`：只写本 agent 的命名空间。
- `net.egress`、`mcp.connect`、`code.execute`、`agent.peer`：默认拒绝，需显式授权。

无论当前激活哪个 workspace，配置目录、评估器目录和密钥目录对工具永远不可写。

## 固定顺序的六层检查

检查按固定顺序执行并短路。某一层拒绝后，后续层不再执行；每次拒绝都会写入审计，记录层号、策略、规则 ID 和输入摘要。

| 层 | 执行位置 | 检查内容 |
|---|---|---|
| 1 通道访问 | 入站消息 | 配对、allowlist、验签、去重 |
| 2 身份与绑定 | 网关与会话 | 客户端身份、附着关系、agent 与 workspace 绑定 |
| 3 自主与审批 | 工具包装层之前 | 预设、`always_ask`、审批路由、超时 |
| 4 工作区与能力 | 工具包装层 | 能力、roots、规范化、写前读 |
| 5 命令与沙箱 | 执行之前 | shell 策略、沙箱后端、环境变量白名单 |
| 6 结果与证据 | 执行之后 | 截断、泄漏检测、回执、审计 |

层号表示责任归属，而不是用户可见提示的顺序。第 4、5 层中纯判定的拒绝会先于审批提示执行，因此一个已经被禁止或落在 workspace 之外的调用会被直接拒绝，不会先打扰用户。

## 审批与权限预设

一个预设把沙箱模式与审批策略组合在一起：

| 预设 | 沙箱模式 | 审批 |
|---|---|---|
| `read-only` | ReadOnly | Ask |
| `workspace-write` | WorkspaceWrite | Ask |
| `danger-full-access` | DangerFullAccess | Never |

标记为 `always_ask` 的工具优先于 `Never` 策略；预设不能悄悄绕过某个工具的强制审批。审批请求会超时，超时即视为拒绝。持久化的决定通过 `rsia permissions list`、`rsia permissions add` 和 `rsia permissions revoke` 管理。

## 写前读

写入文件之前，内核会确认本会话读过该文件，且当前内容仍与读到的内容一致。读记录包含规范化路径、内容哈希、读取时间以及已读取的范围。

| 情形 | 结果 |
|---|---|
| 目标不存在 | 父目录位于 root 内时允许创建 |
| 存在但本会话未读 | `FileNotRead` |
| 已读但哈希已变化 | `StaleRead` |
| 已读、哈希一致，且目标位于 `read_write` root | 允许写入 |
| 删除或重命名 | 必须先读过或 stat 过，并要求确认 |

同一时间只允许一个会话写入给定 workspace。写 lease 默认 30 分钟，活跃期间自动续租；发生冲突的会话会收到 `WorkspaceBusy`，并被告知当前持有者。写入完成后，读过该文件的其他会话会收到 `file.changed`，其读记录随之失效。

## shell 策略

shell 执行由命令策略约束，而不是一段自由字符串：

- `argv` 与 `command` 互斥。提供 `argv` 时直接执行，不经过 shell。
- 只有在显式允许 shell 操作符且调用通过审批时，才会使用 shell。
- allowlist 非空时，只有 basename 命中的命令可以自动运行；否则未知命令按配置的审批要求处理。
- forbid 列表始终优先于 allowlist 和审批。
- 所有路径参数和工作目录在规范化之后必须仍位于 workspace roots 内；最具体的禁止路径规则优先。
- 默认拒绝提权与宿主控制命令：`sudo`、`doas`、`su`、`chroot`、`unshare`、`nsenter`、`mount`、`umount`、`systemctl`、`launchctl`、`docker`、`podman` 和 `kubectl`。
- 默认拒绝破坏性模式，包括递归删除文件系统根、fork bomb，以及把下载或解码的内容通过管道交给 shell。
- 只透传白名单内的环境变量；Provider 密钥、渠道 token 和引导变量永不继承。
- shell 二进制必须是绝对路径或 `PATH` 中的裸名，不能是相对路径。
- 超时、输出上限、进程组终止与审计和其他工具保持一致。

## OS 沙箱后端

| 平台 | 后端选择顺序 |
|---|---|
| Linux | bubblewrap，然后无 |
| macOS | Seatbelt（`sandbox-exec`），然后无 |

::: warning v1 的沙箱覆盖面仅限 shell
在 v1 中，OS 沙箱只包裹 shell 执行。并非所有工具都在沙箱内运行。文件工具在内核中执行上面描述的 workspace 规则，但不会再被 bubblewrap 或 Seatbelt 额外隔离。阅读本页时请记住这条边界：沙箱是一层防护，而不是覆盖所有动作的罩子。
:::

在 shell 沙箱内，roots 按其模式挂载：`read_only` 根以只读方式挂载，`read_write` 根以可写方式挂载，roots 之外不挂载任何内容。每次执行都会获得一个私有临时目录并导出为 `TMPDIR`，`HOME` 与 XDG 变量也指向该目录；宿主的临时目录不是可写根。配置、密钥、评估器和事件日志目录永远不在可写集合内。

网络出站默认拒绝。放开出站是显式配置决定；一旦放行，网络边界就不再由沙箱承担，而由宿主防火墙、代理或企业策略承担。受限代理模式会把沙箱收窄到单个本机代理端点，而不是授予一般出站能力。

如果没有可用的沙箱后端，需要完整隔离的工具会失败关闭并返回 `SandboxUnavailable`。只有在 `danger-full-access` 下才能显式放宽这一要求，并会写入高风险审计记录。

## 凭据与泄漏检测

Provider 凭据保存在系统 keychain 中，不写入配置文件、事件日志或审计记录。数据根只保存引用。`rsia provider login` 和 `rsia mcp login` 这类登录流程同样把 token 写入 keychain。

工具输出与流式模型输出在持久化或展示之前会经过泄漏检测。确定性模式覆盖 API key 前缀、私钥块、JWT、Bearer token、连接串、云厂商密钥以及 `password=` 形式的赋值；高熵启发式用于发现没有标签的密钥。流式输出会保留一个短暂窗口，使匹配能在发送前被裁掉。默认动作是脱敏，用带类型的标记替换密钥；命中的原文本身绝不写入日志、事件或审计，只记录类型、位置和哈希前缀。

## 紧急停止

紧急停止可以作用于整个运行时、单个会话或单个 agent。启用后立即取消活动 Turn 与工具调用：子进程组先收到 `SIGTERM`，两秒后收到 `SIGKILL`。停止状态会持久化，重启后仍然有效。新的调用返回 `EstopActive`。恢复必须通过显式的 `security.resume`，配置了一次性验证码时还需提供验证码。停止不会删除事件、文件或记忆。

## 报告漏洞

请通过 GitHub Security Advisories 私下报告安全问题：在仓库的 Security 标签页使用 “Report a vulnerability” 按钮，地址为 <https://github.com/jasen215/rsia/security>。不要为安全报告开公开 issue。

报告中请说明受影响的部分（组件、版本、平台）、复现方式以及你评估的影响。不要附带真实凭据、keychain 值或会话数据；一个最小的合成复现即可。流程是：私下报告、确认收到、修复、发布，然后公开披露。修复发布后进行协同披露是默认做法。

## 相关页面

- [架构](/zh-CN/guide/architecture)
- [工具与 MCP](/zh-CN/guide/tools-and-mcp)
- [CLI 参考](/zh-CN/reference/cli)
