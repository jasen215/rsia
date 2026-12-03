---
title: 架构
description: rsia 的整体结构：客户端与 daemon 进程、crate 分层、每个数据根的存储、一次 Turn 的生命周期，以及不可变内核边界。
---

# 架构

rsia 是一个本机优先的 agent 运行时。小客户端只与一个受监管的 daemon 通信，所有持久状态由 daemon 持有，负责调度的内核与它调用的工具、模型适配器相互分离。本页描述静态结构：有哪些进程、crate 如何分层、数据放在哪里、一次 Turn 内发生了什么，以及 agent 可以改变什么。

## 进程拓扑

```text
rsia (CLI, TUI, chat)
  |
  |  JSON-RPC over a Unix domain socket
  |  one JSON object per line, socket mode 0600
  v
rsia-daemon
  |
  +-- SQLite (WAL)        session index, rebuildable
  +-- JSONL event log     append-only, one file set per session, fsynced
  +-- blob store          content-addressed, sharded by hash prefix
  |
  +-- provider adapter    HTTPS, credentials from the system keychain
  +-- MCP servers         subprocesses over stdio
  +-- shell processes     argument vector, OS sandbox, own process group
  `-- channel workers     inbound messages, pairing and allowlists
```

daemon 是唯一的写入者。客户端只持有一个连接，不持有数据库句柄。默认情况下 daemon 只监听数据根内的 Unix domain socket，不打开 TCP 端口；远程访问不属于默认部署。

每个数据根只运行一个 daemon。数据根内的文件锁让第二个实例立即失败，退出码为 6，并输出当前持有者的 PID。进程托管交给平台的服务管理器（macOS 用 launchd，Linux 用 systemd），不自行实现 double-fork 守护化。

## crate 分层

| crate | 职责 | 允许依赖 |
|---|---|---|
| `rsia-protocol` | 线协议信封、方法、通知、标识、事件、错误码 | 无 |
| `rsia-client` | 客户端 SDK 与 socket 传输 | protocol |
| `rsia-extension` | Seam trait，以及工具、MCP 宿主、WASM 与 skill | protocol |
| `rsia-core` | 内核：会话、回合、循环、上下文管道、权限、预算 | protocol、extension |
| `rsia-storage` | 事件日志、SQLite 索引、blob、快照 | core、protocol |
| `rsia-provider` | OpenAI 兼容的 Provider 适配器与流式解码 | extension、core、protocol |
| `rsia-testkit` | 内存传输、脚本化 Provider、临时数据根 | 全部 crate，仅作为 dev-dependency |
| `rsia-daemon` | daemon 库与服务入口 | 全部后端 crate |
| `rsia-cli` | `rsia` 二进制：参数解析与终端界面 | client、protocol、daemon（仅 daemon 子命令） |

依赖只有一个方向。protocol crate 是纯类型，不依赖任何内部 crate；扩展 seam 由内核调用，绝不反向依赖内核；存储层实现内核声明的 trait；provider crate 是唯一与模型端点通信的模块；daemon 把各部分装配起来。workspace 边界检查会在以下情况让构建失败：某个 crate 依赖了它那一行不允许的东西、workspace 成员未登记，或 testkit 出现在普通依赖中。

客户端不内置内核。CLI 链接 daemon crate 只是为了让 `rsia daemon run` 和 `rsia daemon gc` 能在进程内执行；内核与存储代码经由这个库路径进入，而不是在客户端里放一份副本。TUI 只渲染事件、发送输入，从不打开数据库，也不自己运行推理循环。

## 数据根

所有持久状态都放在一个数据根下，由 `--root` 指定或使用平台默认路径。数据根包含 socket、锁文件、事件日志、SQLite 索引、blob、快照、配置，以及凭据引用。

- 事件日志是事实来源：每个会话按段追加 JSONL，写入刷盘之后才返回成功。
- SQLite 索引用于加速列表和查找。它总能从事件日志重建，永远不是权威。
- blob 按内容哈希寻址，存放在哈希前缀对应的子目录下。
- 快照是清单加内容寻址的引用；回滚只切换指针，不改写历史。
- 凭据不存放在这里。Provider 密钥保存在系统 keychain 中，数据根只保存对它们的引用。

`rsia init` 写入配置并注册一个 workspace。`rsia config apply` 以新的 generation 把变更发布给 daemon，因此已保存的配置与已生效的配置是两个可分别查看的状态。

## 一次 Turn 的全过程

1. 客户端通过 socket 发送 `turn.start`。网关校验会话附着关系与 workspace 绑定，随后内核追加 `turn.start` 事件。
2. 上下文管道按固定顺序从系统指令、workspace 文件、记忆和近期对话构建 Segment。每个 Segment 都受 token 预算约束，截断是确定性的，结果作为本次 Turn 的上下文快照保存。
3. 循环调用 Provider 并流式接收响应。文本增量到达时立即作为 `message` 事件落盘，因此即使 Turn 被中断，磁盘上也保留了完整的前缀。
4. 模型请求工具时，调用进入工具包装层：校验 schema、检查能力、审批、在沙箱中执行、截断输出、脱敏、写审计、签发回执。结果作为工具消息返回循环。
5. 循环一直进行到模型停止、预算耗尽或 Turn 被取消。内核追加 `turn.end` 事件，更新索引，客户端按 `seq` 收到完整的事件序列。

中途断开的客户端可以重新连接，并从最后收到的序号继续。daemon 继续工作；Turn 并不绑定到发起它的那个连接。

## 不可变内核边界

agent 可以修改配置、记忆和产出物，但不能修改内核。agent 对自身行为的每一次修改都走同一条受控路径：写入候选，对照已记录的基线进行评估，如果结果更差或未通过校验就回滚。

以下内容在运行时对 agent 不可及：

- 内核源码与正在运行的二进制；
- 权限规则、沙箱配置和资源上限；
- 评估器定义及其阈值；
- 渠道授权与晋升规则；
- 日志脱敏与保留策略；
- 审计记录与回滚机制；
- 密钥存储以及任何跨 agent 授权。

正是这条边界让自我修改可以安全尝试：判断一项修改是否可接受的机制，本身不属于被修改的对象。

## 相关页面

- [安全模型](/zh-CN/guide/security-model)
- [会话与回合](/zh-CN/guide/sessions-and-turns)
- [工具与 MCP](/zh-CN/guide/tools-and-mcp)
