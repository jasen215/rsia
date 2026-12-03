---
title: Provider 与模型
description: 配置 OpenAI 兼容的 Provider，安全保存凭据，选择默认模型，并用 rsia 验证连接是否可用。
---

# Provider 与模型

rsia 通过 OpenAI 兼容的 HTTP 端点访问模型。Provider 是一套有名字的连接：一个 base URL、
一个可选凭据，以及一组带预算上限的模型。一个 Provider 和一个模型组成部署默认对，新的回合
默认使用它。

## OpenAI 兼容的 Provider

rsia 的 Provider 使用 OpenAI chat-completions 的请求与响应形状，包括基于 server-sent
events 的流式响应。base URL 是 API 根地址，带版本前缀，末尾不加斜杠。兼容选项用于吸收
真实端点之间的差异，例如输出上限放在哪个字段，或者推理文本以什么形式返回。

你可以把 rsia 指向托管服务、网关，或任何实现同一套 API 的本地服务。Provider 的定义不依赖
厂商名字，只依赖线上的实际行为。

## 配置所在位置

Provider 与默认对写在 rsia 数据根下的 `config.toml` 中：

```toml
[model]
default_provider = "openrouter"
default_model = "deepseek/deepseek-chat"

[[providers]]
provider_id = "openrouter"
kind = "openai_compatible"
base_url = "https://openrouter.ai/api/v1"
secret_ref = "keychain:openrouter"
timeouts = { total_ms = 600000 }

[[providers.models]]
model = "deepseek/deepseek-chat"
label = "DeepSeek Chat"
context_window = 131072
max_output_tokens = 8192
capabilities = ["tools"]
```

每个 Provider 有一个稳定 id，最长 64 个字符，只含小写字母、数字、下划线和连字符，并以
小写字母或数字开头。每个模型行声明上下文窗口与输出上限；这些值是客户端预算的输入，而不是
请求发出时临时猜测的数字。Provider 与模型的修改在回合边界读取，因此一次编辑只影响下一个
回合，绝不影响正在执行的回合。

## 凭据

Provider 的 `secret_ref` 指定凭据从哪里取。推荐目标是操作系统 keychain，写作
`keychain:<provider-id>`。在没有可用 keychain 的机器上，rsia 可以改为写入自带的加密凭据
存储，引用形式为 `store:providers/<provider-id>`。引用只有这两种形式，凭据值本身永远不写
进 `config.toml`。

密钥不应出现在 `config.toml`、日志、事件或错误信息中。配置只保存引用。接受密钥的命令不会
把值打印回来；内联值可以省略，改用掩码输入。

## 管理 Provider

列出已配置的 Provider，或浏览内置模板目录：

```bash
rsia provider list
rsia provider list --template
```

从模板创建 Provider。`--model` 必填；`custom` 需要手写 base URL：

```bash
rsia provider add <template-id> --model <model>
rsia provider add <template-id> --model <model> --api-key
rsia provider add <template-id> --model <model> --from-env OPENROUTER_API_KEY
rsia provider add custom --base-url https://api.example.com/v1 --model <model>
rsia provider add <template-id> --model <model> --set-default
```

`--api-key` 后面省略值时会进入不回显的输入。把值直接写在命令行里会进入 shell 历史，因此
优先使用 `--from-env` 或交互输入。`--no-secret` 用于记录无需凭据的端点。`--store` 改为
写入加密存储而不是 keychain。`--set-default` 会在同一步里更新 `[model]` 默认对。

认证。`provider login` 启动 OAuth 流程并保存得到的会话，适用于使用 OAuth 而不是静态密钥
的端点：

```bash
rsia provider login <provider-id>
rsia provider login <provider-id> --device
```

轮换静态凭据而不改动定义：

```bash
rsia provider set-key <provider-id>
rsia provider set-key <provider-id> --from-env OPENROUTER_API_KEY
```

`login` 是 OAuth：它打开浏览器或使用设备码流程，写入一份令牌束。`set-key` 是静态凭据
轮换：它替换 Provider 既有 `secret_ref` 指向的存储值，保持 Provider 定义不变。API key 变化
时用 `set-key`；端点签发 OAuth 令牌时用 `login`。

用一次真实请求验证连接：

```bash
rsia provider test
rsia provider test --provider <provider-id> --model <model>
```

选择部署默认对：

```bash
rsia provider default <provider-id> --model <model>
```

删除定义，或单独清理凭据：

```bash
rsia provider logout <provider-id>
rsia provider clear-key <provider-id>
rsia provider remove <provider-id>
```

`logout` 删除已保存的 OAuth 会话。`clear-key` 幂等地删除已保存的凭据，本来就没有存储值时
执行也会成功。`remove` 删除 Provider 定义并一并清除其凭据。`logout` 与 `clear-key` 作用于
该 Provider 已经记录的引用，不会重写定义。

## 选择模型

`[model]` 中的默认对是解析“未指定模型”的唯一位置。没有点名 Provider 或模型的回合使用这对
值。模型行是上下文窗口与输出上限的权威来源，因此缺少上限的模型无法参与预算。

Provider 配置在应用时校验。未知键、重复的 Provider id 或格式错误的 base URL 会被拒绝，
而不是被忽略；这样拼写错误不会悄悄创建一个没人读取的 Provider。

## 检查安装状态

`rsia provider test` 发送一条短请求并打印结论：端点是否响应、耗时多少、报告的 token 用量，
以及响应为什么结束。如果测试失败，`rsia doctor` 会检查数据根、配置、凭据存储和 daemon
socket，每项失败都会给出可以直接执行的下一步命令。

无需凭据的端点可以只定义 Provider、不配置凭据。如果端点需要凭据而凭据缺失，失败会在请求
时以授权错误出现，而不会静默改用另一个 Provider。
