---
title: 变更日志
description: rsia 的发布说明在哪里查看。
---

# 变更日志

发布说明发布在 [GitHub Releases](https://github.com/jasen215/rsia/releases)。
每个版本列出变更并链接到对应 PR。

## 待发布

`session_budget` 中的输入 token、输出 token、工具调用次数和执行耗时达到正值限额时，
Turn 会以 `budget_exceeded` 结束。升级后，已有配置会在下一个 Turn 检查点生效，仍保留
80% 告警。省略某个维度或将其设为零，即可取消该维度的限制。
