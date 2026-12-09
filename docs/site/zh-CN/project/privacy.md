---
title: 隐私
description: rsia 文档站收集什么、如何使用 Google Tag Manager、主题偏好与搜索如何在本地工作，以及 GitHub Pages 如何处理托管访问日志。
---

# 隐私

本站是静态文档站。页面在构建时预先生成，以普通文件形式提供，没有应用服务器、没有账号系统，也没有表单。

## 分析统计

本站使用 Google Analytics 4（测量 ID `G-YWVWR57BH5`）统计文档的使用情况。统计脚本从 `googletagmanager.com` 加载。Google Analytics 可能收到你访问的页面、来源页面、根据 IP 地址推算的大致位置以及交互事件，也可能在浏览器中写入或读取 cookie。

统计配置由本项目决定，Google 如何处理由此产生的数据由 Google 决定。详情见 [Google 隐私政策](https://policies.google.com/privacy)。如果不希望被统计，可以拦截 `googletagmanager.com` 或为本站禁用 JavaScript；页面仍以静态 HTML 形式提供。

## 本站不使用的东西

- 不做广告。
- 除上述统计脚本外，不加载第三方字体或嵌入内容。
- 没有账号系统、表单或邮件订阅。

除上述 Google Analytics 请求外，渲染页面不会发起第三方请求。

## 本地存储

VitePress 会记住你选择的是浅色还是深色主题。该偏好保存在浏览器的 `localStorage` 中，使用站点本地的键名。它不会被发送到任何地方，不是 cookie，清除站点数据即可删除。除此之外不持久化任何站点设置。

## 搜索

站内搜索使用随站点一起下发的本地索引。输入查询时，匹配在浏览器内针对已下载的索引完成。查询文本不会发送到服务器，也没有任何搜索服务提供方会收到它。

## 托管与访问日志

本站托管在 GitHub Pages 上。GitHub 作为托管方会记录对本站请求的访问日志，这些记录不在本项目的控制范围内。本页不声称“无日志”。GitHub 如何处理这些数据，请参阅 [GitHub 通用隐私声明](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement)。

## 指向其他站点的链接

页面会链接到 GitHub 上的发布、安全报告与源码。点击这类链接会前往由各自隐私政策管辖的站点。本站不会嵌入这些目标站点的内容。

## 变更

如果本站将来增加会改变上述任一陈述的功能，本页会在同一变更中更新。当前陈述描述的是从 `main` 分支构建出的站点。

## 相关页面

- [安全策略](/zh-CN/project/security)
- [安全模型](/zh-CN/guide/security-model)
