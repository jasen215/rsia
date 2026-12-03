---
title: 安装
description: 在 macOS 或 Linux 上下载并安装 rsia 安装包，把可执行文件加入 PATH，并验证安装结果。
---

# 安装

rsia v1 为 macOS 与 Linux 提供安装包。每次发布都会构建四个 target。Windows 只有 CI 里的编译门禁，v1 没有 Windows 运行时安装包。

## 一行安装

安装当前平台的最新稳定版：

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | sh
```

用 `RSIA_VERSION` 固定版本或安装预发布：

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | RSIA_VERSION=v0.1.0 sh
```

脚本会探测平台，下载对应安装包与发布清单 `SHA256SUMS`，校验后运行包内安装器。它把 `rsia` 写进 `${RSIA_INSTALL_DIR:-${PREFIX:-$HOME/.local}/bin}`。下面的手动步骤是备选路径。

## 选择安装包

| 平台 | Target | 资产名 |
|---|---|---|
| macOS (Apple Silicon) | `aarch64-apple-darwin` | `rsia-<version>-macos-arm64.tar.gz` |
| macOS (Intel) | `x86_64-apple-darwin` | `rsia-<version>-macos-amd64.tar.gz` |
| Linux (x86_64) | `x86_64-unknown-linux-gnu` | `rsia-<version>-linux-amd64.tar.gz` |
| Linux (arm64) | `aarch64-unknown-linux-gnu` | `rsia-<version>-linux-arm64.tar.gz` |

## 下载

打开发布版页面，下载与你平台和 target 对应的资产：

<https://github.com/jasen215/rsia/releases/latest>

文件名里带有发布版本号。在下面的命令中，把 `<version>` 换成你下载的文件里的版本号。

如果这个页面是空的，说明仓库还没有稳定版发布。latest 页面从不列出预发布版本，请打开 <https://github.com/jasen215/rsia/releases> 手动选择一个 tag。

每次发布还会提供一个 `SHA256SUMS` 清单。把清单和安装包下载到同一目录，安装前用清单里对应的一行核对安装包：

```bash
# Linux
grep -E '^[0-9a-f]{64} [ *]rsia-<version>-<platform>-<arch>.tar.gz$' SHA256SUMS | sha256sum -c -
# macOS
grep -E '^[0-9a-f]{64} [ *]rsia-<version>-<platform>-<arch>.tar.gz$' SHA256SUMS | shasum -a 256 -c -
```

如果同一目录里有该版本的全部安装包，也可以一次校验：Linux 用 `sha256sum -c SHA256SUMS`，macOS 用 `shasum -a 256 -c SHA256SUMS`。

## 安装

每个安装包都是一个 tarball，内含 `rsia` 可执行文件与 `install.sh` 脚本。解包、进入解包目录、运行脚本即可。上面的标签页会按 target 切换对应的资产。

::: code-group

```bash [macOS (Apple Silicon)]
tar xzf rsia-<version>-macos-arm64.tar.gz
cd rsia-<version>-macos-arm64
./install.sh
rsia --version
```

```bash [macOS (Intel)]
tar xzf rsia-<version>-macos-amd64.tar.gz
cd rsia-<version>-macos-amd64
./install.sh
rsia --version
```

```bash [Linux (x86_64)]
tar xzf rsia-<version>-linux-amd64.tar.gz
cd rsia-<version>-linux-amd64
./install.sh
rsia --version
```

```bash [Linux (arm64)]
tar xzf rsia-<version>-linux-arm64.tar.gz
cd rsia-<version>-linux-arm64
./install.sh
rsia --version
```

:::

`install.sh` 会把 `rsia` 可执行文件复制到 `${PREFIX:-$HOME/.local}/bin`，然后运行 `rsia --version` 做检查。它不从源码构建、不下载任何东西、不创建数据目录，也不注册服务。

## 把可执行文件加入 PATH

如果安装目录不在你的 `PATH` 里，脚本会打印需要添加的那一行。默认位置是 `$HOME/.local/bin`：

```bash
export PATH="$HOME/.local/bin:$PATH"
```

把这一行加到你的 shell 配置文件里，新的 shell 就会生效。如果你在运行安装脚本时设置了 `PREFIX`，请改用那个前缀下的 `bin` 目录。

## 验证

```bash
rsia --version
```

会打印一行以 `rsia` 开头、后接版本号的内容。如果这里报错，说明安装没有完成；回到解包目录重新运行 `install.sh`。

## macOS：未签名的可执行文件

v1 的可执行文件没有代码签名，也没有经过公证。首次运行时 macOS 可能会拦截它，并要求你在系统设置里允许。允许你安装的这个可执行文件，然后再次运行 `rsia --version`。

## 升级

重跑一行安装会升级到最新稳定版；用 `RSIA_VERSION` 指定旧 tag 即可回滚。手动路径是下载新发布中同一 target 的资产并再次运行 `./install.sh`。两种方式都会覆盖安装目录里的可执行文件。

确认新版本：

```bash
rsia --version
```

如果后台服务正在运行，需要重启它才会使用新的可执行文件。先停掉服务：

```bash
rsia daemon stop
```

下一条交互式命令会重新启动它，你也可以运行 `rsia service install` 来启动已安装的用户服务单元。

## 下一步

继续阅读[快速上手](/zh-CN/getting-started/quick-start)，安装服务、配置 rsia，并跑通第一个回合。
