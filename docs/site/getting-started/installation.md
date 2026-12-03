---
title: Installation
description: Download and install an rsia package on macOS or Linux, put the binary on your PATH, and verify the install.
---

# Installation

rsia v1 ships packages for macOS and Linux. Every release builds four targets. Windows has a compile gate in CI only and no runtime package in v1.

## One-line install

Install the latest release for your platform:

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | sh
```

Pin a version, or install a prerelease, with `RSIA_VERSION`:

```bash
curl -fsSL https://raw.githubusercontent.com/jasen215/rsia/main/scripts/install.sh | RSIA_VERSION=v0.1.0 sh
```

The script detects your platform, downloads the matching package and the release's `SHA256SUMS` manifest, verifies the package against it, and runs the packaged installer. It writes `rsia` to `${RSIA_INSTALL_DIR:-${PREFIX:-$HOME/.local}/bin}`. The manual steps below are the alternative path.

## Choose your package

| Platform | Target | Asset |
|---|---|---|
| macOS (Apple Silicon) | `aarch64-apple-darwin` | `rsia-<version>-macos-arm64.tar.gz` |
| macOS (Intel) | `x86_64-apple-darwin` | `rsia-<version>-macos-amd64.tar.gz` |
| Linux (x86_64) | `x86_64-unknown-linux-gnu` | `rsia-<version>-linux-amd64.tar.gz` |
| Linux (arm64) | `aarch64-unknown-linux-gnu` | `rsia-<version>-linux-arm64.tar.gz` |

## Download

Open the releases page and download the asset that matches your platform and target:

<https://github.com/jasen215/rsia/releases/latest>

The file name contains the release version. In the commands below, replace `<version>` with the version of the file you downloaded.

If that page is empty, the repository has no stable release yet. The latest page never lists prereleases, so open <https://github.com/jasen215/rsia/releases> and pick a tag explicitly.

Every release also publishes a `SHA256SUMS` file. Download it and the package into the same directory, then verify your package against its line before installing:

```bash
# Linux
grep -E '^[0-9a-f]{64} [ *]rsia-<version>-<platform>-<arch>.tar.gz$' SHA256SUMS | sha256sum -c -
# macOS
grep -E '^[0-9a-f]{64} [ *]rsia-<version>-<platform>-<arch>.tar.gz$' SHA256SUMS | shasum -a 256 -c -
```

With every package from the release in one directory, `sha256sum -c SHA256SUMS` (Linux) or `shasum -a 256 -c SHA256SUMS` (macOS) checks all of them at once.

## Install

Each package is a tarball with a `rsia` executable and an `install.sh` script. Unpack it, change into the unpacked directory, and run the script. The tab selects the asset for your target.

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

`install.sh` copies the `rsia` executable into `${PREFIX:-$HOME/.local}/bin` and then runs `rsia --version` to check it. It does not build from source, download anything, create a data directory, or register a service.

## Put the binary on your PATH

If the install directory is not on your `PATH`, the script prints the line you need. The default location is `$HOME/.local/bin`:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Add that line to your shell profile so it applies to new shells. If you set `PREFIX` when running the installer, use that prefix's `bin` directory instead.

## Verify

```bash
rsia --version
```

prints a line that starts with `rsia` followed by the version. An error here means the install did not complete; rerun `install.sh` from the unpacked package.

## macOS: unsigned binaries

v1 binaries are not code-signed and not notarized. On first run, macOS may block the executable and ask you to allow it in System Settings. Allow the binary you installed, then run `rsia --version` again.

## Upgrade

Rerun the one-line command to upgrade to the latest release. Pin an older tag with `RSIA_VERSION` to roll back. The manual path downloads the asset for the same target from the new release and runs `./install.sh` again. Both replace the binary in the install directory.

Confirm the new version:

```bash
rsia --version
```

If the background service is running, restart it so it uses the new binary. Stop it first:

```bash
rsia daemon stop
```

The next interactive command starts it again, or you can run `rsia service install` to start the installed user service unit.

## Next steps

Continue with [Quick start](/getting-started/quick-start) to install the service, configure rsia, and run your first turn.
