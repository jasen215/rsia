# Changelog

## 0.1.0 — 2026-12-03

Protocol version: 1.0. Breaking changes: none.

- First release. Install packages (tarball + install.sh) for aarch64-apple-darwin,
  x86_64-apple-darwin, x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu. Assets are named
  `rsia-<version>-macos-arm64.tar.gz`, `rsia-<version>-macos-amd64.tar.gz`,
  `rsia-<version>-linux-amd64.tar.gz`, and `rsia-<version>-linux-arm64.tar.gz`.
- README quick start (install → init → ask → replay), SECURITY.md, the error-code manual
  (`docs/error-codes.md`), and the doctor checklist (`docs/doctor-checks.md`).
- `rsia doctor` gains the `disk` and `version` checks; every failure names a copyable command.
