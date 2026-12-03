# Single entry point for local runs and CI. CI calls `just ci` and nothing else
# (spec 12 §4.2), so a green laptop and a green PR mean the same thing.
set shell := ["bash", "-euo", "pipefail", "-c"]
# Windows recipes run in the native shell: a `just` child process cannot assume
# Git Bash is on PATH on a Windows runner.
set windows-shell := ["cmd.exe", "/c"]

default:
    @just --list

fmt:
    @echo "==> fmt"
    cargo fmt --all -- --check

lint:
    @echo "==> lint"
    cargo clippy --all-targets -- -D warnings
    cargo clippy -p xtask --all-targets -- -D warnings
    # Production targets only. Clippy's `allow-*-in-tests` covers `#[cfg(test)]`
    # modules but not `tests/` crates, so the panic gate would otherwise flag
    # every assertion in the integration suite. See AGENTS.md "Rust conventions".
    cargo clippy --lib --bins -- -D warnings -D clippy::panic

# Tests that must run outside the network-denial wrapper. Add a new entry to
# exactly one of the two groups below and write the reason; never mask an
# environment dependency with a by-name exclusion again (p189 §3.1).
# A. Real sandbox backends: nested bwrap/Seatbelt hangs on the runners.
naked_backend := 'binary(sandbox_execution) or binary(sandbox_probe) or binary(sandbox_selftest) or binary(sandbox_shell) or binary(sandbox_root_read) or binary(sandbox_rebind) or binary(sandbox_runtime_linux) or binary(sandbox_runtime_macos)'
# B. Loopback and session processes: the wrapper denies every IP, while the
# MCP/OAuth/daemon acceptance suites need host loopback.
# `mcp::{host,http,oauth}` is the loopback set; the other `mcp::*` tests are
# pure unit tests and stay inside the wrapper (p189 §3.1).
naked_loopback := 'binary(permission_acceptance) or binary(permission_rules) or binary(shell_user) or (package(rsia-daemon) & binary(turn_context_acceptance)) or binary(turn_tooling) or binary(sandbox_proxy) or binary(sandbox_proxy_upstream) or binary(sandbox_session_policies) or binary(sandbox_proxy_acceptance) or binary(mcp_http) or binary(mcp_http_process) or binary(mcp_oauth) or binary(oauth_login) or binary(oauth_tokens) or binary(provider_oauth_cli) or test(delete_stops_the_sessions_proxy) or test(a_stalled_upstream_fails_the_handshake_bound) or test(security_status_uses_the_attached_sessions_snapshot) or test(a_second_ensure_returns_the_running_proxy) or test(/^mcp::(host|http|oauth)::/)'
naked := naked_backend + ' or ' + naked_loopback
# The two phases are complements by construction. The test recipe and the gate
# both consume these variables, so the gate validates the filters that run.
phase_wrapped := 'not (' + naked + ')'
phase_naked := naked

# Static selection gate (p189 §3.1): `--no-tests=fail` only notices a whole
# phase that selects nothing, not a renamed binary, an ambiguous duplicate,
# or a binary that neither phase covers.
test-selection:
    @echo "==> test-selection"
    cargo xtask check-test-selection --naked '{{naked}}' --stage1 '{{phase_wrapped}}' --stage2 '{{phase_naked}}'

test:
    #!/usr/bin/env bash
    # Three test phases (p186 §2.1; the closed selection is p189 §3.1): each
    # phase captures its own exit code, so a failure in one never hides the
    # other; both nextest phases derive from one `naked` set and are its
    # complements, and `--no-tests=fail` fails an empty phase immediately.
    set -u
    echo "==> test"

    # Phase one: everything outside `naked`, inside the network-denial wrapper.
    scripts/with-net-denied cargo nextest run --no-fail-fast --no-tests=fail \
        -E '{{phase_wrapped}}'
    wrapped_rc=$?
    echo "==> wrapped rc=$wrapped_rc"

    # Phase two: `naked`, unwrapped (nested sandboxes are not reliably fatal on runners).
    cargo nextest run --no-fail-fast --no-tests=fail \
        -E '{{phase_naked}}'
    naked_rc=$?
    echo "==> naked rc=$naked_rc"

    # Phase three: documentation tests.
    scripts/with-net-denied cargo test --doc --workspace
    doc_rc=$?
    echo "==> doc rc=$doc_rc"

    if [ "$wrapped_rc" -ne 0 ] || [ "$naked_rc" -ne 0 ] || [ "$doc_rc" -ne 0 ]; then
        echo "==> test failed: wrapped=$wrapped_rc naked=$naked_rc doc=$doc_rc" >&2
        exit 1
    fi
    echo "==> all test phases passed"

net-negative:
    @echo "==> net-negative"
    scripts/net-negative

bound:
    @echo "==> bound"
    cargo xtask check-boundaries

audit:
    @echo "==> audit"
    cargo deny check licenses bans sources
    cargo machete

# The declared MSRV gets its own verification: CI installs exactly this
# toolchain (see the msrv job in .github/workflows/ci.yml) and this recipe
# compiles the workspace on it. Keep the version in sync with `rust-version`
# in Cargo.toml. `--locked` also proves Cargo.lock itself resolves at the MSRV.
msrv:
    @echo "==> msrv"
    RUSTUP_TOOLCHAIN=1.93.0 cargo check --workspace --all-targets --locked

# Windows product build: the required gate. This is a host build, so it only
# proves Windows when it runs on windows-latest; on unix it builds the host.
windows-build:
    @echo "==> windows-build"
    cargo build --workspace --locked

# Windows test-surface compile report: advisory only, never required. It checks
# every target without linking, so a failing test can be reported without
# aborting the whole run.
windows-test-compile:
    @echo "==> windows-test-compile"
    cargo check --workspace --all-targets --keep-going --locked

# Download the lock's full closure for every target (windows-only crates
# included). `cargo clippy --all-targets` already pulls most dev-deps, so this
# is not what makes the network-denied phase stop downloading: it closes the
# cross-platform lock closure that `cargo metadata --offline` (the boundary
# acceptance tests) resolves for the host graph. Never called by `just test`,
# so offline development keeps working.
fetch:
    @echo "==> fetch"
    cargo fetch

ci: fmt lint fetch test-selection test bound audit installer

installer:
    @echo "==> installer"
    bash scripts/tests/install-test.sh

docs_site := "docs/site"

# Official site (docs/site). Node and pnpm are prerequisites for these
# recipes only; `just ci` and the Rust gates never depend on them.
docs-install:
    @echo "==> docs-install"
    pnpm --dir {{docs_site}} install --frozen-lockfile

docs-build:
    @echo "==> docs-build"
    pnpm --dir {{docs_site}} docs:build

docs-check:
    @echo "==> docs-check"
    pnpm --dir {{docs_site}} docs:check

docs: docs-install docs-build docs-check

docs-dev: docs-install
    @echo "==> docs-dev"
    pnpm --dir {{docs_site}} docs:dev

# Step 1 — release transaction: stamp Cargo.toml + CHANGELOG <date> and commit
# on the current branch. Run it on a branch cut from up-to-date `main`
# (rule 12: the transaction goes through a PR like any other change). After the
# PR merges, run `just release-tag <version>` on updated `main`.
release version *args:
    #!/usr/bin/env bash
    set -euo pipefail
    ver="{{version}}"
    echo "==> release v${ver}"
    if ! [[ "${ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "version must be X.Y.Z, got: ${ver}" >&2; exit 1
    fi
    if ! git diff --quiet || ! git diff --cached --quiet; then
      echo "working tree not clean; commit or stash first" >&2; exit 1
    fi
    RELEASE_VER="${ver}" perl -pi -e \
      'if (!$done && /^version = "/) { s/^version = "[^"]*"/version = "$ENV{RELEASE_VER}"/; $done = 1 }' \
      Cargo.toml
    today="$(date +%F)"
    if grep -q "^## ${ver} — <date>" CHANGELOG.md; then
      TODAY="${today}" RELEASE_VER="${ver}" perl -pi -e \
        's/^## (\Q$ENV{RELEASE_VER}\E) — <date>$/## $1 — $ENV{TODAY}/' \
        CHANGELOG.md
    elif grep -q "^## ${ver} — ${today}" CHANGELOG.md; then
      echo "CHANGELOG ${ver} already dated"
    else
      echo "warning: no CHANGELOG section for ${ver}; notes rely on generate_release_notes" >&2
    fi
    if [ -n "$(git status --porcelain -- Cargo.toml CHANGELOG.md)" ]; then
      git add Cargo.toml CHANGELOG.md
      git commit -m "chore: release v${ver}"
    else
      echo "Cargo.toml/CHANGELOG already stamped for ${ver}"
    fi
    if [[ "{{args}}" == *--push* ]]; then
      git push -u origin HEAD
      echo "==> branch pushed; open the PR, merge it, then run: just release-tag ${ver}"
    else
      echo "==> stamped on $(git branch --show-current); open the PR, merge it, then run: just release-tag ${ver}"
    fi

# Step 2 — tag the merged release on updated `main` and push the tag. The tag
# push triggers release.yml; branch protection guards refs/heads/main only, so
# a tag push is not blocked.
release-tag version:
    #!/usr/bin/env bash
    set -euo pipefail
    ver="{{version}}"
    echo "==> release-tag v${ver}"
    if ! git diff --quiet || ! git diff --cached --quiet; then
      echo "working tree not clean" >&2; exit 1
    fi
    branch="$(git branch --show-current)"
    if [ "${branch}" != "main" ]; then
      echo "run on main after the release PR merges (current: ${branch})" >&2; exit 1
    fi
    stamped="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)"
    if [ "${stamped}" != "${ver}" ]; then
      echo "Cargo.toml is ${stamped}, not ${ver}; merge the release PR first" >&2; exit 1
    fi
    if git rev-parse -q --verify "refs/tags/v${ver}" >/dev/null; then
      [ "$(git rev-parse "v${ver}^{}")" = "$(git rev-parse HEAD)" ] \
        || { echo "tag v${ver} points at another commit" >&2; exit 1; }
    else
      git tag "v${ver}"
    fi
    git push origin "v${ver}"
    echo "==> v${ver} pushed; validate gates the build in release.yml"

provider-smoke:
    @echo "==> provider-smoke"
    cargo nextest run -p rsia-provider --run-ignored only real_endpoint

provider-keychain-smoke:
    @echo "==> provider-keychain-smoke"
    cargo nextest run -p rsia-provider --run-ignored only secret_keychain_real

# Remove incremental dirs and dead build artifacts (all rebuildable). The
# deps cleanup runs through `cargo xtask clean-gc` so the hash-attribution
# logic lives in one place.
clean-cache:
    @echo "==> clean-cache"
    rm -rf "${CARGO_TARGET_DIR:-target}/debug/incremental"
    cargo xtask clean-gc
    du -sh "${CARGO_TARGET_DIR:-target}" 2>/dev/null || true
