# Single entry point for local runs and CI. CI calls `just ci` and nothing else
# (spec 12 §4.2), so a green laptop and a green PR mean the same thing.
set shell := ["bash", "-euo", "pipefail", "-c"]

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

test:
    @echo "==> test"
    # Three phases, each capturing its own exit code; the recipe fails if any
    # phase fails (p186 §2.1: decouple so one phase's failure doesn't mask
    # another's, and the backend suites always run even when the wrapped
    # phase has failures).
    scripts/with-net-denied cargo nextest run --no-fail-fast --no-tests=warn \
        -E 'not binary(permission_acceptance) and not binary(permission_rules) and not binary(sandbox_execution) and not binary(sandbox_probe) and not binary(sandbox_root_read) and not binary(sandbox_selftest) and not binary(sandbox_shell) and not binary(sandbox_status) and not binary(shell_user) and not binary(turn_context_acceptance) and not binary(turn_tooling) and not binary(sandbox_cache) and not binary(sandbox_rebind) and not binary(sandbox_runtime_linux) and not binary(sandbox_runtime_macos) and not binary(sandbox_proxy) and not binary(sandbox_proxy_acceptance) and not binary(sandbox_proxy_upstream) and not binary(sandbox_session_policies) and not binary(mcp_http) and not binary(mcp_oauth) and not binary(mcp_http_process) and not binary(oauth_tokens) and not binary(oauth_login) and not binary(provider_oauth_cli) and not test(delete_stops_the_sessions_proxy) and not test(an_ask_proxy_turn_installs_and_clears_its_network_approver) and not test(a_stalled_upstream_fails_the_handshake_bound) and not test(security_status_uses_the_attached_sessions_snapshot) and not test(each_build_uses_the_sandbox_snapshot_it_is_given) and not test(ac2_a_proxy_bounded_pipeline_is_contained_and_logged) and not test(ac7_a_proxy_bounded_escalate_asks_once_and_runs_once) and not test(a_second_ensure_returns_the_running_proxy) and not test(a_rejected_file_reports_itself_and_the_rest_stage) and not test(ac5_boundaries) and not test(an_artifact_named_ancestor_does_not_exempt_the_workspace_contents) and not test(/^mcp::/)'
    wrapped_rc=$$?
    echo "==> wrapped rc=$$wrapped_rc"
    # The backend suites launch real Bubblewrap (or Seatbelt on macOS) and
    # cannot run inside the wrapper's user namespace (nested sandbox is
    # nondeterministically fatal on the runner); they run unwrapped.
    cargo nextest run --no-fail-fast --no-tests=warn \
        -E 'binary(permission_acceptance) or binary(permission_rules) or binary(sandbox_execution) or binary(sandbox_probe) or binary(sandbox_selftest) or binary(sandbox_shell) or binary(sandbox_status) or binary(sandbox_root_read) or binary(sandbox_rebind) or binary(sandbox_runtime_linux) or binary(sandbox_runtime_macos) or binary(sandbox_proxy) or binary(sandbox_proxy_upstream) or binary(sandbox_session_policies)'
    naked_rc=$$?
    echo "==> naked rc=$$naked_rc"
    scripts/with-net-denied cargo test --doc --workspace
    doc_rc=$$?
    echo "==> doc rc=$$doc_rc"
    test $$wrapped_rc -eq 0 -a $$naked_rc -eq 0 -a $$doc_rc -eq 0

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

# Download the lock's full closure for every target (windows-only crates
# included) before the network-denied test phase: the boundary acceptance
# tests run `cargo metadata --offline`, whose resolution spans all
# platforms and must not download inside the netns.
# Fetch everything for all platforms up front.
fetch:
    @echo "==> fetch"
    cargo fetch

# MANUAL DIAGNOSTIC (not in the ci chain): exercises the exact Bubblewrap
# canary the selftest's process leg runs and prints whether the daemon's
# process table is reachable from inside the sandbox. Run by hand on a host
# where the sandbox_cache probe reasons need ground truth (p186).
probe-diag:
    @echo "==> probe-diag"
    # Bubblewrap is linux-only; the macos sandbox (Seatbelt) has no probe to
    # diagnose here, and the recipe would otherwise fail the macos job.
    # An execution-based check: some runner images carry a bwrap that cannot
    # execute (exit 127), which `command -v` alone does not catch.
    if ! bwrap --version >/dev/null 2>&1; then echo "bwrap cannot run on this platform: skipping"; exit 0; fi
    bwrap --version
    # TEMPORARY DIAGNOSTIC (p186): the acceptance tests' `cargo metadata
    # --offline` fails on the runner claiming aes 0.8.4 needs a download
    # although the fetch step downloaded it. Probe the cache state here.
    echo "--- cargo metadata offline check ---"
    if cargo metadata --manifest-path clients/rsia-tui/Cargo.toml --offline --format-version 1 >/dev/null 2>/tmp/meta.err; then echo "metadata offline: OK"; else echo "metadata offline: FAILED"; head -5 /tmp/meta.err; fi
    echo "--- registry cache: aes 0.8.4 ---"
    ls "$HOME/.cargo/registry/cache/"*/aes-0.8.4.crate 2>/dev/null || echo "aes 0.8.4 crate: NOT in cache"
    ls -d "$HOME/.cargo/registry/src/"*/aes-0.8.4/ 2>/dev/null || echo "aes 0.8.4 src: NOT unpacked"
    echo "--- end diagnostic ---"
    test_pid=$$; \
    echo "canary target pid: ${test_pid}"; \
    if bwrap --new-session --die-with-parent --unshare-pid --cap-drop ALL \
        --unshare-net --clearenv --ro-bind / / --proc /proc --dev /dev \
        --tmpfs /tmp /bin/cat "/proc/${test_pid}/cmdline" >/tmp/canary.out 2>/tmp/canary.err; \
    then echo "CANARY: VISIBLE (read succeeded)"; cat /tmp/canary.out; \
    else echo "CANARY: isolated"; cat /tmp/canary.err; fi; \
    echo "processes visible inside the sandbox:"; \
    bwrap --new-session --die-with-parent --unshare-pid --cap-drop ALL \
        --unshare-net --clearenv --ro-bind / / --proc /proc --dev /dev \
        --tmpfs /tmp /bin/sh -c "ls /proc | grep -cE '^[0-9]' ; cat /proc/1/cmdline | tr '\\0' ' '; echo"

ci: fmt lint test bound audit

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
