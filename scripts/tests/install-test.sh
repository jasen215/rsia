#!/usr/bin/env bash
# Black-box tests for scripts/install.sh. Fake uname/sysctl/curl/wget plus
# fixture packages; assertions cover exit code, stdout/stderr, requests and the
# files left on disk.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SCRIPT="$ROOT/scripts/install.sh"
SH=$(command -v sh)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rsia-install-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

TESTS=(
    test_macos_arm64_success
    test_macos_intel
    test_rosetta
    test_linux_targets
    test_unsupported_platform
    test_missing_dependency
    test_version_from_env
    test_version_api_fallback
    test_version_unresolvable
    test_version_invalid
    test_prerelease
    test_asset_404
    test_checksum_mismatch
    test_checksum_missing
    test_checksum_entry_missing
    test_checksum_binary_marker
    test_checksum_similar_name
    test_checksum_invalid_hash
    test_checksum_first_match_wins
    test_package_failure
    test_reinstalling
    test_upgrade
    test_atomic_replace_changes_inode
    test_atomic_replace_while_running
    test_atomic_replace_keeps_old_when_staged_fails
    test_install_dir_with_space
    test_install_dir_not_bin
    test_release_matrix_assets
    test_download_flags_non_tty
    test_wget_fallback
    test_piped_script
)

if [ ! -f "$SCRIPT" ]; then
    for name in "${TESTS[@]}"; do
        printf 'FAIL %s: scripts/install.sh is missing\n' "$name"
    done
    exit 1
fi

fail=0
passed=0
failed=0
CASE=
CASE_NAME=
OUT=
ERR=
RC=
CASE_PATH=

t_fail() {
    printf 'FAIL %s: %s\n' "${CASE_NAME:-unknown}" "$*" >&2
    fail=1
}

assert_rc() {
    [ "${RC:-}" = "$1" ] || t_fail "expected rc $1, got ${RC:-none}"
}

assert_empty_stdout() {
    if [ -s "$OUT" ]; then
        t_fail "stdout is not empty: $(tr '\n' ' ' <"$OUT")"
    fi
}

contains() {
    [ -f "$2" ] && grep -qF -- "$1" "$2"
}

assert_stderr_has() {
    contains "$1" "$ERR" || t_fail "stderr missing '$1'"
}

assert_stderr_lacks() {
    if contains "$1" "$ERR"; then
        t_fail "stderr unexpectedly contains '$1'"
    fi
}

assert_log_has() {
    contains "$1" "${FAKE_LOG:-/nonexistent}" || t_fail "request log missing '$1'"
}

assert_log_lacks() {
    if contains "$1" "${FAKE_LOG:-/nonexistent}"; then
        t_fail "request log unexpectedly contains '$1'"
    fi
}

assert_no_esc() {
    if LC_ALL=C grep -q "$(printf '\033')" "$ERR"; then
        t_fail "stderr contains ESC bytes"
    fi
}

assert_no_cr() {
    if LC_ALL=C grep -q "$(printf '\r')" "$ERR"; then
        t_fail "stderr contains CR bytes"
    fi
}

assert_installed() {
    local bin="$RSIA_INSTALL_DIR/rsia" got
    if [ ! -x "$bin" ]; then
        t_fail "not executable: $bin"
        return
    fi
    got=$("$bin") || {
        t_fail "installed rsia failed"
        return
    }
    [ "$got" = "rsia $1" ] || t_fail "expected 'rsia $1', got '$got'"
}

assert_no_temp_files() {
    local stray
    [ -d "$RSIA_INSTALL_DIR" ] || {
        t_fail "missing install directory: $RSIA_INSTALL_DIR"
        return
    }
    stray=$(find "$RSIA_INSTALL_DIR" -maxdepth 1 -name '.rsia.tmp.*' -print) || {
        t_fail "cannot inspect $RSIA_INSTALL_DIR"
        return
    }
    [ -z "$stray" ] || t_fail "temporary files left behind: $stray"
}

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

file_inode() {
    case "$(uname -s)" in
        Darwin) stat -f %i "$1" ;;
        *) stat -c %i "$1" ;;
    esac
}

make_package() {  # make_package <assets-dir> <version> <asset> <fixture-bin-version>
    local v=$2 a=$3 binv=$4 stage="$WORK/pkg/rsia-$2-$3"
    mkdir -p "$stage"
    printf '#!/bin/sh\nprintf "rsia %s\\n"\n' "$binv" >"$stage/rsia"
    chmod +x "$stage/rsia"
    cp "$ROOT/install.sh" "$stage/install.sh"
    mkdir -p "$1"
    tar czf "$1/rsia-$v-$a.tar.gz" -C "$WORK/pkg" "rsia-$v-$a"
    printf '%s  %s\n' "$(hash_file "$1/rsia-$v-$a.tar.gz")" \
        "rsia-$v-$a.tar.gz" >>"$1/SHA256SUMS"
}

new_case() {
    CASE="$WORK/$1"
    mkdir -p "$CASE/bin" "$CASE/tmp" "$CASE/assets"
}

reset_env() {
    unset FAKE_LATEST FAKE_API FAKE_ASSETS FAKE_404 FAKE_LOG FAKE_ARGV_LOG \
        FAKE_OS FAKE_ARCH FAKE_ARM64 RSIA_VERSION RSIA_INSTALL_DIR PREFIX \
        NO_COLOR RSIA_NO_PROGRESS CASE_PATH 2>/dev/null || true
}

case_begin() {
    reset_env
    CASE_NAME=$1
    new_case "$1"
    mkdir -p "$CASE/home"
    export HOME="$CASE/home"
    export TMPDIR="$CASE/tmp"
}

run_case() {
    OUT="$CASE/stdout"
    ERR="$CASE/stderr"
    TMPDIR="$CASE/tmp" PATH="${CASE_PATH:-$CASE/bin:$PATH}" "$SH" "$SCRIPT" \
        >"$OUT" 2>"$ERR" </dev/null
    RC=$?
}

write_fakes() {  # write_fakes [no-curl]
    cat >"$CASE/bin/uname" <<'EOF'
#!/bin/sh
case "${1:-}" in
    -s) printf '%s\n' "${FAKE_OS:-Linux}" ;;
    -m) printf '%s\n' "${FAKE_ARCH:-x86_64}" ;;
    *)  printf '%s\n' "${FAKE_OS:-Linux}" ;;
esac
EOF
    cat >"$CASE/bin/sysctl" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-n" ] && [ "${2:-}" = "hw.optional.arm64" ]; then
    printf '%s\n' "${FAKE_ARM64:-0}"
    exit 0
fi
exit 1
EOF
    if [ "${1:-}" != no-curl ]; then
        cat >"$CASE/bin/curl" <<'EOF'
#!/bin/sh
# FAKE_LATEST=tag|fail  FAKE_API=tag|fail  FAKE_ASSETS=<dir>  FAKE_404=<basename>
# FAKE_LOG=<file, optional>  writes every requested URL, one per line.
# FAKE_ARGV_LOG=<file, optional>  writes the full argv of each call, one per line.
url= out= mode=
prev=
for a in "$@"; do
    case "$a" in
        *url_effective*) mode=latest ;;
        *api.github.com*) mode=api; url=$a ;;
        https://*) url=$a ;;
    esac
    [ "$prev" = "-o" ] && out=$a
    prev=$a
done
[ -n "${FAKE_ARGV_LOG:-}" ] && printf '%s\n' "$*" >>"$FAKE_ARGV_LOG"
[ -n "${FAKE_LOG:-}" ] && [ -n "$url" ] && printf '%s\n' "$url" >>"$FAKE_LOG"
case "${mode:-download}" in
    latest)
        [ "${FAKE_LATEST:-}" = fail ] && { echo "curl: (28) timeout" >&2; exit 28; }
        printf 'https://github.com/jasen215/rsia/releases/tag/%s\n' "$FAKE_LATEST" ;;
    api)
        [ "${FAKE_API:-}" = fail ] && { echo "curl: (28) timeout" >&2; exit 28; }
        printf '{\n  "tag_name": "%s"\n}\n' "$FAKE_API" ;;
    download)
        name=${url##*/}
        if [ -n "${FAKE_404:-}" ] && [ "$name" = "$FAKE_404" ]; then
            echo "curl: (22) The requested URL returned error: 404" >&2
            exit 22
        fi
        [ -f "$FAKE_ASSETS/$name" ] || exit 22
        cp "$FAKE_ASSETS/$name" "$out" ;;
esac
EOF
    fi
    chmod +x "$CASE/bin/uname" "$CASE/bin/sysctl"
    [ -f "$CASE/bin/curl" ] && chmod +x "$CASE/bin/curl"
}

write_wget() {
    cat >"$CASE/bin/wget" <<'EOF'
#!/bin/sh
out= url= prev=
for a in "$@"; do
    [ "$prev" = "-O" ] && out=$a
    case "$a" in https://*) url=$a ;; esac
    prev=$a
done
name=${url##*/}
if [ -n "${FAKE_404:-}" ] && [ "$name" = "$FAKE_404" ]; then
    echo "ERROR 404: Not Found." >&2
    exit 8
fi
if [ ! -f "$FAKE_ASSETS/$name" ]; then
    echo "ERROR 404: Not Found." >&2
    exit 8
fi
cp "$FAKE_ASSETS/$name" "$out"
[ -n "${FAKE_LOG:-}" ] && printf '%s\n' "$url" >>"$FAKE_LOG"
EOF
    chmod +x "$CASE/bin/wget"
}

# --- cases -----------------------------------------------------------------

test_macos_arm64_success() {
    case_begin test_macos_arm64_success
    make_package "$CASE/assets" 0.1.0 macos-arm64 0.1.0
    write_fakes
    export FAKE_OS=Darwin FAKE_ARCH=arm64 FAKE_ARM64=0
    export FAKE_LATEST=v0.1.0 FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    assert_stderr_has "installed rsia 0.1.0"
    assert_log_has "/v0.1.0/rsia-0.1.0-macos-arm64.tar.gz"
    assert_log_has "/v0.1.0/SHA256SUMS"
    assert_no_esc
}

test_macos_intel() {
    case_begin test_macos_intel
    make_package "$CASE/assets" 0.1.0 macos-amd64 0.1.0
    write_fakes
    export FAKE_OS=Darwin FAKE_ARCH=x86_64 FAKE_ARM64=0
    export FAKE_LATEST=v0.1.0 FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    assert_log_has "macos-amd64"
    assert_log_lacks "macos-arm64"
}

test_rosetta() {
    case_begin test_rosetta
    make_package "$CASE/assets" 0.1.0 macos-arm64 0.1.0
    write_fakes
    export FAKE_OS=Darwin FAKE_ARCH=x86_64 FAKE_ARM64=1
    export FAKE_LATEST=v0.1.0 FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    assert_log_has "macos-arm64"
}

test_linux_targets() {
    local pair arch asset
    for pair in "x86_64:linux-amd64" "aarch64:linux-arm64"; do
        arch=${pair%%:*}
        asset=${pair##*:}
        case_begin "test_linux_targets_$arch"
        make_package "$CASE/assets" 0.1.0 "$asset" 0.1.0
        write_fakes
        export FAKE_OS=Linux FAKE_ARCH="$arch"
        export FAKE_LATEST=v0.1.0 FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
        export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
        run_case
        assert_rc 0
        assert_empty_stdout
        assert_installed 0.1.0
        assert_log_has "/v0.1.0/rsia-0.1.0-$asset.tar.gz"
    done
}

test_unsupported_platform() {
    local pair os arch
    for pair in "FreeBSD:amd64" "Linux:armv7"; do
        os=${pair%%:*}
        arch=${pair##*:}
        case_begin "test_unsupported_${os}_${arch}"
        write_fakes
        export FAKE_OS="$os" FAKE_ARCH="$arch"
        export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
        run_case
        assert_rc 1
        assert_empty_stdout
        assert_stderr_has "unsupported platform: $os $arch"
        assert_stderr_has "macos-arm64"
        assert_stderr_has "linux-arm64"
        assert_stderr_has "Windows"
    done
}

test_missing_dependency() {
    case_begin test_missing_dependency
    local c
    for c in uname mktemp grep sed cut dirname curl sha256sum; do
        printf '#!/bin/sh\nexit 1\n' >"$CASE/bin/$c"
        chmod +x "$CASE/bin/$c"
    done
    export CASE_PATH="$CASE/bin"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 6
    assert_empty_stdout
    assert_stderr_has "missing required command(s)"
    assert_stderr_has "tar"
    assert_stderr_has "awk"
}

test_version_from_env() {
    case_begin test_version_from_env
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64
    export FAKE_LATEST=fail FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_VERSION=0.1.0
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    assert_log_has "/v0.1.0/"
    assert_log_lacks "api.github.com"
}

test_version_api_fallback() {
    case_begin test_version_api_fallback
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64
    export FAKE_LATEST=fail FAKE_API=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    assert_log_has "api.github.com"
}

test_version_unresolvable() {
    case_begin test_version_unresolvable
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=fail FAKE_API=fail
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 2
    assert_empty_stdout
    assert_stderr_has "RSIA_VERSION"
    assert_stderr_has "https://github.com/jasen215/rsia/releases"
}

test_version_invalid() {
    case_begin test_version_invalid
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64
    export RSIA_VERSION=abc
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 2
    assert_empty_stdout
    assert_stderr_has "invalid version: abc"
}

test_prerelease() {
    case_begin test_prerelease
    make_package "$CASE/assets" 0.2.0-rc.1 linux-amd64 0.2.0-rc.1
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64
    export RSIA_VERSION=v0.2.0-rc.1
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.2.0-rc.1
    assert_log_has "/v0.2.0-rc.1/"
    assert_stderr_has "installing prerelease v0.2.0-rc.1"
}

test_asset_404() {
    case_begin test_asset_404
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export FAKE_404=rsia-0.1.0-linux-amd64.tar.gz
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 3
    assert_empty_stdout
    assert_stderr_has "no asset"
    assert_stderr_has "https://github.com/jasen215/rsia/releases"
}

test_checksum_mismatch() {
    case_begin test_checksum_mismatch
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    printf '%064d  rsia-0.1.0-linux-amd64.tar.gz\n' 0 >"$CASE/assets/SHA256SUMS"
    write_fakes
    mkdir -p "$CASE/home/.local/bin"
    printf '#!/bin/sh\nprintf "rsia 0.0.9\\n"\n' >"$CASE/home/.local/bin/rsia"
    chmod +x "$CASE/home/.local/bin/rsia"
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 4
    assert_empty_stdout
    assert_stderr_has "checksum mismatch"
    assert_installed 0.0.9
    if find "$CASE/tmp" -maxdepth 1 -name 'rsia-install.*' | grep -q .; then
        t_fail "temporary directory left behind under $CASE/tmp"
    fi
}

test_checksum_missing() {
    case_begin test_checksum_missing
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    rm -f "$CASE/assets/SHA256SUMS"
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export FAKE_404=SHA256SUMS
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 4
    assert_empty_stdout
    assert_stderr_has "missing checksum manifest"
    if [ -e "$RSIA_INSTALL_DIR/rsia" ]; then
        t_fail "unexpected binary installed despite missing checksum"
    fi
}

test_checksum_entry_missing() {
    case_begin test_checksum_entry_missing
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    printf '%064d  rsia-0.1.0-macos-arm64.tar.gz\n' 0 >"$CASE/assets/SHA256SUMS"
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 4
    assert_empty_stdout
    assert_stderr_has "no valid checksum"
    if [ -e "$RSIA_INSTALL_DIR/rsia" ]; then
        t_fail "unexpected binary installed without a matching checksum"
    fi
}

test_checksum_binary_marker() {
    case_begin test_checksum_binary_marker
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    printf '%s *%s\n' "$(hash_file "$CASE/assets/rsia-0.1.0-linux-amd64.tar.gz")" \
        "rsia-0.1.0-linux-amd64.tar.gz" >"$CASE/assets/SHA256SUMS"
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
}

test_checksum_similar_name() {
    case_begin test_checksum_similar_name
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    printf '%s  %s\n' "$(hash_file "$CASE/assets/rsia-0.1.0-linux-amd64.tar.gz")" \
        "rsia-0.1.0-linux-amd64.tar.gz.bak" >"$CASE/assets/SHA256SUMS"
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 4
    assert_empty_stdout
    assert_stderr_has "no valid checksum"
    if [ -e "$RSIA_INSTALL_DIR/rsia" ]; then
        t_fail "unexpected binary installed from a similar file name"
    fi
}

test_checksum_invalid_hash() {
    case_begin test_checksum_invalid_hash
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    printf '%063d  %s\n' 0 "rsia-0.1.0-linux-amd64.tar.gz" >"$CASE/assets/SHA256SUMS"
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 4
    assert_empty_stdout
    assert_stderr_has "no valid checksum"
    if [ -e "$RSIA_INSTALL_DIR/rsia" ]; then
        t_fail "unexpected binary installed with a malformed checksum"
    fi
}

test_checksum_first_match_wins() {
    case_begin test_checksum_first_match_wins
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    printf '%064d  %s\n' 0 "rsia-0.1.0-linux-amd64.tar.gz" >"$CASE/assets/SHA256SUMS"
    printf '%s  %s\n' "$(hash_file "$CASE/assets/rsia-0.1.0-linux-amd64.tar.gz")" \
        "rsia-0.1.0-linux-amd64.tar.gz" >>"$CASE/assets/SHA256SUMS"
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 4
    assert_empty_stdout
    assert_stderr_has "checksum mismatch"
    if [ -e "$RSIA_INSTALL_DIR/rsia" ]; then
        t_fail "unexpected binary installed from a later matching line"
    fi
}

test_package_failure() {
    case_begin test_package_failure
    local stage="$WORK/pkgfail/rsia-0.1.0-linux-amd64"
    mkdir -p "$stage" "$CASE/assets"
    printf '#!/bin/sh\nprintf "boom\\n"\n' >"$stage/rsia"
    chmod +x "$stage/rsia"
    cp "$ROOT/install.sh" "$stage/install.sh"
    tar czf "$CASE/assets/rsia-0.1.0-linux-amd64.tar.gz" \
        -C "$WORK/pkgfail" rsia-0.1.0-linux-amd64
    printf '%s  %s\n' "$(hash_file "$CASE/assets/rsia-0.1.0-linux-amd64.tar.gz")" \
        "rsia-0.1.0-linux-amd64.tar.gz" >"$CASE/assets/SHA256SUMS"
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 5
    assert_empty_stdout
    assert_stderr_has "package install.sh failed with exit 1"
}

test_reinstalling() {
    case_begin test_reinstalling
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    mkdir -p "$CASE/home/.local/bin"
    printf '#!/bin/sh\nprintf "rsia 0.1.0\\n"\n' >"$CASE/home/.local/bin/rsia"
    chmod +x "$CASE/home/.local/bin/rsia"
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    assert_stderr_has "reinstalling rsia 0.1.0"
}

test_upgrade() {
    case_begin test_upgrade
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    mkdir -p "$CASE/home/.local/bin"
    printf '#!/bin/sh\nprintf "rsia 0.0.9\\n"\n' >"$CASE/home/.local/bin/rsia"
    chmod +x "$CASE/home/.local/bin/rsia"
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    assert_stderr_has "rsia 0.0.9 -> rsia 0.1.0"
}

test_atomic_replace_changes_inode() {
    case_begin test_atomic_replace_changes_inode
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    mkdir -p "$CASE/home/.local/bin"
    printf '#!/bin/sh\nprintf "rsia 0.0.9\\n"\n' >"$CASE/home/.local/bin/rsia"
    chmod +x "$CASE/home/.local/bin/rsia"
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    local before after
    before=$(file_inode "$RSIA_INSTALL_DIR/rsia")
    run_case
    after=$(file_inode "$RSIA_INSTALL_DIR/rsia")
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    [ -n "$before" ] && [ -n "$after" ] || t_fail "cannot read inode before/after"
    [ "$before" != "$after" ] || t_fail "inode did not change: $before"
    assert_stderr_has "rsia 0.0.9 -> rsia 0.1.0"
    assert_no_temp_files
}

test_atomic_replace_while_running() {
    case_begin test_atomic_replace_while_running
    if [ "$(uname -s)" != Linux ]; then
        printf 'skip %s: the running-binary fixture is Linux-only\n' "$CASE_NAME"
        return 0
    fi
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    mkdir -p "$CASE/home/.local/bin"
    cp "$(command -v bash)" "$CASE/home/.local/bin/rsia"
    chmod +x "$CASE/home/.local/bin/rsia"
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    "$RSIA_INSTALL_DIR/rsia" -c 'sleep 10' &
    local pid=$! before after state
    before=$(file_inode "$RSIA_INSTALL_DIR/rsia")
    run_case
    after=$(file_inode "$RSIA_INSTALL_DIR/rsia")
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    [ -n "$before" ] && [ -n "$after" ] || t_fail "cannot read inode before/after"
    [ "$before" != "$after" ] || t_fail "inode did not change: $before"
    state=$(ps -o stat= -p "$pid" 2>/dev/null | tr -d ' ' || true)
    case "$state" in
        ""|Z*) t_fail "old process is not running: ${state:-missing}" ;;
    esac
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    assert_no_temp_files
}

test_atomic_replace_keeps_old_when_staged_fails() {
    case_begin test_atomic_replace_keeps_old_when_staged_fails
    local stage="$WORK/pkgstaged/rsia-0.1.0-linux-amd64"
    mkdir -p "$stage" "$CASE/assets"
    printf '#!/bin/sh\nexit 1\n' >"$stage/rsia"
    chmod +x "$stage/rsia"
    cp "$ROOT/install.sh" "$stage/install.sh"
    tar czf "$CASE/assets/rsia-0.1.0-linux-amd64.tar.gz" \
        -C "$WORK/pkgstaged" rsia-0.1.0-linux-amd64
    printf '%s  %s\n' "$(hash_file "$CASE/assets/rsia-0.1.0-linux-amd64.tar.gz")" \
        "rsia-0.1.0-linux-amd64.tar.gz" >"$CASE/assets/SHA256SUMS"
    write_fakes
    mkdir -p "$CASE/home/.local/bin"
    printf '#!/bin/sh\nprintf "rsia 0.0.9\\n"\n' >"$CASE/home/.local/bin/rsia"
    chmod +x "$CASE/home/.local/bin/rsia"
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 5
    assert_empty_stdout
    assert_stderr_has "rsia --version failed after install"
    assert_installed 0.0.9
    assert_no_temp_files
}

test_install_dir_with_space() {
    case_begin test_install_dir_with_space
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/opt dir/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
}

test_install_dir_not_bin() {
    case_begin test_install_dir_not_bin
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/opt/rsia"
    run_case
    assert_rc 6
    assert_empty_stdout
    assert_stderr_has "must be a .../bin directory"
    if [ -e "$CASE/opt/rsia/rsia" ] || [ -e "$CASE/opt/bin/rsia" ]; then
        t_fail "installed into an invalid RSIA_INSTALL_DIR"
    fi
}

test_release_matrix_assets() {
    case_begin test_release_matrix_assets
    local got
    got=$(sed -n 's/^ *asset: //p' "$ROOT/.github/workflows/release.yml" | sort | tr '\n' ' ')
    [ "$got" = "linux-amd64 linux-arm64 macos-amd64 macos-arm64 " ] \
        || t_fail "release matrix assets changed: $got"
}

test_download_flags_non_tty() {
    case_begin test_download_flags_non_tty
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64
    export RSIA_VERSION=0.1.0
    export FAKE_ASSETS="$CASE/assets"
    export FAKE_ARGV_LOG="$CASE/argv"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    local line
    line=$(grep -F "/v0.1.0/rsia-0.1.0-linux-amd64.tar.gz" "$FAKE_ARGV_LOG")
    case "$line" in
        *-fsSL*) ;;
        *) t_fail "archive download is not silent: ${line:-missing}" ;;
    esac
    case "$line" in
        *--progress-bar*) t_fail "archive download requested a progress bar: $line" ;;
    esac
    case "$line" in
        *" -w "*) t_fail "archive download captured a status code: $line" ;;
    esac
    line=$(grep -F "/v0.1.0/SHA256SUMS" "$FAKE_ARGV_LOG")
    case "$line" in
        *-fsSL*) ;;
        *) t_fail "manifest download is not silent: ${line:-missing}" ;;
    esac
    case "$line" in
        *--progress-bar*) t_fail "manifest download requested a progress bar: $line" ;;
    esac
    assert_no_cr
    assert_no_esc
}

test_wget_fallback() {
    case_begin test_wget_fallback
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes no-curl
    write_wget
    mkdir -p "$CASE/sysbin"
    local c p
    for c in sh tar mktemp grep sed awk cut tr sha256sum shasum openssl \
             rm dirname mkdir cp chmod mv gzip; do
        p=$(type -P "$c" 2>/dev/null) || continue
        ln -sf "$p" "$CASE/sysbin/$c"
    done
    export CASE_PATH="$CASE/bin:$CASE/sysbin"
    export FAKE_OS=Linux FAKE_ARCH=x86_64
    export RSIA_VERSION=0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    run_case
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
    assert_log_has "/v0.1.0/rsia-0.1.0-linux-amd64.tar.gz"
}

test_piped_script() {
    case_begin test_piped_script
    make_package "$CASE/assets" 0.1.0 linux-amd64 0.1.0
    write_fakes
    export FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_LATEST=v0.1.0
    export FAKE_ASSETS="$CASE/assets" FAKE_LOG="$CASE/urls"
    export RSIA_INSTALL_DIR="$CASE/home/.local/bin"
    OUT="$CASE/stdout"
    ERR="$CASE/stderr"
    cat "$SCRIPT" | env PATH="$CASE/bin:$PATH" TMPDIR="$CASE/tmp" sh \
        >"$OUT" 2>"$ERR"
    RC=$?
    assert_rc 0
    assert_empty_stdout
    assert_installed 0.1.0
}

# --- runner ----------------------------------------------------------------

for name in "${TESTS[@]}"; do
    fail=0
    CASE_NAME=$name
    "$name"
    if [ "$fail" -eq 0 ]; then
        passed=$((passed + 1))
        printf 'ok %s\n' "$name"
    else
        failed=$((failed + 1))
    fi
done

printf '%d passed\n' "$passed"
if [ "$failed" -ne 0 ]; then
    printf '%d failed\n' "$failed" >&2
    exit 1
fi
exit 0
