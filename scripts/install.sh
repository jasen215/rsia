#!/bin/sh
# One-line installer: detect the platform, resolve a release tag, download the
# matching package and the release's SHA256SUMS, verify it, then run the
# packaged install.sh.
# POSIX sh only; no bash, no jq, no Rust toolchain. All output goes to stderr.
set -eu

REPO=jasen215/rsia
LATEST=https://github.com/$REPO/releases/latest
API=https://api.github.com/repos/$REPO/releases/latest
BASE=https://github.com/$REPO/releases/download

color=
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
    color=1
fi

progress=
if [ -t 2 ] && [ -z "${RSIA_NO_PROGRESS:-}" ]; then
    progress=1
fi

log() {
    printf '%s\n' "$*" >&2
}

ok() {
    if [ -n "$color" ]; then
        printf '\033[32m✓\033[0m %s\n' "$*" >&2
    else
        printf '✓ %s\n' "$*" >&2
    fi
}

warn() {
    if [ -n "$color" ]; then
        printf '\033[33m⚠\033[0m %s\n' "$*" >&2
    else
        printf '⚠ %s\n' "$*" >&2
    fi
}

die() {
    code=$1
    shift
    if [ -n "$color" ]; then
        printf '\033[31m✗\033[0m %s\n' "$*" >&2
    else
        printf '✗ %s\n' "$*" >&2
    fi
    exit "$code"
}

have() {
    command -v "$1" >/dev/null 2>&1
}

need_commands() {
    missing=
    for c in uname tar mktemp grep sed cut awk dirname; do
        have "$c" || missing="$missing $c"
    done
    if ! have curl && ! have wget; then
        missing="$missing curl|wget"
    fi
    if ! have sha256sum && ! have shasum && ! have openssl; then
        missing="$missing sha256sum|shasum|openssl"
    fi
    if [ -n "$missing" ]; then
        die 6 "missing required command(s):$missing; install the missing tool with your package manager"
    fi
}

detect_asset() {
    case "$1" in
        Darwin)
            case "$2" in
                arm64)
                    printf '%s\n' macos-arm64
                    ;;
                x86_64|amd64)
                    if [ "$(sysctl -n hw.optional.arm64 2>/dev/null </dev/null || true)" = 1 ]; then
                        printf '%s\n' macos-arm64
                    else
                        printf '%s\n' macos-amd64
                    fi
                    ;;
                *)
                    return 1
                    ;;
            esac
            ;;
        Linux)
            case "${ARCH:-}" in
                x86_64|amd64)
                    printf '%s\n' linux-amd64
                    ;;
                aarch64|arm64)
                    printf '%s\n' linux-arm64
                    ;;
                *)
                    return 1
                    ;;
            esac
            ;;
        *)
            return 1
            ;;
    esac
}

normalize_tag() {
    raw=$1
    [ -n "$raw" ] || return 1
    case "$raw" in
        v*) tag=$raw ;;
        *) tag=v$raw ;;
    esac
    printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([+.-][[:alnum:].-]+)?$' || return 1
    printf '%s\n' "$tag"
}

resolve_tag() {
    if [ -n "${RSIA_VERSION:-}" ]; then
        tag=$(normalize_tag "$RSIA_VERSION") || {
            printf 'invalid version: %s\n' "$RSIA_VERSION" >&2
            exit 2
        }
        printf '%s\n' "$tag"
        return 0
    fi

    tag=
    if have curl; then
        effective=$(curl -fsSIL -o /dev/null -w '%{url_effective}' "$LATEST" 2>/dev/null </dev/null || true)
        case "$effective" in
            */releases/tag/*) tag=${effective##*/releases/tag/} ;;
        esac
        if [ -z "$tag" ]; then
            body=$(curl -fsSL "$API" 2>/dev/null </dev/null || true)
            tag=$(printf '%s\n' "$body" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p')
        fi
    fi
    [ -n "$tag" ] || die 2 "cannot resolve the latest version; set RSIA_VERSION or open $LATEST"
    tag=$(normalize_tag "$tag") || die 2 "invalid release tag: $tag"
    printf '%s\n' "$tag"
}

download() {  # download <url> <out> <diag> [bar]
    if have curl; then
        # The bar must reach stderr, so this branch does not redirect it; the
        # HTTP code goes to stdout and is captured for the diagnostic file.
        if [ "${4:-}" = bar ] && [ -n "$progress" ]; then
            http=$(curl -fL --progress-bar --retry 2 -w '%{http_code}' \
                -o "$2" "$1" </dev/null) || {
                rc=$?
                printf '%s\n' "${http:-000}" >"$3"
                return "$rc"
            }
        else
            curl -fsSL --retry 2 -o "$2" "$1" 2>"$3" </dev/null
        fi
    else
        wget -nv -O "$2" "$1" 2>"$3" </dev/null
    fi
}

sha256_of() {
    if have sha256sum; then
        sha256sum "$1" | cut -d' ' -f1
    elif have shasum; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        openssl dgst -sha256 "$1" </dev/null | sed 's/.*= //'
    fi
}

main() {
    need_commands

    OS=$(uname -s)
    ARCH=$(uname -m)
    asset=$(detect_asset "$OS" "$ARCH") || {
        printf 'unsupported platform: %s %s\n' "$OS" "$ARCH" >&2
        printf 'supported packages:\n' >&2
        printf '  macOS Apple Silicon  rsia-<version>-macos-arm64.tar.gz\n' >&2
        printf '  macOS Intel          rsia-<version>-macos-amd64.tar.gz\n' >&2
        printf '  Linux x86_64         rsia-<version>-linux-amd64.tar.gz\n' >&2
        printf '  Linux arm64          rsia-<version>-linux-arm64.tar.gz\n' >&2
        printf 'Windows has a compile gate in CI only; download a package from %s\n' "$LATEST" >&2
        exit 1
    }

    tag=$(resolve_tag)
    version=${tag#v}
    archive=rsia-$version-$asset.tar.gz
    topdir=rsia-$version-$asset
    url=$BASE/$tag/$archive

    log "installing rsia $version ($asset)"
    case "$version" in
        *-*|*+*) warn "installing prerelease $tag" ;;
    esac

    dest=${RSIA_INSTALL_DIR:-${PREFIX:-$HOME/.local}/bin}
    while [ "${dest%/}" != "$dest" ]; do dest=${dest%/}; done
    case "$dest" in
        */bin) ;;
        *) die 6 "RSIA_INSTALL_DIR must be a .../bin directory: $dest" ;;
    esac
    prefix=$(dirname "$dest")

    tmp=$(mktemp -d "${TMPDIR:-/tmp}/rsia-install.XXXXXX")
    cleanup() { rm -rf "$tmp"; }
    trap cleanup EXIT
    trap 'exit 130' HUP INT TERM
    err=$tmp/download.err

    if ! download "$url" "$tmp/$archive" "$err" bar; then
        printf 'download failed: %s\n' "$url" >&2
        if grep -q '404' "$err" 2>/dev/null; then
            printf 'no asset for %s in %s; check %s\n' "$asset" "$tag" "$LATEST" >&2
        fi
        exit 3
    fi

    manifest=$BASE/$tag/SHA256SUMS
    if ! download "$manifest" "$tmp/SHA256SUMS" "$err"; then
        die 4 "missing checksum manifest: $manifest"
    fi

    # sha256sum writes "<hash>  <name>" (or "<hash> *<name>" in binary
    # mode); the first exact name match wins.
    expected=$(awk -v a="$archive" \
        '{name = $2; sub(/^\*/, "", name); if (name == a) {print $1; exit}}' \
        "$tmp/SHA256SUMS")
    printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' \
        || die 4 "no valid checksum for $archive in $manifest"
    actual=$(sha256_of "$tmp/$archive")
    [ "$actual" = "$expected" ] || die 4 "checksum mismatch: $archive"

    tar xzf "$tmp/$archive" -C "$tmp" </dev/null \
        || die 3 "cannot extract $archive"

    old=
    if [ -x "$dest/rsia" ]; then
        old=$("$dest/rsia" --version 2>/dev/null </dev/null || true)
    fi
    if [ -n "$old" ]; then
        if [ "$old" = "rsia $version" ]; then
            log "reinstalling $old"
        else
            log "$old -> rsia $version"
        fi
    fi

    if ( cd "$tmp/$topdir" && PREFIX="$prefix" sh install.sh </dev/null >&2 ); then
        :
    else
        rc=$?
        die 5 "package install.sh failed with exit $rc"
    fi

    new=$("$dest/rsia" --version 2>/dev/null </dev/null) \
        || die 5 "installed rsia failed to report its version"
    ok "installed $new at $dest/rsia"
}

main "$@"
