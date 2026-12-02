#!/bin/sh
# Install the single prebuilt `rsia` executable shipped in this package.
# Prebuilt only: no source build, no network download, no feature selection,
# no data directory, no service registration (spec 74 §3 rules 6-7). The only
# daemon path after install is `rsia service install`.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX=${PREFIX:-$HOME/.local}
DEST="$PREFIX/bin"

if [ ! -f "$script_dir/rsia" ]; then
    printf 'missing rsia in the package\n' >&2
    exit 1
fi

mkdir -p "$DEST"
cp "$script_dir/rsia" "$DEST/rsia"
chmod +x "$DEST/rsia"

version=$("$DEST/rsia" --version) || {
    printf 'rsia --version failed after install\n' >&2
    exit 1
}
printf '%s\n' "$version"
case "$version" in
    rsia\ *) ;;
    *)
        printf 'unexpected version output: %s\n' "$version" >&2
        exit 1
        ;;
esac

case ":$PATH:" in
    *":$DEST:"*) ;;
    *) printf 'add %s to your PATH, e.g.:\n  export PATH="%s:$PATH"\n' "$DEST" "$DEST" ;;
esac

printf 'run: rsia service install\n'
