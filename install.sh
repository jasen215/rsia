#!/bin/sh
# Install the two prebuilt binaries shipped in this package. Prebuilt only:
# no source build, no network download, no feature selection, no data
# directory, no service registration (spec 74 §3 rules 6-7). The only daemon
# path after install is `rsia service install`.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PREFIX=${PREFIX:-$HOME/.local}
DEST="$PREFIX/bin"

for name in rsia rsia-daemon; do
    if [ ! -f "$script_dir/$name" ]; then
        printf 'missing %s in the package\n' "$name" >&2
        exit 1
    fi
done

mkdir -p "$DEST"
for name in rsia rsia-daemon; do
    cp "$script_dir/$name" "$DEST/$name"
    chmod +x "$DEST/$name"
done

"$DEST/rsia" --version
"$DEST/rsia-daemon" --version

case ":$PATH:" in
    *":$DEST:"*) ;;
    *) printf 'add %s to your PATH, e.g.:\n  export PATH="%s:$PATH"\n' "$DEST" "$DEST" ;;
esac

printf 'run: rsia service install\n'
