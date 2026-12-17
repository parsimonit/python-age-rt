#!/usr/bin/env bash
#
# Vendor the official age test vectors from C2SP CCTV.
#
# Usage: scripts/update-cctv-age.sh
#
# Downloads the pinned upstream commit tarball, replaces
# tests/vectors/cctv-age/testdata/ with upstream age/testdata/, copies the
# upstream age README (which contains the licence text) and any licence files,
# and records the pinned commit in tests/vectors/cctv-age/COMMIT.
set -eu

COMMIT="b88c4b206254ac543df240097e0f1fcc6a664821"
REPO="https://github.com/C2SP/CCTV"

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
DEST="$PROJECT_DIR/tests/vectors/cctv-age"

WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/cctv-age.XXXXXX")
cleanup() {
    rm -rf "$WORKDIR"
}
trap cleanup EXIT HUP INT TERM

echo "Downloading $REPO@$COMMIT"
curl -fsSL "$REPO/archive/$COMMIT.tar.gz" -o "$WORKDIR/cctv.tar.gz"
tar -xzf "$WORKDIR/cctv.tar.gz" -C "$WORKDIR"

SRC="$WORKDIR/CCTV-$COMMIT/age"
if [ ! -d "$SRC/testdata" ]; then
    echo "error: expected age/testdata in upstream tarball" >&2
    exit 1
fi

mkdir -p "$DEST"
rm -rf "$DEST/testdata"
cp -R "$SRC/testdata" "$DEST/testdata"
cp "$SRC/README.md" "$DEST/README.md"

# Upstream currently has no separate licence file: the 0BSD/CC0/Unlicense
# text is reproduced in age/README.md. Copy any licence file if one appears.
for file in "$SRC"/LICENSE* "$SRC"/COPYING* "$SRC"/UNLICENSE*; do
    [ -e "$file" ] || continue
    cp "$file" "$DEST/$(basename "$file")"
done

printf '%s\n' "$COMMIT" > "$DEST/COMMIT"

echo "Vendored $(find "$DEST/testdata" -type f | wc -l | tr -d ' ') vectors at $COMMIT"
