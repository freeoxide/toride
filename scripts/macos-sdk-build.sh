#!/bin/sh
# Build toride on macOS using the system SDK liblzma instead of Homebrew's copy.
set -eu

if [ "$(uname -s)" != "Darwin" ]; then
  echo "macos-sdk-build.sh must be run on macOS" >&2
  exit 1
fi

pc_dir="$(mktemp -d)"
trap 'rm -rf "$pc_dir"' EXIT

cat >"$pc_dir/liblzma.pc" <<'EOF'
prefix=/usr
exec_prefix=${prefix}
libdir=${exec_prefix}/lib
includedir=${prefix}/include

Name: liblzma
Description: macOS SDK liblzma shim for reproducible dynamic linking
Version: 5.4.0
Libs: -llzma
Cflags:
EOF

export PKG_CONFIG_PATH="$pc_dir"
export LIBLZMA_NO_PKG_CONFIG=0

cargo build --release -p toride --bin toride "$@"

bin="target/release/toride"
if [ -f "$bin" ]; then
  echo "Dynamic libraries for $bin:"
  otool -L "$bin"
  if otool -L "$bin" | grep -q '/opt/homebrew/\|/usr/local/opt/'; then
    echo "ERROR: $bin linked against a Homebrew library" >&2
    exit 1
  fi
fi
