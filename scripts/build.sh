#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CC="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$CC" ]; then
  echo "Set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) to an installed Android NDK." >&2
  exit 1
fi
if [ -d "$CC/toolchains/llvm/prebuilt" ]; then
  for d in "$CC"/toolchains/llvm/prebuilt/*/bin; do
    if [ -x "$d/clang" ]; then CC="$d/clang"; break; fi
  done
fi
[ -x "$CC" ] || { echo "Could not find clang ($CC)" >&2; exit 1; }

mkdir -p "$ROOT/bin"
"$CC" --target=aarch64-linux-android30 -O2 -s -o "$ROOT/bin/leakslide" "$ROOT/src/leakslide.c"
"$CC" --target=aarch64-linux-android30 -O2 -s -o "$ROOT/bin/walleye-root" "$ROOT/src/walleye-root.c"
"$CC" --target=aarch64-linux-android30 -O2 -s -o "$ROOT/bin/rootshell" "$ROOT/src/rootshell.c"
echo "Built bin/leakslide bin/walleye-root bin/rootshell"
