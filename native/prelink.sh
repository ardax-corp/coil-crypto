#!/bin/sh
# Turn cargo's staticlib (target/release/libcrypto.a) into native/libcrypto.a, a
# static library a coil AOT executable can link with `--link-static crypto=...`.
#
# cargo's staticlib carries its own copy of Rust std. coil's runtime
# (libcoil.a) carries another, so linking both as they are fails on
# duplicate symbols (rust_eh_personality, __rust_alloc, ...). Here the whole
# archive is pre-linked into one relocatable object and every global symbol
# but the `coil_crypto_*` C API is made local: std inside it no longer clashes
# with anything, and its undefined references (libc, libgcc) stay for the
# final link to resolve.
#
# Usage: sh prelink.sh [IN.a] [OUT.a]   (run from native/)
set -eu

in="${1:-target/release/libcrypto.a}"
out="${2:-libcrypto.a}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

[ -f "$in" ] || { echo "prelink: $in not found (cargo build --release first)" >&2; exit 1; }

# The C API: every defined `coil_crypto_*` symbol of the archive (Mach-O
# prefixes C symbols with `_`).
nm -g "$in" 2>/dev/null \
  | awk '$2 == "T" && $3 ~ /^_?coil_crypto_/ { print $3 }' | sort -u > "$tmp/syms"
[ -s "$tmp/syms" ] || { echo "prelink: no coil_crypto_* symbols in $in" >&2; exit 1; }

case "$(uname -s)" in
  Darwin)
    # Through the compiler driver: a bare `ld -r` needs -platform_version.
    cc -r -nostdlib -Wl,-exported_symbols_list,"$tmp/syms" \
      -Wl,-all_load "$in" -o "$tmp/crypto.o"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    # Two crates (windows-link versions) can carry the same raw-dylib import
    # stub (bcryptprimitives.dll's ProcessPrng); the stubs are identical, so
    # the first one is kept.
    ld -r --whole-archive --allow-multiple-definition "$in" -o "$tmp/all.o"
    objcopy --keep-global-symbols="$tmp/syms" "$tmp/all.o" "$tmp/crypto.o"
    ;;
  *)
    ld -r --whole-archive "$in" -o "$tmp/all.o"
    objcopy --keep-global-symbols="$tmp/syms" "$tmp/all.o" "$tmp/crypto.o"
    ;;
esac

rm -f "$out"
ar rcs "$out" "$tmp/crypto.o"
echo "prelink: $out ($(wc -l < "$tmp/syms" | tr -d ' ') coil_crypto_* symbols)"
