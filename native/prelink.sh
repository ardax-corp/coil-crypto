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
: > "$tmp/stubs"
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
    # Rust std and windows-link import some functions by raw-dylib stub
    # (ProcessPrng from bcryptprimitives.dll): archive members of .idata
    # sections, a head, one per function and a tail, that the final link
    # must lay out in that order. Folded into one object they lose it, and
    # the function drops out of its DLL's import table (its slot is never
    # patched; the first call crashes). So those members (found by their
    # sections: member names differ between toolchains) stay as they are,
    # beside the pre-linked rest, which keeps its references to them. Two
    # crates can carry the same stub under one member name; the copies are
    # identical, so one is kept.
    mkdir "$tmp/imports"
    objdump -h "$in" | awk '
      / file format / { m = $1; sub(/:$/, "", m) }
      $2 ~ /^\.idata\$/ && !seen[m]++ { print m }' > "$tmp/stubs"
    echo "prelink: $(wc -l < "$tmp/stubs" | tr -d ' ') raw-dylib import members kept apart"
    cp "$in" "$tmp/rest.a"
    while IFS= read -r m; do
      (cd "$tmp/imports" && ar x "$tmp/rest.a" "$m")
      while ar t "$tmp/rest.a" | grep -qxF "$m"; do ar d "$tmp/rest.a" "$m"; done
    done < "$tmp/stubs"
    ld -r --whole-archive --allow-multiple-definition "$tmp/rest.a" -o "$tmp/all.o"
    objcopy --keep-global-symbols="$tmp/syms" "$tmp/all.o" "$tmp/crypto.o"
    ;;
  *)
    ld -r --whole-archive "$in" -o "$tmp/all.o"
    objcopy --keep-global-symbols="$tmp/syms" "$tmp/all.o" "$tmp/crypto.o"
    ;;
esac

rm -f "$out"
ar rcs "$out" "$tmp/crypto.o"
if [ -s "$tmp/stubs" ]; then
  while IFS= read -r m; do ar q "$out" "$tmp/imports/$m"; done < "$tmp/stubs"
  ar s "$out"
fi
echo "prelink: $out ($(wc -l < "$tmp/syms" | tr -d ' ') coil_crypto_* symbols)"
