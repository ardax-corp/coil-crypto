# coil-crypto

Userland cryptography for [coil](https://github.com/ardax-corp/coil-lang). RustCrypto lives in a cdylib (`libcrypto.so` / `.dylib` / `.dll`) plus Coil wrappers. `use crypto::{…}` is this package, not a compiler builtin.

It covers hashing (SHA-256, SHA-512, BLAKE3, and an incremental `Hasher`), HMAC-SHA256/512, OS randomness, AEAD (ChaCha20-Poly1305, AES-256-GCM), Ed25519 signatures, X25519 key agreement, Argon2id password hashing and a constant-time compare. Every fallible call returns `Result<_, CryptoError>`.

## Example

```coil
use crypto::{sha256, hmac_sha256, hmac_verify_sha256, random_bytes};
use bytes::{to_hex};
use io::sync::{println};
use string::{to_bytes};

fn main() {
    let digest = sha256(to_bytes("hello")).unwrap_or(Vec::new());
    println("sha256: " + to_hex(digest))?;

    let key = random_bytes(32).unwrap_or(Vec::new());
    let tag = hmac_sha256(key, to_bytes("message")).unwrap_or(Vec::new());
    let ok = hmac_verify_sha256(key, to_bytes("message"), tag).is_ok();
    println("tag verifies: " + ok.show())?;
}
```

```bash
make -C ../coil-crypto   # builds native/libcrypto.so (or .dylib / .dll)
coil --root ../coil-crypto/src --root ../coil-stdlib/src \
  --ffi-search-path ../coil-crypto/native \
  --allow-dload crypto --dload-trusted crypto main.coil
```

## Layout

| Path | Role |
|------|------|
| `src/crypto.coil` | Package exports (`sha256`, `init` / `update` / `finalize`, HMAC, AEAD, Ed25519 / X25519, Argon2id, `ct_eq`) |
| `native/` | Rust cdylib, C ABI `coil_crypto_*` |
| `coil.toml` | spool manifest (`[package] name = "crypto"`); coil does not read it |

`extern "crypto"` / `dload("crypto")` resolves to `libcrypto.so` in `native/` (`--ffi-search-path ./native`; spool passes it from `[ffi] search_paths`). Hasher state is an opaque pointer in the `.so` (`Object::CryptoHasher` is gone). `Hasher.drop` calls `coil_crypto_hasher_free`.

Every native is declared in one `extern "crypto"` block. Buffer parameters are `ffi::types::ConstBytes` for input and `Bytes` for output, so each `Vec<byte>` (or the Argon2id PHC `string`) is lent to C in place instead of copied through native heap helpers; `libcrypto` exports none (CI checks with `nm`). The calls are direct C calls in native code; an AOT `coil package` links `libcrypto.so` by name on Linux. `native/crypto.h` lists the exported C ABI.

## Build

```bash
make          # native/libcrypto.{so,dylib,dll} and native/libcrypto.a
make test     # cargo test in native/
```

Prebuilt libraries for Linux (x86-64 glibc and musl, ARM64), macOS (ARM64 and Intel x86-64) and Windows (gnu) are on the [`edge` release](https://github.com/ardax-corp/coil-crypto/releases/tag/edge): see [docs/consume.md](docs/consume.md#prebuilt-libraries).

Or:

```bash
cd native && cargo test && cargo build --release
# copy libcrypto.so / .dylib / crypto.dll into native/ (the FFI search path)
```

Argon2id MVP params are fixed (19 MiB, 2 iterations, parallelism 1) and not caller-tunable.

Consume with `spool add crypto --git https://github.com/ardax-corp/coil-crypto.git --rev <commit SHA>` (no tags yet), or a sibling checkout plus `--root`, `--ffi-search-path`, `--allow-dload crypto` and `--dload-trusted crypto` (or `--dload-pin`). See [docs/consume.md](docs/consume.md).

## License

MIT. See [LICENSE](LICENSE).
