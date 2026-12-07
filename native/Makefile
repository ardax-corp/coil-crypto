# Build libcrypto for coil-crypto FFI (Rust cdylib).

UNAME_S := $(shell uname -s 2>/dev/null)

ifdef MSYSTEM
  LIB := libcrypto.dll
else ifeq ($(OS),Windows_NT)
  LIB := crypto.dll
else ifeq ($(UNAME_S),Darwin)
  LIB := libcrypto.dylib
else
  LIB := libcrypto.so
endif

CARGO_TARGET := target/release/$(LIB)
# Windows GNU/MSVC may emit crypto.dll without the lib prefix.
CARGO_TARGET_ALT := target/release/crypto.dll

.PHONY: all artifact static test clean print-artifact

all: artifact

artifact: $(LIB) static

$(LIB):
	cargo build --release
	@if [ -f "$(CARGO_TARGET)" ]; then cp "$(CARGO_TARGET)" "$(LIB)"; \
	elif [ -f "$(CARGO_TARGET_ALT)" ]; then cp "$(CARGO_TARGET_ALT)" "$(LIB)"; \
	else ls target/release/; exit 1; fi

# libcrypto.a for `coil package --link-static crypto=native/libcrypto.a`:
# cargo's staticlib pre-linked so only the coil_crypto_* C API stays global
# (prelink.sh).
static:
	@if [ ! -f target/release/libcrypto.a ]; then cargo build --release; fi
	sh prelink.sh target/release/libcrypto.a libcrypto.a

test:
	cargo test

print-artifact:
	@echo $(CURDIR)/$(LIB)

clean:
	cargo clean
	rm -f libcrypto.so libcrypto.dylib libcrypto.dll crypto.dll libcrypto.a
