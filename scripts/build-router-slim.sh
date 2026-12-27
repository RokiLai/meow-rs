#!/usr/bin/env bash
# Run from the workspace root on aarch64 Linux musl with the pinned Rust toolchain.
# Build tools: build-base, linux-headers, cmake, clang-libclang, perl, pkgconf, python3, gzip.
set -euo pipefail
out=${SLIM_OUT:-target/slim}
target=aarch64-unknown-linux-musl
features=vless-vision,mux,hysteria2,ss,dns-server,listener-http,listener-socks5,listener-mixed,listener-tproxy,logbook,traffic-ledger,public-suffix
mkdir -p "$out"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$out/cargo"}
# Alpine build scripts using bindgen need dlopen. Keep target executables static.
mkdir -p "$CARGO_TARGET_DIR"
export RUSTC_WRAPPER="$(cd "$CARGO_TARGET_DIR" && pwd)/router-rustc"
cat > "$RUSTC_WRAPPER" <<'WRAPPER'
#!/bin/sh
case "$*" in
  *"--crate-name build_script_"*) exec "$@" -C target-feature=-crt-static ;;
  *) exec "$@" ;;
esac
WRAPPER
chmod +x "$RUSTC_WRAPPER"
args=(--locked --target "$target" -p meow-app --no-default-features --features "$features")
printf '%s\n' "$features" > "$out/features.txt"
cargo tree "${args[@]}" -e normal --prefix none -f '{p} {f}' > "$out/dependencies.txt"
cargo build "${args[@]}" --release --bin meow
install -m 755 "$CARGO_TARGET_DIR/$target/release/meow" "$out/meow"
cd "$out"
gzip -n -9 -c meow > meow.gz
sha256sum meow meow.gz > SHA256SUMS
