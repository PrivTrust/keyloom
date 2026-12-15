#!/bin/sh
# Requires Rust/rustup and wasm-bindgen-cli 0.2.130 on PATH.
set -eu
sdk_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
command -v rustup >/dev/null
command -v wasm-bindgen >/dev/null
[ "$(wasm-bindgen --version)" = "wasm-bindgen 0.2.130" ] || { echo 'wasm-bindgen-cli 0.2.130 required' >&2; exit 1; }
rustup target add wasm32-unknown-unknown
cargo build --manifest-path "$sdk_dir/Cargo.toml" --target wasm32-unknown-unknown --release --locked --target-dir "$sdk_dir/target"
wasm-bindgen --target web --out-dir "$sdk_dir/wasm/pkg" "$sdk_dir/target/wasm32-unknown-unknown/release/keyloom_sdk.wasm"
cp "$sdk_dir/LICENSE" "$sdk_dir/wasm/pkg/LICENSE"
