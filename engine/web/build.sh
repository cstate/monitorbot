#!/bin/bash
# Builds the browser part of the direct connection into cState Cloud: ./build.sh ../../../cstate-cloud/public/direct
# Needs the target wasm32-unknown-unknown, wasm-bindgen-cli of the version in Cargo.lock, and a clang that knows wasm32 (Apple's does not).
set -euo pipefail
cd "$(dirname "$0")"
out="${1:?Give the folder for the result}"
llvm="${LLVM:-$( (ls -d /opt/homebrew/opt/llvm@* /opt/homebrew/opt/llvm 2>/dev/null || true) | tail -1)}"
[[ -x "$llvm/bin/clang" ]] || { echo "Install LLVM first, for example with: brew install llvm. Or set LLVM to its folder."; exit 1; }
export CC_wasm32_unknown_unknown="$llvm/bin/clang" AR_wasm32_unknown_unknown="$llvm/bin/llvm-ar"
export RUSTFLAGS='--cfg getrandom_backend="wasm_js"'
cargo build --release --locked --target wasm32-unknown-unknown
wasm-bindgen --target web --no-typescript --remove-name-section --remove-producers-section --out-dir "$out" --out-name direct target/wasm32-unknown-unknown/release/cstate_web.wasm
ls -la "$out"
