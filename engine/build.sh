#!/bin/zsh
# Builds the engine and the core library.
#   ./build.sh ios     apple/<platform>/ for the iPhone app: the core library without the engine
#   ./build.sh mac     dist/cstate-monitor-macos: one program for both kinds of Mac
#   ./build.sh linux   dist/cstate-monitor-linux-{x86_64,aarch64}: programs without other files
#   ./build.sh sums    dist/SHA256SUMS: install.sh checks a download with it. Put it in the release with the programs
# Needs rustup. Homebrew keeps it at /opt/homebrew/opt/rustup/bin.
set -euo pipefail
cd "${0:a:h}"
[[ -d /opt/homebrew/opt/rustup/bin ]] && export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
targets() { rustup target add "$@" >/dev/null 2>&1 }

ios() {
  targets aarch64-apple-ios aarch64-apple-ios-sim
  local pair target platform
  # An Intel Mac cannot run the iOS 27 simulator, so there is no x86_64 simulator library.
  for pair in aarch64-apple-ios:iphoneos aarch64-apple-ios-sim:iphonesimulator; do
    target=${pair%%:*} platform=${pair##*:}
    IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo build --release --lib --no-default-features --target $target
    mkdir -p apple/$platform
    cp target/$target/release/libcstate_core.a include/cstate_core.h apple/$platform/
    print 'module CStateCore {\n  header "cstate_core.h"\n  link "cstate_core"\n  link "resolv"\n  link framework "Network"\n  link framework "SystemConfiguration"\n  export *\n}' > apple/$platform/module.modulemap
  done
}
mac() {
  targets aarch64-apple-darwin x86_64-apple-darwin
  export MACOSX_DEPLOYMENT_TARGET=13.0
  cargo build --release --bin cstate-monitor --target aarch64-apple-darwin --target x86_64-apple-darwin
  mkdir -p dist
  lipo -create target/{aarch64,x86_64}-apple-darwin/release/cstate-monitor -output dist/cstate-monitor-macos
}
linux() {
  # zig brings the C compiler and the linker for Linux, for the SQLite inside of the program.
  command -v cargo-zigbuild >/dev/null && command -v zig >/dev/null || { echo "Install zig and cargo-zigbuild first: brew install zig cargo-zigbuild"; exit 1 }
  targets x86_64-unknown-linux-musl aarch64-unknown-linux-musl
  cargo zigbuild --release --bin cstate-monitor --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
  mkdir -p dist
  local arch
  for arch in x86_64 aarch64; do cp target/$arch-unknown-linux-musl/release/cstate-monitor dist/cstate-monitor-linux-$arch; done
}
sums() { cd dist && shasum -a 256 cstate-monitor-* > SHA256SUMS && cat SHA256SUMS }
case "${1:-}" in ios|mac|linux|sums) $1 ;; *) sed -n '2,7s/^# *//p' "$0"; exit 1 ;; esac
