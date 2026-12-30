#!/bin/zsh
# Builds the engine and the core library.
#   ./build.sh ios     apple/<platform>/ for the iPhone app: the core library without the engine
#   ./build.sh mac     dist/cstate-monitor-macos: one program for both kinds of Mac
#   ./build.sh linux   dist/cstate-monitor-linux-{x86_64,aarch64}: programs without other files
#   ./build.sh cli     dist/cstate-cli.tar.gz: the cstate command from ../../cstate-cli. install.sh installs it with the monitor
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
cli() {
  local from=../../cstate-cli
  [[ -d $from/node_modules/commander && -d $from/node_modules/skills ]] || { echo "Run npm install in cstate-cli first."; exit 1 }
  # One file is for every processor, so no package may have a native part.
  [[ -z "$(find $from/node_modules -type f -name '*.node' -print -quit)" ]] || { echo "A package of the cstate command has a native file."; exit 1 }
  mkdir -p dist
  # Types and source maps are for development. Licenses stay. The two settings keep Mac file attributes out of the archive.
  COPYFILE_DISABLE=1 tar --no-xattrs --exclude '*.map' --exclude '*.d.ts' --exclude '*.d.mts' --exclude '*.d.cts' --exclude 'node_modules/.bin' --exclude 'node_modules/@types' \
    -czf dist/cstate-cli.tar.gz -C $from bin lib examples package.json README.md LICENSE node_modules
}
sums() { cd dist && shasum -a 256 cstate-monitor-* cstate-cli.tar.gz > SHA256SUMS && cat SHA256SUMS }
case "${1:-}" in ios|mac|linux|cli|sums) $1 ;; *) sed -n '2,8s/^# *//p' "$0"; exit 1 ;; esac
