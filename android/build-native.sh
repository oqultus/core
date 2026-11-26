#!/usr/bin/env bash
# Build securecore-ffi for Android (arm64-v8a) and generate its Kotlin bindings into build/rust/,
# where the :securecore Gradle module picks them up. Run from anywhere:
#
#   android/build-native.sh                            # app build (core API only)
#   SECURECORE_FEATURES=lab-api android/build-native.sh  # lab app (lab/test entry points)
#
# Needs: the pinned Rust toolchain (rust-toolchain.toml) with target
# aarch64-linux-android, and an Android NDK (ANDROID_NDK_HOME, default
# $HOME/android-sdk/ndk/26.1.10909125).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
ws="$(cd "$here/.." && pwd)"
ndk="${ANDROID_NDK_HOME:-$HOME/android-sdk/ndk/26.1.10909125}"
tc="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
api=26

export CC_aarch64_linux_android="$tc/aarch64-linux-android${api}-clang"
export AR_aarch64_linux_android="$tc/llvm-ar"
# Vendored OpenSSL (SQLCipher's cipher provider, at rest only) builds with the NDK tools too.
export RANLIB_aarch64_linux_android="$tc/llvm-ranlib"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$tc/aarch64-linux-android${api}-clang"
# 16 KB page-size compatibility (required on Android 15+ devices with 16 KB pages, and by Google
# Play): align every LOAD segment to 16 KiB. Without it Android 16/17 flags the library.
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"

cd "$ws"
cargo build --locked -p securecore-ffi --release --target aarch64-linux-android ${SECURECORE_FEATURES:+--features "$SECURECORE_FEATURES"}
# Bindings are generated from a host build: the release profile strips the
# symbols that carry UniFFI's metadata.
cargo build --locked -p securecore-ffi ${SECURECORE_FEATURES:+--features "$SECURECORE_FEATURES"}
rm -rf "$here/build/rust"
mkdir -p "$here/build/rust/jniLibs/arm64-v8a" "$here/build/rust/kotlin"
cp target/aarch64-linux-android/release/libsecurecore_ffi.so "$here/build/rust/jniLibs/arm64-v8a/"
cargo run -q --manifest-path tools/uniffi-bindgen/Cargo.toml -- \
  generate --library target/debug/libsecurecore_ffi.so --language kotlin --no-format \
  --out-dir "$here/build/rust/kotlin"
so="$here/build/rust/jniLibs/arm64-v8a/libsecurecore_ffi.so"
# Fail if any LOAD segment is aligned below 16 KiB.
if "$tc/llvm-readelf" -lW "$so" | awk '/LOAD/ {print $NF}' | grep -qvE '^0x(4000|8000|10000)$'; then
  echo "libsecurecore_ffi.so is not 16 KB aligned" >&2; exit 1
fi
sha256sum "$so"
