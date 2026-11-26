#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Refuse to build evidence from anything but a clean, matching build:
# - the repository has no uncommitted or untracked change;
# - build/BUILD-INFO.txt was written at the current HEAD from a clean tree;
# - the static libraries inside the XCFramework and the generated Swift
#   bindings still have the sha256 recorded in BUILD-INFO.txt.
# Then it regenerates build/BuildInfo.swift (which compiles the library hash
# into the app).
#
# Usage: ios/verify-build.sh      Exit 0 ok, 1 refused.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
B="$HERE/build"
INFO="$B/BUILD-INFO.txt"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
refuse() { echo "verify-build: REFUSED: $*" >&2; exit 1; }

[[ -f "$INFO" ]] || refuse "no $INFO (run build-xcframework.sh)"
get() { sed -n "s/^$1=//p" "$INFO"; }
sha() { shasum -a 256 "$1" | awk '{print $1}'; }

[[ "$(git -C "$REPO" status --porcelain | wc -l | tr -d ' ')" == 0 ]] || refuse "repository has uncommitted changes"
[[ "$(get workspace_commit)" == "$(git -C "$REPO" rev-parse HEAD)" ]] || refuse "XCFramework was built at $(get workspace_commit), HEAD is $(git -C "$REPO" rev-parse HEAD)"
[[ "$(get repo_dirty_files)" == 0 ]] || refuse "XCFramework was built from a dirty tree"
[[ "$(sha "$B/SecureCoreFFI.xcframework/ios-arm64/libsecurecore_ffi.a")" == "$(get sha256_aarch64-apple-ios)" ]] || refuse "device library hash changed"
[[ "$(sha "$B/SecureCoreFFI.xcframework/ios-arm64-simulator/libsecurecore_ffi.a")" == "$(get sha256_aarch64-apple-ios-sim)" ]] || refuse "simulator library hash changed"
[[ "$(sha "$B/swift/securecore_ffi.swift")" == "$(get sha256_securecore_ffi.swift)" ]] || refuse "Swift bindings changed"
[[ "$(sha "$B/headers/securecore_ffiFFI.h")" == "$(get sha256_securecore_ffiFFI.h)" ]] || refuse "C header changed"
[[ "$(sha "$B/headers/module.modulemap")" == "$(get sha256_module.modulemap)" ]] || refuse "modulemap changed"

"$HERE/write-build-info.sh" "$B"
