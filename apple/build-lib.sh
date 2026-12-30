#!/bin/sh
# Builds the nimbus core as an XCFramework of static libraries for the
# Network Extensions (ADR-0047): macOS (arm64, amd64), iOS devices and the
# iOS simulator (arm64, amd64). Run from the repository root:
#   make apple-lib
set -eu

out=apple/build
ldflags=${NIMBUS_LDFLAGS:--s -w -X github.com/keans/nimbus/internal/version.Version=${VERSION:-$(./scripts/version.sh)}}
macos_min=14.0
ios_min=17.0
rm -rf "$out"
mkdir -p "$out"

# build <goos> <goarch> <sdk> <clang target> <dir>
build() {
	sdk_path=$(xcrun --sdk "$3" --show-sdk-path)
	echo "building $1/$2 for $3" >&2
	mkdir -p "$out/$5"
	CGO_ENABLED=1 GOOS=$1 GOARCH=$2 \
		CC="$(xcrun --sdk "$3" -f clang)" \
		CGO_CFLAGS="-isysroot $sdk_path -target $4 -fembed-bitcode=off" \
		CGO_LDFLAGS="-isysroot $sdk_path -target $4" \
		go build -trimpath -buildmode=c-archive \
		-ldflags "$ldflags" \
		-o "$out/$5/libnimbus.a" ./cmd/libnimbus
}

build darwin arm64 macosx "arm64-apple-macos$macos_min" macos-arm64
build darwin amd64 macosx "x86_64-apple-macos$macos_min" macos-amd64
build ios arm64 iphoneos "arm64-apple-ios$ios_min" ios-arm64
build ios arm64 iphonesimulator "arm64-apple-ios$ios_min-simulator" sim-arm64
build ios amd64 iphonesimulator "x86_64-apple-ios$ios_min-simulator" sim-amd64

for p in macos sim; do
	mkdir -p "$out/$p"
	lipo -create "$out/$p-arm64/libnimbus.a" "$out/$p-amd64/libnimbus.a" -output "$out/$p/libnimbus.a"
done

# One header for all: the exported functions are the same everywhere.
mkdir -p "$out/include"
cp "$out/macos-arm64/libnimbus.h" cmd/libnimbus/nimbus_callbacks.h "$out/include/"
cat >"$out/include/module.modulemap" <<'MAP'
module NimbusCore {
    header "libnimbus.h"
    export *
}
MAP

xcodebuild -create-xcframework \
	-library "$out/macos/libnimbus.a" -headers "$out/include" \
	-library "$out/ios-arm64/libnimbus.a" -headers "$out/include" \
	-library "$out/sim/libnimbus.a" -headers "$out/include" \
	-output "$out/NimbusCore.xcframework" >/dev/null
echo "$out/NimbusCore.xcframework"
