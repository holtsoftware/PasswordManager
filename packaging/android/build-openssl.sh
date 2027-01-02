#!/bin/sh
# Builds OpenSSL for Android. Usage: build-openssl.sh <x86_64|arm64> <install folder> <work folder>
# Needs ANDROID_NDK_ROOT. Update the version here when a new 3.5 release fixes a security problem.
set -eu
version=3.5.10
sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
arch=$1 prefix=$2 work=$3 api=28
case $arch in
x86_64) triple=x86_64-linux-android ;;
arm64) triple=aarch64-linux-android ;;
*) echo "Unknown architecture: $arch"; exit 1 ;;
esac
PATH=$(echo "$ANDROID_NDK_ROOT"/toolchains/llvm/prebuilt/*/bin):$PATH
export PATH ANDROID_NDK_ROOT
mkdir -p "$work" "$prefix"
cd "$work"
curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz"
echo "$sha256  openssl-$version.tar.gz" | sha256sum -c -
tar xf "openssl-$version.tar.gz"
cd "openssl-$version"
./Configure "android-$arch" "-D__ANDROID_API__=$api" no-shared no-tests no-apps no-docs "--prefix=$prefix" --libdir=lib
make -s -j"$(nproc)" build_libs
make -s install_dev
# Qt loads these at run time, under names that can't be confused with Android's own copies.
link() { # name, archive, more libraries
    name=$1 archive=$2; shift 2
    "$triple$api-clang" -shared -o "$prefix/lib/$name" "-Wl,-soname,$name" -Wl,-Bsymbolic -Wl,-z,max-page-size=16384 \
        -Wl,--whole-archive "$prefix/lib/$archive" -Wl,--no-whole-archive "$@"
    llvm-strip --strip-unneeded "$prefix/lib/$name"
}
link libcrypto_3.so libcrypto.a -ldl
link libssl_3.so libssl.a "$prefix/lib/libcrypto_3.so"
