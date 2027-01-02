#!/bin/sh
# Runs the core library's tests on a connected Android device or emulator.
# Usage: test-core.sh <build folder> <NDK folder> <NDK architecture, such as x86_64-linux-android>
set -eu
build=$1 ndk=$2 arch=$3
dir=/data/local/tmp/pmcore
adb shell "rm -rf $dir && mkdir -p $dir/tmp"
adb push "$build/core/libpmcore.so" "$build/core/pmcore_c_api_test" "$build/core/pmcore_unit_tests" "$build/core/pmcore_capi_tests" \
    "$(echo "$ndk"/toolchains/llvm/prebuilt/*/sysroot/usr/lib/"$arch"/libc++_shared.so)" $dir/
for test in "pmcore_c_api_test $dir/tmp/c_api" pmcore_unit_tests pmcore_capi_tests; do
    echo "== $test"
    adb shell "cd $dir && chmod +x pmcore_* && TMPDIR=$dir/tmp LD_LIBRARY_PATH=$dir ./$test"
done
