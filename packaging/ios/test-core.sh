#!/bin/sh
# Runs the core library's tests in an iPhone simulator. Usage: test-core.sh <build folder>
set -eu
build=$(cd "$1" && pwd)
phone=$(xcrun simctl list devices available | grep -m1 iPhone | grep -oE '[0-9A-F-]{36}')
xcrun simctl boot "$phone"
xcrun simctl bootstatus "$phone"
tmp=$(mktemp -d)
export SIMCTL_CHILD_TMPDIR="$tmp"
xcrun simctl spawn "$phone" "$build/core/pmcore_c_api_test" "$tmp/c_api"
xcrun simctl spawn "$phone" "$build/core/pmcore_unit_tests"
xcrun simctl spawn "$phone" "$build/core/pmcore_capi_tests"
xcrun simctl shutdown "$phone"
