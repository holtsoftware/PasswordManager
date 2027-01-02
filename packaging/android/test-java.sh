#!/bin/sh
# Tests the parts of the Android code that don't need Android. Needs a JDK.
set -eu
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac -Xlint:all -Werror -d "$out" app/android/src/io/github/holtsoftware/passwordmanager/Fields.java app/android-tests/FieldsTest.java
java -cp "$out" io.github.holtsoftware.passwordmanager.FieldsTest
