#!/bin/sh
# Builds one of the apps in app/android-tests: login-app for autofill, or passkey-app.
# Usage: build-test-app.sh <its name> <APK to write>. Needs ANDROID_HOME and a JDK.
set -eu
source=$(dirname "$0")/../../app/android-tests/$1
tools=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1)
platform=$ANDROID_HOME/platforms/android-34/android.jar
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
javac --release 8 -Xlint:-options -cp "$platform" -d "$work/classes" "$source"/*.java
"$tools/d8" --min-api 28 --lib "$platform" --output "$work" $(find "$work/classes" -name "*.class")
"$tools/aapt2" link -o "$work/app.apk" -I "$platform" --manifest "$source/AndroidManifest.xml"
(cd "$work" && zip -q app.apk classes.dex)
"$tools/zipalign" -f 4 "$work/app.apk" "$work/aligned.apk"
keytool -genkeypair -keystore "$work/key.jks" -storepass testing -alias test -keyalg RSA -keysize 2048 -dname CN=Test
"$tools/apksigner" sign --ks "$work/key.jks" --ks-pass pass:testing --out "$2" "$work/aligned.apk"
