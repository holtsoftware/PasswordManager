#!/bin/sh
# Builds the login page for testing autofill. Usage: build-login-app.sh <APK to write>. Needs ANDROID_HOME and a JDK.
set -eu
source=$(dirname "$0")/../../app/android-tests/login-app
tools=$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -1)
platform=$ANDROID_HOME/platforms/android-34/android.jar
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
javac --release 8 -Xlint:-options -cp "$platform" -d "$work/classes" "$source/Login.java"
"$tools/d8" --min-api 28 --lib "$platform" --output "$work" "$work"/classes/test/login/*.class
"$tools/aapt2" link -o "$work/app.apk" -I "$platform" --manifest "$source/AndroidManifest.xml"
(cd "$work" && zip -q app.apk classes.dex)
"$tools/zipalign" -f 4 "$work/app.apk" "$work/aligned.apk"
keytool -genkeypair -keystore "$work/key.jks" -storepass testing -alias test -keyalg RSA -keysize 2048 -dname CN=Test
"$tools/apksigner" sign --ks "$work/key.jks" --ks-pass pass:testing --out "$1" "$work/aligned.apk"
