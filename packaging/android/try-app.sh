#!/bin/sh
# Installs the app on a connected device or emulator, starts it, and saves a screenshot and log.
# Usage: try-app.sh <APK> <output folder>
set -u
app=io.github.holtsoftware.passwordmanager
mkdir -p "$2"
adb install -r "$1" || exit 1
adb logcat -c
adb shell am start -W -n $app/org.qtproject.qt.android.bindings.QtActivity
sleep 25
adb exec-out screencap -p > "$2/start.png"
adb logcat -d > "$2/log.txt"
grep -E "AndroidRuntime|FATAL|passwordmanager.*(rror|arn)|qml" "$2/log.txt" | head -40
adb shell pidof $app || { echo "The app isn't running"; exit 1; }
