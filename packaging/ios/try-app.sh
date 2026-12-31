#!/bin/sh
# Starts the app in an iPhone simulator and takes a picture. Usage: try-app.sh <.app folder> <output folder>
set -u
app=io.github.holtsoftware.passwordmanager
mkdir -p "$2"
phone=$(xcrun simctl list devices available | grep -m1 iPhone | grep -oE '[0-9A-F-]{36}')
xcrun simctl boot "$phone"
xcrun simctl bootstatus "$phone"
xcrun simctl install "$phone" "$1" || exit 1
xcrun simctl launch --stdout="$2/out.txt" --stderr="$2/err.txt" "$phone" $app || exit 1
sleep 25
xcrun simctl io "$phone" screenshot "$2/start.png"
cat "$2/err.txt" | head -40
xcrun simctl spawn "$phone" launchctl list | grep $app || { echo "The app isn't running"; exit 1; }
