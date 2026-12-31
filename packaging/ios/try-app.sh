#!/bin/sh
# Starts the app in an iPhone simulator, and creates and reopens a vault in it. Usage: try-app.sh <.app folder> <output folder>
set -u
app=io.github.holtsoftware.passwordmanager
bundle=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
bundle=$(cd "$bundle" && pwd) || exit 1
[ -d "$bundle" ] || { echo "There is no app at '$bundle'"; exit 1; }
xcrun lipo -info "$bundle/passwordmanager"
phone=$(xcrun simctl list devices available | grep -m1 iPhone | grep -oE '[0-9A-F-]{36}')
xcrun simctl list devices available | grep -B3 -m1 "$phone"
fail() {
    echo "$1"
    xcrun simctl spawn "$phone" log show --last 5m --style compact \
        --predicate 'eventMessage CONTAINS "passwordmanager" OR process == "passwordmanager"' > "$out/log.txt" 2>&1
    tail -40 "$out/log.txt" | cut -c1-400
    cp "$HOME"/Library/Logs/DiagnosticReports/passwordmanager* "$out" 2>/dev/null
    exit 1
}
# Show the keyboard on the screen. The Simulator app applies this, so it has to be open.
defaults write com.apple.iphonesimulator ConnectHardwareKeyboard -bool false
defaults write com.apple.iphonesimulator DevicePreferences -dict-add "$phone" "<dict><key>ConnectHardwareKeyboard</key><false/></dict>"
xcrun simctl boot "$phone"
xcrun simctl bootstatus "$phone" | tail -2
xcrun simctl spawn "$phone" defaults write com.apple.keyboard.preferences AutomaticMinimizationEnabled -bool false
open -a "$(xcode-select -p)/Applications/Simulator.app" --args -CurrentDeviceUDID "$phone" && sleep 15
xcrun simctl install "$phone" "$bundle" || fail "The app can't be installed"
started=
for try in 1 2 3; do # a simulator that has just started may still be busy
    xcrun simctl launch --stdout="$out/out.txt" --stderr="$out/err.txt" "$phone" $app && { started=1; break; }
    sleep 20
done
[ -n "$started" ] || fail "The app didn't start"
sleep 30
xcrun simctl io "$phone" screenshot "$out/start.png"
head -40 "$out/err.txt"
xcrun simctl spawn "$phone" launchctl list | grep $app || fail "The app isn't running anymore"
xcrun simctl terminate "$phone" $app

cd "$(dirname "$0")/walkthrough" || exit 1
xcodegen generate --quiet || exit 1
if ! TEST_RUNNER_OUT="$out" xcodebuild test -project Walkthrough.xcodeproj -scheme Walkthrough -destination "id=$phone" \
    -parallel-testing-enabled NO > "$out/walkthrough.txt" 2>&1; then
    grep -E "error:|failed|FAILED" "$out/walkthrough.txt" | head -20
    fail "The walkthrough failed"
fi
grep -E "Test Case .*(passed|failed)" "$out/walkthrough.txt"
