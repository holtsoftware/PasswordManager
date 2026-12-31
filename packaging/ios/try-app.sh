#!/bin/sh
# Starts the app in an iPhone simulator, and creates and reopens a vault in it. Usage: try-app.sh <.app folder> <output folder>
set -u
app=io.github.holtsoftware.passwordmanager
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
bundle=$(cd "$1" && pwd) || exit 1

step() { echo "$(date +%T) $*"; }
limit() { perl -e 'alarm shift; exec @ARGV or die "$!\n"' "$@"; } # stops a command after some seconds; macOS has no "timeout"
sim() { limit 120 xcrun simctl "$@"; }
fail() {
    step "$1"
    sim spawn "$phone" log show --last 10m --style compact --predicate 'process == "passwordmanager"' > "$out/log.txt" 2>&1
    grep -iE 'error|fault|exception' "$out/log.txt" | tail -15 | cut -c1-300
    cp "$HOME"/Library/Logs/DiagnosticReports/passwordmanager* "$out" 2>/dev/null
    exit 1
}

xcrun lipo -info "$bundle/passwordmanager"
phone=$(xcrun simctl list devices available | grep -m1 iPhone | grep -oE '[0-9A-F-]{36}')
xcrun simctl list devices available | grep -B3 -m1 "$phone"
step "Starting the simulator"
sim boot "$phone"
limit 400 xcrun simctl bootstatus "$phone" | tail -1
sim spawn "$phone" defaults write com.apple.keyboard.preferences AutomaticMinimizationEnabled -bool false
sim spawn "$phone" notifyutil -s com.apple.BiometricKit.enrollmentChanged 1 # a face for Face ID
sim spawn "$phone" notifyutil -p com.apple.BiometricKit.enrollmentChanged
sim install "$phone" "$bundle" || fail "The app can't be installed"
step "Starting the app"
started=
for try in 1 2 3; do # a simulator that has just started may still be busy
    sim launch --stdout="$out/out.txt" --stderr="$out/err.txt" "$phone" $app && { started=1; break; }
    sleep 20
done
[ -n "$started" ] || fail "The app didn't start"
sleep 30
sim io "$phone" screenshot "$out/start.png"
head -40 "$out/err.txt"
sim spawn "$phone" launchctl list | grep $app || fail "The app isn't running anymore"
sim terminate "$phone" $app

cd "$here/walkthrough" || exit 1
xcodegen generate --quiet || exit 1
walkthrough() { # name of this try
    step "Walkthrough: $1"
    mkdir -p "$out/$1"
    TEST_RUNNER_OUT="$out/$1" limit 600 xcodebuild test -project Walkthrough.xcodeproj -scheme Walkthrough \
        -destination "id=$phone" -parallel-testing-enabled NO > "$out/$1/output.txt" 2>&1
    result=$?
    grep -E "error:|Keys on the screen|Test Case .*(passed|failed)" "$out/$1/output.txt" | cut -c1-300 | head -20
    step "Finished with $result"
    return $result
}
walkthrough first && exit 0
# Perhaps for want of a keyboard on the screen. The Simulator app can turn that on, but takes a lot of the machine.
sim uninstall "$phone" $app
sim install "$phone" "$bundle"
defaults write com.apple.iphonesimulator ConnectHardwareKeyboard -bool false
defaults write com.apple.iphonesimulator DevicePreferences -dict-add "$phone" "<dict><key>ConnectHardwareKeyboard</key><false/></dict>"
step "Opening the Simulator app"
limit 60 open -a "$(xcode-select -p)/Applications/Simulator.app" --args -CurrentDeviceUDID "$phone"
sleep 20
walkthrough second || fail "The walkthrough failed"
