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
    sim spawn "$phone" log show --info --last 10m --style compact \
        --predicate 'process IN {"passwordmanager", "coreauthd", "biometrickitd", "securityd"} OR eventMessage CONTAINS "pearl"' > "$out/log.txt" 2>&1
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
# In a new simulator, the service for Face ID can take minutes to start. The app must not wait for that, but the test has to.
for try in $(seq 60); do grep -q "Face ID is available" "$out/err.txt" && break; sleep 10; done
step "Waited for Face ID: $(grep "ID is" "$out/err.txt" || echo "it isn't available")"
sim io "$phone" screenshot "$out/start.png"
head -40 "$out/err.txt"
sim spawn "$phone" launchctl list | grep $app || fail "The app isn't running anymore"
sim terminate "$phone" $app

cd "$here/walkthrough" || exit 1
xcodegen generate --quiet || exit 1
step "Walkthrough"
TEST_RUNNER_OUT="$out" limit 900 xcodebuild test -project Walkthrough.xcodeproj -scheme Walkthrough \
    -destination "id=$phone" -parallel-testing-enabled NO > "$out/walkthrough.txt" 2>&1
result=$?
grep -E "error:|Keys on the screen|Test Case .*(passed|failed)" "$out/walkthrough.txt" | cut -c1-300 | head -20
[ $result = 0 ] || fail "The walkthrough failed with $result"
