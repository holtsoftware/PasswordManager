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
    echo "What the app and Face ID logged last:"
    grep -vE 'Skipping processing|not available in this platform|not active|racking|created|deallocated' "$out/live.txt" 2>/dev/null | tail -40 | cut -c1-400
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
slow=900 # seconds. It normally takes under ten minutes, so by then, record what the app is doing.
walkthrough() { # its number
    step "Walkthrough $1"
    TEST_RUNNER_OUT="$out" limit 1500 xcodebuild test -project Walkthrough.xcodeproj -scheme Walkthrough \
        -destination "id=$phone" -parallel-testing-enabled NO > "$out/walkthrough-$1.txt" 2>&1 &
    test=$!
    seconds=0
    while kill -0 $test 2>/dev/null; do
        sleep 5
        seconds=$((seconds + 5))
        [ $seconds = $slow ] || continue
        for pid in $(pgrep -x passwordmanager); do limit 60 sample "$pid" 3 -file "$out/frozen-$1-$pid.txt" > /dev/null 2>&1; done
    done
    wait $test
    result=$?
    grep -E "error:|Keys on the screen|Test Case .*(passed|failed)" "$out/walkthrough-$1.txt" | cut -c1-300 | head -20
    step "Finished with $result"
}
# Written as it happens, because looking it up afterwards can take longer than there is time for.
xcrun simctl spawn "$phone" log stream --level debug --style compact --predicate \
    '(process == "passwordmanager" AND sender == "passwordmanager") OR (subsystem == "com.apple.LocalAuthentication" AND process IN {"passwordmanager", "coreauthd"})' \
    > "$out/live.txt" 2>&1 &
logger=$!
trap 'kill $logger 2>/dev/null' EXIT
walkthrough 1
if [ $result = 142 ]; then # out of time, rather than failed
    echo "::warning::The iOS app or its simulator froze. See frozen-1-*.txt. Trying once more."
    for f in "$out"/frozen-1-*.txt; do [ -f "$f" ] && sed -n '/Call graph/,/Total number/p' "$f" | cut -c1-220 | head -70; done
    mkdir -p "$out/frozen" && mv "$out"/[0-9]*.png "$out"/[0-9]*.txt "$out/frozen"
    sim terminate "$phone" $app
    sim uninstall "$phone" $app
    sim install "$phone" "$bundle" || fail "The app can't be installed again"
    walkthrough 2
fi
[ $result = 0 ] || fail "The walkthrough failed with $result"
