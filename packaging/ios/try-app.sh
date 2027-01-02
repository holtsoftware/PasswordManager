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
# A new simulator starts hundreds of programs. With too little left for it, its graphics service ends, and the app with it.
settle() {
    for try in $(seq 40); do
        load=$(sysctl -n vm.loadavg | awk '{print int($2)}')
        [ "$load" -lt 12 ] && break
        sleep 15
    done
    step "The computer's load is $load"
}
start_phone() {
    step "Starting the simulator"
    sim boot "$phone"
    limit 400 xcrun simctl bootstatus "$phone" | tail -1
    sim spawn "$phone" defaults write com.apple.keyboard.preferences AutomaticMinimizationEnabled -bool false
    sim spawn "$phone" notifyutil -s com.apple.BiometricKit.enrollmentChanged 1 # a face for Face ID
    sim spawn "$phone" notifyutil -p com.apple.BiometricKit.enrollmentChanged
    settle
    sim install "$phone" "$bundle" || fail "The app can't be installed"
}
[ -n "${CI:-}" ] && sudo -n mdutil -a -i off > /dev/null 2>&1 # nobody searches for files there
# Before the simulator starts, so that they don't compete.
cd "$here/walkthrough" || exit 1
xcodegen generate --quiet || exit 1
step "Building the walkthrough"
limit 900 xcodebuild build-for-testing -project Walkthrough.xcodeproj -scheme Walkthrough -derivedDataPath "$here/walkthrough/build" \
    -destination "id=$phone" > "$out/build.txt" 2>&1 || { grep -E 'error' "$out/build.txt" | head -20; fail "The walkthrough can't be built"; }
start_phone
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

# Once a minute, record what the app and the computer are doing.
record() { # the walkthrough's number, and the minute
    f="$out/recorded/$1-$(printf %02d "$2").txt"
    { date; sim spawn "$phone" launchctl list | grep -oE '[^[:space:]]*(UIKitApplication|ViewService|[Aa]uto[Ff]ill|Authentication)[^[]*' | tr '\n' ' '; top -l 2 -n 8 -o cpu -stats pid,command,cpu,time | tail -20; } > "$f" 2>&1
    for pid in $(pgrep -x passwordmanager; pgrep -x autofill); do
        sudo -n perl -e 'alarm shift; exec @ARGV' 40 sample "$pid" 1 -mayDie -file "$f.$pid" >> "$f" 2>&1
        sudo -n cat "$f.$pid" 2>/dev/null | sed -n '/^Date/p;/Call graph/,/Total number/p' | cut -c1-200 | head -250 >> "$f"
        sudo -n rm -f "$f.$pid"
    done
}
mkdir -p "$out/recorded"
walkthrough() { # its number
    step "Walkthrough $1"
    TEST_RUNNER_OUT="$out" limit 2200 xcodebuild test-without-building -project Walkthrough.xcodeproj -scheme Walkthrough \
        -derivedDataPath "$here/walkthrough/build" \
        -destination "id=$phone" -parallel-testing-enabled NO > "$out/walkthrough-$1.txt" 2>&1 &
    test=$!
    seconds=0
    while kill -0 $test 2>/dev/null; do
        sleep 5
        seconds=$((seconds + 5))
        crash=$(ls "$HOME"/Library/Logs/DiagnosticReports/passwordmanager* "$HOME"/Library/Logs/DiagnosticReports/autofill* 2>/dev/null | head -1)
        [ -n "$crash" ] && { step "Crashed: $crash"; sleep 5; kill $test; break; } # XCTest would wait for it until the end
        [ $((seconds % 60)) = 0 ] && record "$1" $((seconds / 60))
    done
    wait $test
    result=$?
    grep -E "error:|Keys on the screen|Turning on autofill|iOS's window|for codes:|with Face ID, attempt [^1]|Test Case .*(passed|failed)" "$out/walkthrough-$1.txt" | cut -c1-300 | head -20
    step "Finished with $result"
}
# Written as it happens, because looking it up afterwards can take longer than there is time for. Not at debug level:
# that alone keeps a processor busy.
start_log() {
    xcrun simctl spawn "$phone" log stream --style compact --predicate \
        '(process IN {"passwordmanager", "autofill"} AND sender IN {"passwordmanager", "autofill"}) OR (subsystem == "com.apple.LocalAuthentication" AND process == "coreauthd")' \
        >> "$out/live.txt" 2>&1 &
    logger=$!
}
python3 -m http.server 8123 --bind 127.0.0.1 --directory "$here/website" > "$out/website.txt" 2>&1 & # for the passkeys
website=$!
trap 'kill $logger $website 2>/dev/null' EXIT
start_log
crash=
walkthrough 1
# Only the simulator's own failures get a second try, never a crash of the app's.
if [ -n "$crash" ]; then
    cp "$crash" "$out"
    grep -q SimMetalHost "$crash" || fail "The app crashed"
    rm "$crash"
    result=142
fi
if [ $result = 142 ] || { [ $result != 0 ] && grep -qE "main thread busy|Timed out while|UI activation timed out" "$out/walkthrough-1.txt" "$out/live.txt"; }; then # too slow, rather than wrong
    echo "::warning::The iOS app or its simulator froze. See the folder 'recorded'. Trying once more."
    mkdir -p "$out/frozen" && mv "$out"/[0-9]*.png "$out"/[0-9]*.txt "$out/frozen"
    kill $logger 2>/dev/null
    sim shutdown "$phone"
    sim erase "$phone" || fail "The simulator can't be started over"
    start_phone
    start_log
    walkthrough 2
fi
[ $result = 0 ] || fail "The walkthrough failed with $result"
if grep -q "Autofill for codes:" "$out"/walkthrough-*.txt; then
    grep -q "Gave iOS the text to insert$" "$out/live.txt" || fail "Autofill never gave iOS the text to insert"
    grep -q "Autofill for codes: NEVER ARRIVED" "$out"/walkthrough-*.txt && echo "::warning::iOS took the 2FA code from autofill, but never put it in the field."
fi
exit 0
