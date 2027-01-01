#!/bin/sh
# Creates a passkey and signs in with it through Android, in an emulator with Android 14. Runs after try-fingerprint.sh,
# which leaves a vault, a fingerprint and the PIN 1111. Usage: try-passkeys.sh <output folder> <APK of the test browser>
set -u
app=io.github.holtsoftware.passwordmanager
out=$1
ui="python3 $(dirname "$0")/ui.py"
shot() { adb exec-out screencap -p > "$out/passkey-$1.png"; }
finger() { adb emu finger touch 1; sleep 1; adb emu finger remove; sleep 1; }
said() { adb logcat -d -s TestPasskey:I | grep "TestPasskey"; }
fail() { echo "$1"; said; shot failed; adb logcat -d > "$out/passkey-log.txt"; grep -iE "AndroidRuntime.*(FATAL|Exception|at )|CredentialManager" "$out/passkey-log.txt" | cut -c1-250 | tail -40; exit 1; }
wait_for() { # what the test browser has to say
    for _ in $(seq 15); do said | grep -q "I TestPasskey: $1" && return 0; sleep 1; done
    return 1
}

ours() { adb shell dumpsys activity activities | grep -i "ResumedActivity" | grep -q PasskeyActivity; }
through() { # Android's own windows, until ours is there: an introduction at first, and then the choice. <name of the pictures>
    for step in 1 2 3 4 5 6; do
        ours && return 0
        shot "$1-$step"
        for button in =Continue =Create "=Sign in"; do $ui "$button" 1 && break; done
        sleep 4
    done
    ours
}

adb install -r "$2" || fail "The test browser can't be installed"
adb shell settings put secure credential_service "$app/$app.PasskeyService"
adb shell settings put secure credential_service_primary "$app/$app.PasskeyService"
sleep 2
adb shell dumpsys credential | grep -i "$app" | head -5
adb logcat -c

# The vault must be open.
adb shell am start -W -n $app/org.qtproject.qt.android.bindings.QtActivity
sleep 5
if $ui "Unlock with fingerprint" 3; then sleep 3; finger; sleep 5; fi
adb shell am start -W -n test.passkey/.Site
sleep 3
$ui Register || fail "The test browser doesn't show"
sleep 5
through create || fail "Android didn't open our window to create a passkey"
sleep 2
shot create-ours
finger
wait_for registered || fail "No passkey was created"
shot created

$ui "=Sign in" || fail "The test browser is gone"
sleep 5
through get || fail "Android didn't open our window to sign in"
sleep 2
shot get-ours
finger
wait_for "signed in" || fail "Signing in didn't work"
shot signed-in

# The same request from an app that the website doesn't know. It must get nothing, whatever the user taps.
$ui "Sneak in" || fail "The test browser is gone"
sleep 5
through sneak || fail "Android didn't open our window for the other app"
sleep 12 # the website is asked
shot refused
finger
$ui =Close 10 || fail "The app wasn't told apart from a browser"
wait_for "sneak get error" || fail "The other app didn't hear that it was refused"
said | grep SNEAKED && fail "An app that the website doesn't know got a passkey"
adb logcat -d > "$out/passkey-log.txt"
adb shell am force-stop test.passkey
echo "Passkeys work"
said
