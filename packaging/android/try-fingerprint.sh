#!/bin/sh
# Tests fingerprint unlock in an emulator, after try-app.sh has made a vault. Usage: try-fingerprint.sh <output folder>
set -u
app=io.github.holtsoftware.passwordmanager
out=$1
ui="python3 $(dirname "$0")/ui.py"
shot() { adb exec-out screencap -p > "$out/finger-$1.png"; }
finger() { adb emu finger touch "$1"; sleep 1; adb emu finger remove; sleep 1; }
start_app() { adb shell am start -W -n $app/org.qtproject.qt.android.bindings.QtActivity; sleep 8; }
fail() { echo "$1"; shot failed; adb logcat -d > "$out/finger-log.txt"; exit 1; }

# Add a fingerprint to the phone, as a user would in its settings.
adb shell locksettings set-pin 1111
adb shell am start -a android.settings.FINGERPRINT_ENROLL
sleep 4
adb shell input text 1111
adb shell input keyevent ENTER
sleep 4
shot enroll
for button in more "i agree" agree next start; do $ui "$button" 3; done
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do finger 1; done
shot enrolled
$ui done 5
adb shell dumpsys fingerprint | grep -m1 -i '"count":[1-9]' || fail "The emulator has no fingerprint, so there is nothing to test"

# Turn it on in the app. The vault may have locked by now.
start_app
shot app
if $ui "Master password" 3; then
    sleep 1
    adb shell input text only-a-test-password
    adb shell input keyevent ENTER
    sleep 12
else
    adb shell input keyevent BACK # from the login's page to the list, which has the menu
    sleep 3
fi
shot list
$ui "More Actions" 5
sleep 2
shot menu
$ui "Unlock with fingerprint" 8 || fail "The menu has no fingerprint unlock"
sleep 2
shot question
$ui OK 8 || fail "The question didn't appear"
sleep 3
shot prompt
finger 1
sleep 3
shot on

# Start again: the fingerprint alone has to open the vault.
adb shell am force-stop $app
start_app
shot restarted
$ui "Unlock with fingerprint" 10 || fail "Fingerprint unlock isn't offered after a restart"
sleep 3
finger 2 # someone else's
sleep 2
shot wrong-finger
# Android's prompt can't be photographed, but its log says what it decided, and the app must not have opened the vault.
adb logcat -d | grep -q "onAuthenticated(false)" || fail "The wrong finger wasn't tried"
adb shell uiautomator dump /sdcard/ui.xml > /dev/null
adb exec-out cat /sdcard/ui.xml | grep -q zebra && fail "The wrong finger opened the vault"
finger 1
sleep 5
shot unlocked
$ui zebra 10 || fail "The fingerprint didn't open the vault"
adb logcat -d > "$out/finger-log.txt"
