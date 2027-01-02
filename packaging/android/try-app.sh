#!/bin/sh
# Installs the app on a connected device or emulator, starts it, and saves a screenshot and log.
# Usage: try-app.sh <APK> <output folder> [<APK of the login page>]
set -u
failed=0
app=io.github.holtsoftware.passwordmanager
mkdir -p "$2"
adb install -r "$1" || exit 1
adb logcat -c
adb shell am start -W -n $app/org.qtproject.qt.android.bindings.QtActivity
sleep 25
adb exec-out screencap -p > "$2/start.png"
# Once, it stayed blank: something blocked before the app had started. Record where, if it happens again.
for try in $(seq 12); do adb logcat -d | grep -q "TLS: " && break; sleep 5; done
if ! adb logcat -d | grep -q "TLS: "; then
    echo "The app is stuck while starting"
    adb logcat -d > "$2/log-last.txt"
cat "$2/log-before-saving.txt" "$2/log-last.txt" > "$2/log.txt" 2>/dev/null
    pid=$(adb shell pidof $app | tr -d '\r')
    adb root
    adb wait-for-device
    adb shell debuggerd -b "$pid" > "$2/stuck.txt" 2>&1
    # The threads that matter: Android's main one, and Qt's.
    awk '/^"/ { show = /sysTid='"$pid"'$|[Qq]t/ } show' "$2/stuck.txt" | cut -c1-200 | head -120
    exit 1
fi

# Creates a vault, by touch. The positions fit the Pixel 6's screen of 1080 x 2400.
tap() { adb shell input tap "$1" "$2"; sleep 2; }
type_in() { tap "$1" "$2"; adb shell input text "$3"; sleep 1; adb shell input keyevent BACK; sleep 2; } # Back closes the keyboard
shot() { adb exec-out screencap -p > "$out/$1.png"; }
out=$2
ui="python3 $(dirname "$0")/ui.py"
type_in 480 1070 only-a-test-password
type_in 480 1330 only-a-test-password
shot filled
tap 400 1630
sleep 15
shot created
adb shell input keyevent SLEEP # the screen turns off, which has to lock the vault
sleep 3
adb shell input keyevent WAKEUP
adb shell wm dismiss-keyguard
sleep 4
shot locked
type_in 480 820 only-a-test-password # needs the secret key back from the Keystore
tap 540 1320 # without the keyboard, the page is lower
sleep 12
shot unlocked
$ui Add || failed=1
sleep 3
shot new-entry
tap 560 476 # Title. It has the focus already, but text typed while its keyboard connects can get mixed up
adb shell input text zebra
tap 560 710 # Username
adb shell input text eve
adb shell input keyevent BACK # closes the keyboard; the app has already suggested a password
sleep 2
shot new-entry-filled
# A new theme for the phone must not start the app again, because that would lose what was typed.
before=$(adb shell pidof $app)
bar=$(adb shell cmd overlay list | tr -d '\r' | sed -n 's/^\[x\] \(com.android.internal.systemui.navbar\..*\)/\1/p' | head -1)
other=com.android.internal.systemui.navbar.gestural
[ "$bar" = "$other" ] && other=com.android.internal.systemui.navbar.threebutton
echo "Changing the theme from '$bar' to '$other' and back"
adb shell cmd overlay enable-exclusive --category "$other" || failed=1
sleep 5
shot new-theme
if [ -n "$bar" ]; then adb shell cmd overlay enable-exclusive --category "$bar"; else adb shell cmd overlay disable "$other"; fi || failed=1
sleep 5
[ "$before" = "$(adb shell pidof $app)" ] || { echo "A new theme started the app again"; failed=1; }
adb logcat -d | grep -E "relaunch.*$app" | cut -c1-200 | tail -3
$ui Save || failed=1
sleep 3
shot saved
$ui zebra || failed=1 # the title is what was typed
adb shell settings put secure autofill_service $app/.VaultAutofillService
adb shell dumpsys autofill | grep -i "service.*$app" | head -3
if [ $# -ge 3 ]; then # fill in a login in another app
    adb install -r "$3"
    adb shell am start -W -n test.login/.Login
    sleep 3
    tap 540 600
    sleep 3
    shot autofill-offer
    adb shell input keyevent BACK
    tap 540 760 # the other field; the offer is just below it
    sleep 3
    shot autofill-offer-password
    tap 300 920
    sleep 4
    shot autofill-window
    type_in 540 1040 zebra
    shot autofill-found
    tap 540 1160
    sleep 3
    shot autofill-done
    tap 540 976 # Log in
    adb logcat -d -s TestLogin:I | tail -1 | grep "user=eve password=[^ ]\{12,\}" || { echo "Autofill didn't fill in the login"; failed=1; }
    sleep 2
    for button in =Save =Update; do $ui "$button" 2 && { echo "Android asked to save what we filled in"; failed=1; }; done

    # Log in with an account that the vault doesn't have, save it, and have it filled in.
    login_again() { adb shell am force-stop test.login; adb logcat -d >> "$out/log-before-saving.txt"; adb logcat -c; adb shell am start -W -n test.login/.Login; sleep 3; }
    type_login() { # <user> <password> <name of the pictures>: logs in, and agrees to save it
        for try in 1 2 3; do
            login_again
            type_in 540 600 "$1"
            type_in 540 760 "$2"
            # The emulator sometimes loses part of it.
            adb shell uiautomator dump /sdcard/ui.xml > /dev/null
            adb exec-out cat /sdcard/ui.xml | python3 "$(dirname "$0")/typed.py" "$1" "$2" && break
        done
        tap 540 976
        sleep 3
        shot "$3-question"
        $ui =Save 10 || { echo "Android didn't offer to save the login"; failed=1; }
        sleep 3
        shot "$3-done"
    }
    check_login() { # <user> <password> <name of the picture>: has it filled in
        login_again
        tap 540 760
        sleep 3
        tap 300 920
        sleep 4
        type_in 540 1040 "$1"
        shot "$3-found"
        tap 540 1160
        sleep 3
        tap 540 976
        sleep 1
        adb logcat -d -s TestLogin:I | tail -1 | grep "user=$1 password=$2" || {
            echo "The saved login wasn't filled in"
            failed=1
            grep -hE "PasswordManagerTest|SaveActivity|Background activity" "$out/log-before-saving.txt" | cut -c1-300 | tail -40
        }
    }
    type_login mallory new-secret-1 save
    check_login mallory new-secret-1 save

    # The same while the vault is locked: it has to wait until the vault is open.
    adb shell input keyevent SLEEP
    sleep 3
    adb shell input keyevent WAKEUP
    adb shell wm dismiss-keyguard
    sleep 3
    type_login trent new-secret-2 later
    adb logcat -d | grep -q "PasswordManagerTest: save: window" && echo "Android let the window open" || echo "Android blocked the window"
    adb shell am start -W -n $app/org.qtproject.qt.android.bindings.QtActivity
    sleep 4
    $ui "Master password" 10 || failed=1
    sleep 1
    adb shell input text only-a-test-password
    adb shell input keyevent ENTER
    sleep 15
    shot later-unlocked
    check_login trent new-secret-2 later
    adb shell input keyevent SLEEP # leaves it locked for the next test
    sleep 3
    adb shell input keyevent WAKEUP
    adb shell wm dismiss-keyguard
    sleep 3
fi
adb logcat -d > "$2/log-last.txt"
cat "$2/log-before-saving.txt" "$2/log-last.txt" > "$2/log.txt" 2>/dev/null
grep "TLS: 1 OpenSSL 3" "$2/log.txt" || { echo "Secure connections don't work"; failed=1; }
grep -E "AndroidRuntime|FATAL|passwordmanager.*(rror|arn)|qml" "$2/log.txt" | head -40
adb shell pidof $app || { echo "The app isn't running"; exit 1; }
exit $failed
