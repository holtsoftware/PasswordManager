#!/bin/sh
# Opens an existing vault from a folder outside of the app, through Android's own folder picker, as if another app
# synced it. Removes what the app had. Usage: try-folder.sh <output folder>
set -u
app=io.github.holtsoftware.passwordmanager
here=$(dirname "$0")
out=$1
ui="python3 $here/ui.py"
vault=/sdcard/Documents/TestVault
shot() { adb exec-out screencap -p > "$out/folder-$1.png"; }
start_app() { adb shell am start -W -n $app/org.qtproject.qt.android.bindings.QtActivity; sleep 10; }
fail() { echo "$1"; shot failed; adb logcat -d > "$out/folder-log.txt"; adb shell ls -lR "$vault"; exit 1; }
files() { adb shell ls "$vault/entries" | grep -c .; }
type_in() { # <the field's name> <text>
    $ui "$1" 8 || { adb shell input swipe 540 1500 540 800; sleep 1; $ui "$1" 8; } || fail "There is no field '$1'"
    sleep 2
    adb shell input text "$2"
    sleep 1
    adb shell input keyevent BACK # closes the keyboard
    sleep 2
}
add_login() { # its title
    $ui Add || fail "The vault isn't open"
    sleep 3
    $ui Title || fail "There is no field for the title"
    sleep 1
    adb shell input text "$1"
    sleep 1
    adb shell input keyevent BACK
    sleep 2
    $ui Save || fail "There is no Save"
    sleep 8 # until it is in the folder too
}

adb shell pm clear $app
adb shell mkdir -p /sdcard/Documents
adb push "$here/test-vault" "$vault"
before=$(files)
echo "Files in the folder: $before"
[ "$before" -ge 1 ] || fail "The vault isn't on the phone"
adb logcat -c
start_app
$ui "Add existing vault" || fail "Existing vaults can't be added"
sleep 2
shot setup
$ui "Choose…" || fail "There is no button to choose a folder"
sleep 5
shot picker
$ui TestVault 5 || { $ui Documents 5; sleep 3; $ui TestVault 10; } || fail "The picker doesn't show the folder"
sleep 3
shot picked
$ui "Use this folder" || fail "The folder can't be used"
sleep 2
$ui Allow || fail "Android didn't ask for permission"
sleep 3
shot chosen
type_in "Master password" only-a-test-password
type_in "Secret key" "$(tr -d '\r\n' < "$here/test-vault.key")"
shot typed
$ui "Add vault" 5 || { adb shell input swipe 540 1500 540 800; sleep 1; $ui "Add vault"; } || fail "There is no button to add it"
sleep 20
shot opened
$ui "Folder login" || fail "The vault didn't open"
sleep 2
adb shell input keyevent BACK
sleep 2
add_login kangaroo
shot saved
[ "$(files)" -eq $((before + 1)) ] || fail "The new login isn't in the folder"

# Android must still allow it after a restart.
adb shell am force-stop $app
start_app
type_in "Master password" only-a-test-password
$ui Unlock 5
sleep 12
shot restarted
$ui kangaroo || fail "The vault didn't open again"
sleep 2
adb shell input keyevent BACK
sleep 2
add_login walrus
[ "$(files)" -eq $((before + 2)) ] || fail "The folder can't be changed anymore after a restart"
shot done
adb logcat -d > "$out/folder-log.txt"
echo "Vaults in folders work"
