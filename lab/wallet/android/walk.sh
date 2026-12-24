#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
# walk.sh PICTURES [TEST]: build the lab wallet, start a phone without a window, and walk it with test IDs:
# show, ask, unlock, answer; show, decline; show, refuse. The pictures land in the directory PICTURES.
# TEST is a class of the walk or one test of it (CallersTest, WalkTest#showDecline). Without it all of them run, and
# the engine's X509TrustTest and HttpsTransportTest on the phone too.
#
# walk.sh PICTURES --phone SERIAL: Chrome asks the wallet, on a phone in your hand that adb knows as SERIAL. It needs
# Google Play services, Chrome 141 or later and a screen lock. The script says what to press. It installs the lab
# wallet and its test, and removes both at the end.
#
# It runs on macOS: gradle/verification-metadata.xml names the build tools for that system and no other.
# It needs, already on this machine and by absolute path:
#   ANDROID_HOME  an Android SDK with platform-tools, emulator, platforms;android-36, build-tools;36.0.0
#                 and system-images;android-36;default;arm64-v8a, the plain image without a vendor's services
#                 (--phone needs neither the emulator nor the image)
#   JAVA_HOME     a JDK 21
#   GRADLE        Gradle 8.14 or a later 8.x
# The phone is made for this run in a directory of its own and removed after it.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
[ $# -ge 1 ] || { sed -n '4,21s/^# \{0,1\}//p' "$0" >&2; exit 64; }
mkdir -p "$1"
PICTURES=$(cd "$1" && pwd)
: "${ANDROID_HOME:?an absolute path}" "${JAVA_HOME:?an absolute path}" "${GRADLE:?an absolute path}"
export ANDROID_HOME JAVA_HOME
IMAGE=system-images/android-36/default/arm64-v8a
APP=org.polarisid.lab.wallet
HAND=
if [ "${2:-}" = --phone ]; then
  HAND=yes SERIAL=${3:?the serial number that adb devices prints}
  CLASSES=$APP.BrowserTest
else
  CLASSES=${2:+$APP.$2}
  CLASSES=${CLASSES:-$APP.WalkTest,$APP.CallersTest,$APP.RegistryTest,$APP.KeyTest,engine.vp.X509TrustTest,engine.vp.HttpsTransportTest}
  PORT=${WALK_PORT:-5584}
  SERIAL=emulator-$PORT
fi
ADB="$ANDROID_HOME/platform-tools/adb"
[ -n "$HAND" ] || set -- "$ANDROID_HOME/emulator/emulator" "$ANDROID_HOME/$IMAGE/system.img"
[ -z "$HAND" ] || set --
for need in "$ADB" "$ANDROID_HOME/platforms/android-36/android.jar" "$JAVA_HOME/bin/java" "$GRADLE" "$@"; do
  [ -e "$need" ] || { echo "RESULT: FAIL, missing: $need" >&2; exit 1; }
done
if [ -n "$HAND" ]; then
  [ "$("$ADB" -s "$SERIAL" get-state 2>/dev/null)" = device ] || { echo "RESULT: FAIL, adb has no phone $SERIAL that lets this computer in" >&2; exit 1; }
  for app in "$APP" "$APP.test"; do
    [ -z "$("$ADB" -s "$SERIAL" shell pm list packages "$app" | tr -d '\r' | grep -x "package:$app" || true)" ] || { echo "RESULT: FAIL, $app is already on the phone; remove it first" >&2; exit 1; }
  done
elif "$ADB" devices | grep "^$SERIAL" > /dev/null; then
  echo "RESULT: FAIL, $SERIAL is in use; set WALK_PORT" >&2; exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/walk.XXXXXX")
export ANDROID_USER_HOME="$WORK/user" ANDROID_AVD_HOME="$WORK/avd" GRADLE_USER_HOME="${GRADLE_USER_HOME:-$HOME/.gradle}"
mkdir -p "$ANDROID_USER_HOME" "$ANDROID_AVD_HOME/walk.avd"
echo '{"hasOptedIn":false}' > "$ANDROID_USER_HOME/analytics.settings"
PHONE=
INSTALLED=
finish() {
  code=$?
  if [ -n "$HAND" ] && [ -n "$INSTALLED" ]; then
    for app in "$APP.test" "$APP"; do "$ADB" -s "$SERIAL" uninstall "$app" >/dev/null 2>&1 || true; done
  fi
  if [ -n "$PHONE" ] && kill -0 "$PHONE" 2>/dev/null; then
    "$ADB" -s "$SERIAL" emu kill >/dev/null 2>&1 || true
    for _ in $(seq 1 20); do kill -0 "$PHONE" 2>/dev/null || break; sleep 1; done
    kill "$PHONE" 2>/dev/null || true
  fi
  if [ "$code" != 0 ] && [ -f "$WORK/phone.log" ]; then echo "--- the phone's last lines" >&2; tail -15 "$WORK/phone.log" >&2; fi
  rm -rf "${WORK:?}"
  exit "$code"
}
trap finish EXIT

step() { printf '%-10s %s\n' "$1" "$2"; }

# 1. The app and the walk, from a copy, so that no build output lands in the tree.
mkdir -p "$WORK/lab"
cp -R "$HERE" "$WORK/lab/android"
mkdir -p "$WORK/lab/engine/src"
cp -R "$HERE/../engine/src/main" "$HERE/../engine/src/test" "$WORK/lab/engine/src/"
"$GRADLE" --no-daemon -q -p "$WORK/lab/android" --project-cache-dir "$WORK/cache" assembleDebug assembleDebugAndroidTest
APK="$WORK/lab/android/build/outputs/apk/debug/android-debug.apk"
WALK="$WORK/lab/android/build/outputs/apk/androidTest/debug/android-debug-androidTest.apk"
[ -f "$APK" ] || APK=$(ls "$WORK"/lab/android/build/outputs/apk/debug/*.apk)
[ -f "$WALK" ] || WALK=$(ls "$WORK"/lab/android/build/outputs/apk/androidTest/debug/*.apk)
step built "$(basename "$APK") $(wc -c < "$APK" | tr -d ' ') bytes"

property() { "$ADB" -s "$SERIAL" shell getprop "$1" 2>/dev/null | tr -d '\r'; }
version() { "$ADB" -s "$SERIAL" shell dumpsys package "$1" | tr -d '\r' | sed -n 's/^ *versionName=//p' | sed -n 1p; }

# 2. A phone of this run's own: no window, no sound, no statistics, no snapshot.
if [ -z "$HAND" ]; then
cat > "$ANDROID_AVD_HOME/walk.ini" <<INI
avd.ini.encoding=UTF-8
path=$ANDROID_AVD_HOME/walk.avd
target=android-36
INI
cat > "$ANDROID_AVD_HOME/walk.avd/config.ini" <<INI
AvdId=walk
abi.type=arm64-v8a
hw.cpu.arch=arm64
hw.cpu.ncore=2
hw.ramSize=2048
hw.lcd.width=1080
hw.lcd.height=2400
hw.lcd.density=420
hw.keyboard=yes
hw.gpu.enabled=yes
hw.gpu.mode=swiftshader_indirect
disk.dataPartition.size=2G
image.sysdir.1=$IMAGE/
tag.id=default
INI
"$ANDROID_HOME/emulator/emulator" -avd walk -port "$PORT" -no-window -no-audio -no-boot-anim -no-snapshot -no-metrics \
  -camera-back none -camera-front none > "$WORK/phone.log" 2>&1 &
PHONE=$!
"$ADB" -s "$SERIAL" wait-for-device
for _ in $(seq 1 300); do
  kill -0 "$PHONE" 2>/dev/null || { echo "RESULT: FAIL, the phone stopped" >&2; exit 1; }
  [ "$(property sys.boot_completed)" = 1 ] && break
  sleep 1
done
[ "$(property sys.boot_completed)" = 1 ] || { echo "RESULT: FAIL, the phone did not start in 300 s" >&2; exit 1; }

# 3. A PIN, made for this run. Without a screen lock the phone's key store makes no key for the wallet.
PIN=$(printf '%06d' $(( (RANDOM * 32768 + RANDOM) % 1000000 )))
"$ADB" -s "$SERIAL" shell locksettings set-pin "$PIN" > /dev/null
"$ADB" -s "$SERIAL" shell svc power stayon true
# After a start the phone says that it is locked, then that it is not, and only then does its lock screen come up. So it is
# opened, locked and opened again: "locked" after "not locked" is a lock screen that is there. No answer is neither.
front() { "$ADB" -s "$SERIAL" shell dumpsys window displays | tr -d '\r' | sed -n 's/^ *mCurrentFocus=//p' | sed -n 1p; }
says() { "$ADB" -s "$SERIAL" shell dumpsys window policy | tr -d '\r' | grep -E "^ *showing=$1\$" > /dev/null; }
closed() {
  for _ in $(seq 1 60); do
    says true && return
    "$ADB" -s "$SERIAL" shell input keyevent KEYCODE_SLEEP
    sleep 1
  done
  return 1
}
# The lock screen may miss a digit, so this looks at what came of it. On a machine with too much to do the phone may put up
# its own "isn't responding" with "Close app" chosen: nothing is typed into that.
opened() {
  for _ in $(seq 1 20); do
    says false && return
    "$ADB" -s "$SERIAL" shell input keyevent KEYCODE_WAKEUP
    "$ADB" -s "$SERIAL" shell wm dismiss-keyguard
    sleep 2
    case $(front) in *"Not Responding"*) continue ;; esac
    "$ADB" -s "$SERIAL" shell input text "$PIN"
    "$ADB" -s "$SERIAL" shell input keyevent KEYCODE_ENTER
    sleep 2
  done
  return 1
}
opened && closed && opened || { echo "RESULT: FAIL, the phone could not be locked and opened; in front: $(front)" >&2; exit 1; }
# Navigation by gestures: on this image the three buttons are white on a white band.
"$ADB" -s "$SERIAL" shell cmd overlay enable-exclusive --category com.android.internal.systemui.navbar.gestural
for a in window_animation_scale transition_animation_scale animator_duration_scale; do "$ADB" -s "$SERIAL" shell settings put global $a 0; done
# The home screen may come up late too, over whatever is there by then.
home() { case $(front) in *com.android.launcher3*) ;; *) return 1 ;; esac; }
for _ in $(seq 1 60); do
  home && break
  "$ADB" -s "$SERIAL" shell input keyevent KEYCODE_HOME
  sleep 1
done
home || { echo "RESULT: FAIL, the home screen did not come; in front: $(front)" >&2; exit 1; }
"$ADB" -s "$SERIAL" logcat -G 16M
else
  step chrome "$(version com.android.chrome)"
  step services "$(version com.google.android.gms)"
fi
step phone "Android $(property ro.build.version.release), $(property ro.product.model)"

# 4. The walk.
INSTALLED=yes
"$ADB" -s "$SERIAL" install -r "$APK" > /dev/null
"$ADB" -s "$SERIAL" install -r "$WALK" > /dev/null
# Java's proxy properties do not reach an ordinary socket on the phone, so this test's own control fails there.
set -- -e class "$CLASSES" -e notClass engine.vp.HttpsTransportTest#proxiesAreIgnored
[ -n "$HAND" ] || set -- "$@" -e pin "$PIN"
{ "$ADB" -s "$SERIAL" shell am instrument -w -r "$@" "$APP.test/androidx.test.runner.AndroidJUnitRunner" 2>&1 || true; } | tee "$WORK/walk.log" |
  while IFS= read -r line; do case $line in "INSTRUMENTATION_STATUS: say="*) echo ">>> ${line#*say=}" ;; esac; done
"$ADB" -s "$SERIAL" pull "/sdcard/Android/data/$APP/files/walk/." "$PICTURES" > /dev/null 2>&1 || true
tr -d '\r' < "$WORK/walk.log" | awk -F= '/^INSTRUMENTATION_STATUS: test=/ { name = $2 }
  # 1 is a test that begins, 2 a line for the one who holds the phone.
  /^INSTRUMENTATION_STATUS_CODE: / { split($0, part, ": "); if (part[2] != 1 && part[2] != 2) printf "%-10s %s\n", (part[2] == 0 ? "ok" : "FAIL"), name }'
ran=$(tr -d '\r' < "$WORK/walk.log" | grep -c '^INSTRUMENTATION_STATUS_CODE: 1$' || true)
passed=$(tr -d '\r' < "$WORK/walk.log" | grep -c '^INSTRUMENTATION_STATUS_CODE: 0$' || true)
tests() { grep -cE '^    @Test( |$)' "$1" || true; }
want=0
for class in ${CLASSES//,/ }; do
  case $class in
    *#*) want=$((want + 1)) ;;
    engine.*) want=$((want + $(tests "$HERE/../engine/src/test/kotlin/${class//.//}.kt"))) ;;
    *) want=$((want + $(tests "$HERE/src/androidTest/kotlin/${class##*.}.kt"))) ;;
  esac
done
case ,$CLASSES, in *,engine.vp.HttpsTransportTest,*) want=$((want - 1)) ;; esac
step pictures "$(ls "$PICTURES" | grep -c '\.png$' || true) in $PICTURES"
if [ "$ran" != "$want" ] || [ "$passed" != "$want" ]; then
  grep -E "^INSTRUMENTATION_(STATUS: stack|RESULT|FAILED|CODE)|^\s+at org\.polarisid|Error|Exception" "$WORK/walk.log" | tr -d '\r' | sed -n 1,60p >&2 || true
  cp "$WORK/walk.log" "$PICTURES/walk.log"
  # The log of a phone in someone's hand is theirs.
  [ -n "$HAND" ] || "$ADB" -s "$SERIAL" logcat -d -v threadtime > "$PICTURES/phone.log" 2>/dev/null || true
  echo "RESULT: FAIL, $passed of $want tests passed; all the phone said is in $PICTURES/walk.log" >&2
  exit 1
fi
echo "RESULT: PASS, $passed of $want tests"
