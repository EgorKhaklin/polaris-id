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
#   GRADLE        Gradle 9.6 or a later 9.x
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
  CLASSES=${CLASSES:-$APP.WalkTest,$APP.CallersTest,$APP.RegistryTest,$APP.KeyTest,$APP.FingerTest,engine.vp.X509TrustTest,engine.vp.HttpsTransportTest}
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
  # A phone that no longer answers must not keep the clean-up waiting: half a minute, then on. The records are collected in
  # a process group of their own (set -m), so that the end reaches the command that waits for the phone too.
  if [ "$code" != 0 ] && [ -n "$PHONE" ]; then
    set -m
    { keep || true; } < /dev/null > /dev/null 2>&1 &
    keeping=$!
    set +m
    for _ in $(seq 1 30); do kill -0 "$keeping" 2>/dev/null || break; sleep 1; done
    kill -- "-$keeping" 2>/dev/null || true
    wait "$keeping" 2>/dev/null || true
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
stop() { echo "RESULT: FAIL, $1" >&2; exit 1; }
# Beside the pictures of a run that failed: every look of the start, the emulator's log, the phone's log, and what the phone
# showed at the end. PHONE is the emulator of this run: the log and the screen of a phone in someone's hand stay theirs.
keep() {
  local left
  left=$(mktemp -d "$PICTURES/stopped-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
  cp "$WORK/start.log" "$left/start.log"
  cp "$WORK/phone.log" "$left/emulator.log"
  kill -0 "$PHONE" || return 0
  "$ADB" -s "$SERIAL" logcat -d -v threadtime > "$left/phone.log"
  "$ADB" -s "$SERIAL" exec-out screencap -p > "$left/stopped.png"
  { uptime; front; "$ADB" -s "$SERIAL" shell dumpsys window policy; } > "$left/stopped.txt"
}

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

lay() { "$ADB" -s "$SERIAL" emu finger touch "$1" && sleep 0.3 && "$ADB" -s "$SERIAL" emu finger remove; } < /dev/null > /dev/null
property() { "$ADB" -s "$SERIAL" shell getprop "$1" 2>/dev/null | tr -d '\r'; }
front() { "$ADB" -s "$SERIAL" shell dumpsys window displays | tr -d '\r' | sed -n 's/^ *mCurrentFocus=//p' | sed -n 1p; }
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
# stays TIMES STATE OTHERWISE: wait until STATE holds at three looks in a row, and do OTHERWISE after each look at which it does
# not. A phone that starts says things that hold for a moment only, so one look decides nothing, and none comes afterwards.
stays() {
  local seen=0
  for _ in $(seq 1 "$1"); do
    saw=
    if "$2"; then seen=$((seen + 1)); else seen=0; fi
    echo "$(date +%H:%M:%S) $2 $seen $saw" >> "$WORK/start.log"
    [ $seen -lt 3 ] || return 0
    [ $seen != 0 ] || "$3"
    sleep 1
  done
  return 1
}
is_started() { saw=$(property sys.boot_completed); [ "$saw" = 1 ]; }
look_alive() { kill -0 "$PHONE" 2>/dev/null || stop "the phone stopped"; }
stays 300 is_started look_alive || stop "the phone did not start in 300 looks"
"$ADB" -s "$SERIAL" logcat -G 16M || stop "the phone did not take the size of its log"

# 3. A PIN, made for this run. Without a screen lock the phone's key store makes no key for the wallet.
PIN=$(printf '%06d' $(( (RANDOM * 32768 + RANDOM) % 1000000 )))
"$ADB" -s "$SERIAL" shell locksettings set-pin "$PIN" > /dev/null || stop "the phone did not take the PIN"
"$ADB" -s "$SERIAL" shell svc power stayon true
# After a start the phone says that it is locked, then that it is not, and only then does its lock screen come up. So it is
# opened, locked and opened again: "locked" after "not locked" is a lock screen that is there. No answer is neither.
lock() { saw=$("$ADB" -s "$SERIAL" shell dumpsys window policy | tr -d '\r' | sed -n 's/^ *showing=//p' | sed -n 1p); }
is_locked() { lock; [ "$saw" = true ]; }
is_open() { lock; [ "$saw" = false ]; }
press_sleep() { "$ADB" -s "$SERIAL" shell input keyevent KEYCODE_SLEEP; }
# On a machine with too much to do the phone may put up its own "isn't responding" with "Close app" chosen. A key pressed there, the
# home key too, ends what it names, and if that is the system's interface, it starts again and locks the phone. The answer is Wait.
answer_wait() {
  local at
  "$ADB" -s "$SERIAL" shell 'rm -f /data/local/tmp/front.xml; uiautomator dump /data/local/tmp/front.xml' > /dev/null 2>&1 || true
  at=$("$ADB" -s "$SERIAL" shell cat /data/local/tmp/front.xml 2> /dev/null | tr '<>' '\n\n' | grep 'android:id/aerr_wait"' | sed 's/.* bounds="\([^"]*\)".*/\1/; s/[^0-9]/ /g') || return 0
  set -- $at
  [ $# != 4 ] || "$ADB" -s "$SERIAL" shell input tap $((($1 + $3) / 2)) $((($2 + $4) / 2))
}
# The lock screen may miss a digit, so the next look says what came of it.
type_pin() {
  "$ADB" -s "$SERIAL" shell input keyevent KEYCODE_WAKEUP
  "$ADB" -s "$SERIAL" shell wm dismiss-keyguard
  sleep 2
  case $(front) in *"Not Responding"*) answer_wait; return ;; esac
  "$ADB" -s "$SERIAL" shell input text "$PIN"
  "$ADB" -s "$SERIAL" shell input keyevent KEYCODE_ENTER
  sleep 1
}
stays 25 is_open type_pin && stays 60 is_locked press_sleep && stays 25 is_open type_pin ||
  stop "the phone could not be locked and opened; in front: $(front)"
# Navigation by gestures: on this image the three buttons are white on a white band.
"$ADB" -s "$SERIAL" shell cmd overlay enable-exclusive --category com.android.internal.systemui.navbar.gestural
for a in window_animation_scale transition_animation_scale animator_duration_scale; do "$ADB" -s "$SERIAL" shell settings put global $a 0; done
# This debug image times its own animations, and that code can end the system's interface with a null pointer (FrameTracker):
# it starts again and locks the phone over whatever test runs. A release image has it off by default, and this phone has it off too.
"$ADB" -s "$SERIAL" shell device_config put interaction_jank_monitor enabled false || stop "the phone did not take the setting"
# The home screen may come up late too, over whatever is there by then, and it may go away again for a moment.
is_home() { saw=$(front); case $saw in *com.android.launcher3*) ;; *) return 1 ;; esac; }
press_home() { case $(front) in *"Not Responding"*) answer_wait ;; *) "$ADB" -s "$SERIAL" shell input keyevent KEYCODE_HOME ;; esac; }
stays 60 is_home press_home || stop "the home screen did not come and stay; in front: $(front)"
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
  while IFS= read -r line; do
    case $line in
      "INSTRUMENTATION_STATUS: say="*) echo ">>> ${line#*say=}" ;;
      # A test wants this finger on the emulator's sensor. A phone in someone's hand has its own.
      "INSTRUMENTATION_STATUS: finger="[0-9]*) [ -n "$HAND" ] || lay "$(printf %s "${line#*finger=}" | tr -d '\r')" || true ;;
    esac
  done
"$ADB" -s "$SERIAL" pull "/sdcard/Android/data/$APP/files/walk/." "$PICTURES" > /dev/null 2>&1 || true
tr -d '\r' < "$WORK/walk.log" | awk -F= '/^INSTRUMENTATION_STATUS: test=/ { name = $2 }
  # 1 is a test that begins, 2 something it says meanwhile.
  /^INSTRUMENTATION_STATUS_CODE: / { split($0, part, ": "); if (part[2] != 1 && part[2] != 2) printf "%-10s %s\n", (part[2] == 0 ? "ok" : "FAIL"), name }'
step starts "seconds to the app's start screen:$(tr -d '\r' < "$WORK/walk.log" | sed -n 's/^INSTRUMENTATION_STATUS: start=//p' | sort -n | awk '{ printf " %.1f", $1 / 1000 }')"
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
  echo "RESULT: FAIL, $passed of $want tests passed; all the phone said is in $PICTURES/walk.log" >&2
  exit 1
fi
echo "RESULT: PASS, $passed of $want tests"
