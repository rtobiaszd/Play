#!/bin/bash
# Build manual local (VM onde o daemon do Gradle falha).
# No GitHub Actions e num PC normal, o build é: gradle assembleDebug
set -e
cd "$(dirname "$0")"

export JAVA_HOME="${JAVA_HOME:-$HOME/workspace/jdk17}"
export PATH="$JAVA_HOME/bin:$PATH"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/workspace/android-sdk}"
BT="$ANDROID_HOME/build-tools/34.0.0"
ANDROID_JAR="$ANDROID_HOME/platforms/android-34/android.jar"
SRC="app/src/main/java/com/rtzd/dnsentinela"
OUT="build/manual"
KEYSTORE="${KEYSTORE:-$HOME/workspace/debug.keystore}"

mkdir -p "$OUT/classes" "$OUT/dex"
rm -rf "$OUT/classes" "$OUT/dex"
mkdir -p "$OUT/classes" "$OUT/dex"
rm -f "$OUT/app.unsigned.apk" "$OUT/app.aligned.apk" dnsentinela-ia.apk

mkdir -p "$OUT/res"
"$BT/aapt2" compile --dir app/src/main/res -o "$OUT/res"

"$BT/aapt2" link -o "$OUT/app.unsigned.apk" \
  --manifest app/src/main/AndroidManifest.xml \
  "$OUT"/res/*.flat \
  -I "$ANDROID_JAR" --auto-add-overlay \
  --min-sdk-version 29 --target-sdk-version 34 \
  --version-code 55 --version-name 0.55.0

"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 17 -target 17 -classpath "$ANDROID_JAR" \
  -d "$OUT/classes" \
  $(find "$SRC" -name "*.java")

"$BT/d8" --lib "$ANDROID_JAR" --output "$OUT/dex" \
  $(find "$OUT/classes" -name "*.class")

python3 - "$OUT" <<'PYEOF'
import sys, zipfile, shutil, os
out = sys.argv[1]
src_apk = os.path.join(out, "app.unsigned.apk")
tmp = os.path.join(out, "app.tmp.apk")
dex = os.path.join(out, "dex", "classes.dex")
with zipfile.ZipFile(src_apk) as zin, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        zout.writestr(item, zin.read(item.filename))
    zout.write(dex, "classes.dex")
shutil.move(tmp, os.path.join(out, "app.unaligned.apk"))
PYEOF

"$BT/zipalign" -f 4 "$OUT/app.unaligned.apk" "$OUT/app.aligned.apk"
"$BT/apksigner" sign --ks "$KEYSTORE" --ks-pass pass:android \
  --ks-key-alias androiddebugkey --key-pass pass:android \
  --out dnsentinela-ia.apk "$OUT/app.aligned.apk"
"$BT/apksigner" verify --verbose dnsentinela-ia.apk
"$BT/aapt2" dump badging dnsentinela-ia.apk | head -8
ls -lh dnsentinela-ia.apk
