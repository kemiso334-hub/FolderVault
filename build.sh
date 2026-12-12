#!/bin/sh
set -eu
# التعامل مع تنفيذ الملف من جذر المستودع أو من مجلد FolderVault
if [ -d FolderVault ]; then
    cd FolderVault
fi
MIN_SDK=26
TARGET_SDK=35
# استخدام ANDROID_HOME أو المسار الافتراضي
if [ -z "$ANDROID_HOME" ]; then
    ANDROID_HOME="$HOME/android-sdk"
fi
ANDROID_JAR="$ANDROID_HOME/platforms/android-36/android.jar"
VERSION_CODE=1
VERSION_NAME=1.0
rm -rf build && mkdir -p build/classes build/dex build/gen
aapt2 compile --dir res -o build/res.zip
aapt2 link -I "$ANDROID_JAR" --manifest AndroidManifest.xml --java build/gen --min-sdk-version "$MIN_SDK" --target-sdk-version "$TARGET_SDK" --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" -o build/base.apk build/res.zip
find src build/gen -name '*.java' > build/sources.txt
javac -source 8 -target 8 -bootclasspath "$ANDROID_JAR" -Xlint:-options -d build/classes @build/sources.txt
jar cf build/classes.jar -C build/classes .
d8 --min-api "$MIN_SDK" --lib "$ANDROID_JAR" --output build/dex build/classes.jar
cp build/base.apk build/unsigned.apk
for dex in build/dex/classes*.dex; do jar --update --file build/unsigned.apk -C build/dex "$(basename "$dex")"; done
KS="$HOME/.android/debug.keystore"
mkdir -p "$(dirname "$KS")"
if [ ! -f "$KS" ]; then keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Android Debug,O=Android,C=US"; fi
export KS_PASS=android
apksigner sign --ks "$KS" --ks-key-alias androiddebugkey --ks-pass env:KS_PASS --key-pass env:KS_PASS --out "build/com.shiati.foldervault.apk" build/unsigned.apk
apksigner verify "build/com.shiati.foldervault.apk" && echo "BUILD OK: build/com.shiati.foldervault.apk"
