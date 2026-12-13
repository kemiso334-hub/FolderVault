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
VERSION_CODE=11
VERSION_NAME=2.0
rm -rf build && mkdir -p build/classes build/dex build/gen
aapt2 compile --dir res -o build/res.zip
aapt2 link -I "$ANDROID_JAR" --manifest AndroidManifest.xml --java build/gen --min-sdk-version "$MIN_SDK" --target-sdk-version "$TARGET_SDK" --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" -o build/base.apk build/res.zip
find src build/gen -name '*.java' > build/sources.txt
javac -source 8 -target 8 -bootclasspath "$ANDROID_JAR" -cp libs/zxing-core-3.5.3.jar -Xlint:-options -d build/classes @build/sources.txt
jar cf build/classes.jar -C build/classes .
d8 --min-api "$MIN_SDK" --lib "$ANDROID_JAR" --output build/dex build/classes.jar libs/zxing-core-3.5.3.jar
cp build/base.apk build/unsigned.apk
for dex in build/dex/classes*.dex; do jar --update --file build/unsigned.apk -C build/dex "$(basename "$dex")"; done

# --- التوقيع: Release إن وُجدت مفاتيحه خارج المستودع، وإلا Debug للتطوير ---
# مفاتيح Release لا تدخل Git أبداً: $HOME/.android/release-keys/ + keystore.properties
REL_DIR="$HOME/.android/release-keys"
KS="$HOME/.android/debug.keystore"
KEY_ALIAS="androiddebugkey"
export KS_PASS="android"
mkdir -p "$(dirname "$KS")"
if [ ! -f "$KS" ]; then keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Android Debug,O=Android,C=US"; fi
if [ -f "$REL_DIR/foldervault-release.p12" ] && [ -f "$REL_DIR/keystore.properties" ]; then
    KS="$REL_DIR/foldervault-release.p12"
    KS_PASS=$(grep '^storePassword=' "$REL_DIR/keystore.properties" | head -1 | cut -d= -f2-)
    KEY_ALIAS=$(grep '^keyAlias=' "$REL_DIR/keystore.properties" | head -1 | cut -d= -f2-)
    echo "Signing with RELEASE key (alias $KEY_ALIAS)"
else
    echo "Signing with DEBUG key (no release keys found)"
fi
apksigner sign --ks "$KS" --ks-key-alias "$KEY_ALIAS" --ks-pass env:KS_PASS --key-pass env:KS_PASS --out "build/com.shiati.foldervault.apk" build/unsigned.apk
apksigner verify "build/com.shiati.foldervault.apk" && echo "BUILD OK: build/com.shiati.foldervault.apk"

# --- Android App Bundle (اختياري: BUILD_AAB=1) عبر bundletool يدوياً ---
if [ "${BUILD_AAB:-0}" = "1" ]; then
    BUNDLETOOL_JAR="${BUNDLETOOL_JAR:-$HOME/.android/release-keys/bundletool-all.jar}"
    if [ ! -f "$BUNDLETOOL_JAR" ]; then
        echo "Downloading bundletool..."
        mkdir -p "$(dirname "$BUNDLETOOL_JAR")"
        curl -sSL -o "$BUNDLETOOL_JAR" "https://github.com/google/bundletool/releases/download/1.17.2/bundletool-all-1.17.2.jar"
    fi
    # ربط بصيغة proto لوحدة bundletool (الـ APK العادي أعلاه يبقى كما هو)
    aapt2 link -I "$ANDROID_JAR" --manifest AndroidManifest.xml --min-sdk-version "$MIN_SDK" --target-sdk-version "$TARGET_SDK" --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" --proto-format -o build/base-proto.apk build/res.zip
    rm -rf build/bundle-module && mkdir -p build/bundle-module/dex build/bundle-module/manifest
    (cd build/bundle-module && jar xf ../base-proto.apk)
    if [ -f build/bundle-module/AndroidManifest.xml ]; then
        mv build/bundle-module/AndroidManifest.xml build/bundle-module/manifest/AndroidManifest.xml
    fi
    cp build/dex/classes*.dex build/bundle-module/dex/
    (cd build/bundle-module && python3 -m zipfile -c ../module.zip .)
    java -Djava.io.tmpdir="$PWD/build" -jar "$BUNDLETOOL_JAR" build-bundle --modules=build/module.zip --output=build/foldervault-unsigned.aab
    if [ "$KS" != "$HOME/.android/debug.keystore" ]; then
        jarsigner -keystore "$KS" -storepass "$KS_PASS" -keypass "$KS_PASS" -signedjar build/com.shiati.foldervault.aab build/foldervault-unsigned.aab "$KEY_ALIAS"
    else
        cp build/foldervault-unsigned.aab build/com.shiati.foldervault.aab
        echo "WARNING: AAB unsigned (debug build) - configure release keys to sign"
    fi
    java -Djava.io.tmpdir="$PWD/build" -jar "$BUNDLETOOL_JAR" validate --bundle=build/com.shiati.foldervault.aab || true
    echo "AAB OK: build/com.shiati.foldervault.aab"
fi
