#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

NDK="${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/android-ndk-r26d}"
TOOLCHAIN="$NDK/build/cmake/android.toolchain.cmake"

if [ ! -f "$TOOLCHAIN" ]; then
	echo "ERROR: NDK toolchain not found at $TOOLCHAIN"
	exit 1
fi

MODULE_ID="xp0system"
MODULE_NAME="SurfaceFlingerHook"
MODULE_VER="v4.2.1"
MODULE_VERCODE="421"
BINARY_NAME="systemflingerdaemonmanager"
OUTDIR="$SCRIPT_DIR/out"
MODULEDIR="$OUTDIR/$MODULE_ID"
ZIPFILE="$OUTDIR/${MODULE_ID}.zip"

rm -rf "$OUTDIR"
mkdir -p "$OUTDIR"

BUILD_TARGETS=(
	"arm64:arm64-v8a"
	"x86_64:x86_64"
)

for TARGET in "${BUILD_TARGETS[@]}"; do
	ARCHKEY="${TARGET%%:*}"
	ABI="${TARGET##*:}"

	BUILDDIR="$SCRIPT_DIR/build-$ARCHKEY"
	rm -rf "$BUILDDIR"
	mkdir -p "$BUILDDIR"

	echo "=== Building $ARCHKEY ($ABI) ==="

	cmake -B "$BUILDDIR" -S "$SCRIPT_DIR" \
		-DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
		-DANDROID_ABI="$ABI" \
		-DANDROID_PLATFORM=android-21 \
		-DCMAKE_BUILD_TYPE=Release \
		-Wno-dev 2>&1 | tail -1

	cmake --build "$BUILDDIR" -- -j$(nproc) 2>&1 | tail -2

	ARCHDIR="$OUTDIR/$ARCHKEY"
	mkdir -p "$ARCHDIR"
	cp "$BUILDDIR/xpress0" "$ARCHDIR/$BINARY_NAME"
	chmod 755 "$ARCHDIR/$BINARY_NAME"

	echo "  $ARCHKEY: $(ls -lh "$ARCHDIR/$BINARY_NAME" | awk '{print $5}') $(file "$ARCHDIR/$BINARY_NAME" | cut -d: -f2-)"
done

echo ""
echo "=== Packaging KSU module ==="

mkdir -p "$MODULEDIR/META-INF/com/google/android"
mkdir -p "$MODULEDIR/system/bin"
mkdir -p "$MODULEDIR/service.d"

cp "$OUTDIR/arm64/$BINARY_NAME" "$MODULEDIR/system/bin/$BINARY_NAME"
chmod 755 "$MODULEDIR/system/bin/$BINARY_NAME"

cat > "$MODULEDIR/module.prop" << EOF
id=${MODULE_ID}
name=${MODULE_NAME}
version=${MODULE_VER}
versionCode=${MODULE_VERCODE}
author=android
description=System Surface Flinger hook - boosts graphics pipeline and improves FPS in games
EOF

cat > "$MODULEDIR/customize.sh" << 'CSEOF'
#!/system/bin/sh
SKIPUNZIP=1
BIN="systemflingerdaemonmanager"
DEST="/data/local/tmp"
[ -d "$DEST" ] || mkdir -p "$DEST"
ARCH=$(getprop ro.product.cpu.abi)
case "$ARCH" in
	arm64-v8a) ADIR="arm64" ;;
	armeabi-v7a|armeabi) ADIR="arm32" ;;
	x86_64) ADIR="x86_64" ;;
	x86) ADIR="x86" ;;
	*) ADIR="arm64" ;;
esac
unzip -o "$3" "$ADIR/$BIN" -d "$MODPATH" 2>/dev/null
cp -f "$MODPATH/$ADIR/$BIN" "$DEST/$BIN"
chmod 755 "$DEST/$BIN"
chown 0:2000 "$DEST/$BIN"
CSEOF
chmod 755 "$MODULEDIR/customize.sh"

cat > "$MODULEDIR/service.sh" << 'EOF'
#!/system/bin/sh
/data/local/tmp/systemflingerdaemonmanager &
EOF
chmod 755 "$MODULEDIR/service.sh"

cat > "$MODULEDIR/META-INF/com/google/android/updater-script" << 'EOF'
#MAGISK
ui_print("- SurfaceFlingerHook v4.2.1");
package_extract_dir("system", "/system");
set_perm_recursive(0, 0, 0755, 0755, "/system/bin");
EOF

cat > "$MODULEDIR/META-INF/com/google/android/update-binary" << 'EOF'
#!/sbin/sh
echo "#MAGISK"
DIR=$(dirname "$0")
exec /sbin/module_installer "$DIR/updater-script"
EOF
chmod 755 "$MODULEDIR/META-INF/com/google/android/update-binary"

cd "$MODULEDIR" && zip -r "$ZIPFILE" . > /dev/null

echo ""
echo "=== BUILD COMPLETE ==="
echo "Module: $ZIPFILE ($(ls -lh "$ZIPFILE" | awk '{print $5}'))"
echo ""
echo "Per-arch binaries:"
for TARGET in "${BUILD_TARGETS[@]}"; do
	ARCHKEY="${TARGET%%:*}"
	ARCHDIR="$OUTDIR/$ARCHKEY"
	if [ -f "$ARCHDIR/$BINARY_NAME" ]; then
		printf "  %-8s  %-8s  %s\n" "$ARCHKEY" "$(ls -lh "$ARCHDIR/$BINARY_NAME" | awk '{print $5}')" "$(file "$ARCHDIR/$BINARY_NAME" | cut -d: -f2-)"
	fi
done
