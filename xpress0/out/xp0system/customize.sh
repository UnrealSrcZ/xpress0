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
