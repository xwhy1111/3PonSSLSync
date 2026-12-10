#!/usr/bin/env bash
set -euo pipefail
export COPYFILE_DISABLE=1

# Build Synology DSM 7 SPK for DS920+ (x86_64 / geminilake) or ARM64
# Uses POSIX ustar without leading "./" or macOS xattr headers so DSM 7 synopkg accepts it cleanly.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BIN_PATH="${1:-$REPO_ROOT/dist/3pon-sslsync-linux-x86_64}"
SPK_ARCH="${2:-x86_64}"
SPK_VERSION="${3:-0.1.0-0001}"
OUT_DIR="$REPO_ROOT/dist"

if [[ ! -f "$BIN_PATH" ]]; then
  echo "错误: 未找到目标 Linux 二进制文件: $BIN_PATH"
  exit 1
fi

ARCH_SLUG="$(echo "$SPK_ARCH" | awk '{print $1}')"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/package_root/ui/images" "$STAGE/package_root/etc" "$STAGE/package_root/data/backups" "$STAGE/spk/conf" "$STAGE/spk/scripts" "$OUT_DIR"

# 1. Assemble package.tgz contents (no leading "./", no macOS xattrs)
cp "$BIN_PATH" "$STAGE/package_root/3pon-sslsync"
chmod 755 "$STAGE/package_root/3pon-sslsync"
cp "$SCRIPT_DIR/scripts/grant-root.sh" "$STAGE/package_root/grant-root.sh"
chmod 755 "$STAGE/package_root/grant-root.sh"
cp "$SCRIPT_DIR/conf/3pon-sslsync.sc" "$STAGE/package_root/etc/3pon-sslsync.sc"

cp "$SCRIPT_DIR/ui/config" "$STAGE/package_root/ui/config"
cp "$SCRIPT_DIR/PACKAGE_ICON.PNG" "$STAGE/package_root/ui/images/icon_72.png"
cp "$SCRIPT_DIR/PACKAGE_ICON_256.PNG" "$STAGE/package_root/ui/images/icon_256.png"

TAR_EXTRA=()
if tar --help 2>&1 | grep -q -- "--no-xattrs"; then
  TAR_EXTRA+=(--no-xattrs)
fi

(cd "$STAGE/package_root" && tar --format=ustar ${TAR_EXTRA[@]+"${TAR_EXTRA[@]}"} -czf "$STAGE/spk/package.tgz" 3pon-sslsync grant-root.sh etc ui data)

# Compute extractsize (KB) and md5 checksum of package.tgz
EXTRACTSIZE="$(du -sk "$STAGE/package_root" | awk '{print $1}')"
if command -v md5sum >/dev/null 2>&1; then
  CHECKSUM="$(md5sum "$STAGE/spk/package.tgz" | awk '{print $1}')"
else
  CHECKSUM="$(md5 -q "$STAGE/spk/package.tgz")"
fi

# 2. Assemble outer SPK metadata, icons, conf, and scripts
sed -e "s/__VERSION__/${SPK_VERSION}/g" \
    -e "s/__ARCH__/${SPK_ARCH}/g" \
    -e "s/__CHECKSUM__/${CHECKSUM}/g" \
    -e "s/__EXTRACTSIZE__/${EXTRACTSIZE}/g" \
    "$SCRIPT_DIR/INFO.tmpl" > "$STAGE/spk/INFO"

cp "$SCRIPT_DIR/PACKAGE_ICON.PNG" "$STAGE/spk/PACKAGE_ICON.PNG"
cp "$SCRIPT_DIR/PACKAGE_ICON_256.PNG" "$STAGE/spk/PACKAGE_ICON_256.PNG"
cp "$SCRIPT_DIR/conf/privilege" "$STAGE/spk/conf/privilege"
cp "$SCRIPT_DIR/conf/resource" "$STAGE/spk/conf/resource"
cp "$SCRIPT_DIR/conf/3pon-sslsync.sc" "$STAGE/spk/conf/3pon-sslsync.sc"

for s in preinst postinst preuninst postuninst preupgrade postupgrade start-stop-status; do
  cp "$SCRIPT_DIR/scripts/$s" "$STAGE/spk/scripts/$s"
  chmod 755 "$STAGE/spk/scripts/$s"
done

OUT_SPK="$OUT_DIR/3PonSSLSync-${SPK_VERSION}-${ARCH_SLUG}.spk"
(cd "$STAGE/spk" && tar --format=ustar ${TAR_EXTRA[@]+"${TAR_EXTRA[@]}"} -cf "$OUT_SPK" INFO PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG package.tgz conf scripts)

echo "SPK 构建完成: $OUT_SPK (extractsize=${EXTRACTSIZE}KB, md5=${CHECKSUM})"
ls -lh "$OUT_SPK"
