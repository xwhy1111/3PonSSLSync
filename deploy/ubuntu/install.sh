#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/3pon-sslsync}"
BIN_SRC="${1:-./target/release/3pon-sslsync}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $EUID -ne 0 ]]; then
  echo "请使用 root 权限运行安装脚本 (sudo $0 [binary_path])"
  exit 1
fi

if [[ ! -f "$BIN_SRC" ]]; then
  echo "未找到二进制文件: $BIN_SRC"
  exit 1
fi

mkdir -p "$INSTALL_DIR/data/backups"
install -m 0755 "$BIN_SRC" "$INSTALL_DIR/3pon-sslsync"
install -m 0644 "$SCRIPT_DIR/3pon-sslsync.service" /etc/systemd/system/3pon-sslsync.service

systemctl daemon-reload
systemctl enable --now 3pon-sslsync.service

echo "3PonSSLSync 已部署至 $INSTALL_DIR"
echo "运行目录: $INSTALL_DIR/{3pon-sslsync,config.toml,data/}"
echo "控制台地址: http://$(hostname -I | awk '{print $1}'):8048"
