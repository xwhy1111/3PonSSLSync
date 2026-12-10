#!/bin/sh
# Admin-authorized Root service setup for Synology DSM 7 (DS920+ / x86_64)
# Run ONCE via DSM Control Panel -> Task Scheduler (User: root) or SSH `sudo`.
set -e

if [ "$(id -u)" -ne 0 ]; then
  echo "请以 root 权限执行此脚本 (sudo $0 或通过 DSM 任务计划选择 root 运行)"
  exit 1
fi

TARGET="/var/packages/3PonSSLSync/target"
BIN="${TARGET}/3pon-sslsync"
PID_FILE="${TARGET}/data/3pon-sslsync.pid"
UNIT_PATH="/etc/systemd/system/3pon-sslsync-root.service"

if [ ! -x "$BIN" ]; then
  echo "未找到 ${BIN}，请先在 DSM 套件中心安装 3PonSSLSync.spk"
  exit 1
fi

# Stop any unprivileged package instance holding port 8048
if [ -f "$PID_FILE" ]; then
  kill "$(cat "$PID_FILE")" 2>/dev/null || true
  rm -f "$PID_FILE"
  sleep 1
fi

mkdir -p "${TARGET}/data/backups"
chown -R root:root "${TARGET}/data"

cat > "$UNIT_PATH" <<EOF
[Unit]
Description=3PonSSLSync Root Certificate Sync Service (DSM 7)
After=network-online.target nginx.service

[Service]
Type=simple
User=root
WorkingDirectory=${TARGET}
ExecStart=${BIN} --dir ${TARGET} --adapter dsm7
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable 3pon-sslsync-root.service
systemctl restart 3pon-sslsync-root.service
echo "3PonSSLSync 已以 Root 权限在端口 8049 启动，可直接同步 DSM 7 系统证书。"
