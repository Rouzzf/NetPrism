#!/usr/bin/env bash
set -euo pipefail

PLIST_PATH="/Library/LaunchDaemons/com.netprism.daemon.plist"
APP_BUNDLE="$(cd "$(dirname "$0")/.." && pwd)/dist/NetPrism.app"
DAEMON_BIN="${APP_BUNDLE}/Contents/MacOS/netprism-daemon"
SINGBOX_BIN="${APP_BUNDLE}/Contents/Resources/sing-box"

usage() {
  echo "Usage: sudo $0 [install|uninstall|status]"
  exit 1
}

CMD="${1:-install}"
case "${CMD}" in
  install)
    if [[ "${EUID}" -ne 0 ]]; then
      echo "请使用 sudo 运行以安装 LaunchDaemon (免密码 TUN 服务)"
      exit 1
    fi
    if [[ ! -x "${DAEMON_BIN}" ]]; then
      echo "未找到 ${DAEMON_BIN}，请先执行 ./scripts/package-macos.sh"
      exit 1
    fi
    mkdir -p /Library/Application\ Support/NetPrism
    cp "${DAEMON_BIN}" /Library/Application\ Support/NetPrism/netprism-daemon
    chmod 755 /Library/Application\ Support/NetPrism/netprism-daemon
    if [[ -x "${SINGBOX_BIN}" ]]; then
      cp "${SINGBOX_BIN}" /Library/Application\ Support/NetPrism/sing-box
      chmod 755 /Library/Application\ Support/NetPrism/sing-box
    fi

    cat > "${PLIST_PATH}" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.netprism.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Library/Application Support/NetPrism/netprism-daemon</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>NETPRISM_SINGBOX_PATH</key>
    <string>/Library/Application Support/NetPrism/sing-box</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
PLIST
    launchctl unload "${PLIST_PATH}" >/dev/null 2>&1 || true
    launchctl load -w "${PLIST_PATH}"
    echo "com.netprism.daemon 已安装并启动（/tmp/netprism-daemon.sock）"
    ;;
  uninstall)
    launchctl unload -w "${PLIST_PATH}" >/dev/null 2>&1 || true
    rm -f "${PLIST_PATH}" /tmp/netprism-daemon.sock
    rm -rf /Library/Application\ Support/NetPrism
    echo "com.netprism.daemon 已卸载"
    ;;
  status)
    launchctl list | grep netprism || echo "未运行"
    ;;
  *)
    usage
    ;;
esac
