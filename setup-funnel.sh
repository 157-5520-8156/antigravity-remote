#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
NODE_BIN="$(command -v node)"
RUNTIME_DIR="$HOME/.antigravity-remote-auth"
PLIST="$HOME/Library/LaunchAgents/com.local.ag-remote-auth.plist"
ACTION="${1:-start}"
FUNNEL_PORT="${FUNNEL_PORT:-8443}"
AUTH_PORT="${AUTH_PORT:-8791}"
UPSTREAM_PORT="${UPSTREAM_PORT:-8790}"

if [[ "$ACTION" == "stop" ]]; then
  tailscale funnel --https="$FUNNEL_PORT" off 2>/dev/null || true
  launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
  rm -f "$PLIST"
  echo "✅ 已关闭端口 ${FUNNEL_PORT} 的 Tailscale Funnel 并停止鉴权网关（未影响其他 Funnel 规则）"
  exit 0
fi

# Copy auth-proxy.mjs outside ~/Documents so macOS launchd is never blocked by TCC privacy checks
mkdir -p "$RUNTIME_DIR" "$HOME/Library/LaunchAgents"
chmod 700 "$RUNTIME_DIR"
cp "$DIR/auth-proxy.mjs" "$RUNTIME_DIR/auth-proxy.mjs"
chmod 700 "$RUNTIME_DIR/auth-proxy.mjs"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.local.ag-remote-auth</string>
  <key>ProgramArguments</key>
  <array>
    <string>${NODE_BIN}</string>
    <string>${RUNTIME_DIR}/auth-proxy.mjs</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>AUTH_PORT</key>
    <string>${AUTH_PORT}</string>
    <key>UPSTREAM_PORT</key>
    <string>${UPSTREAM_PORT}</string>
  </dict>
  <key>WorkingDirectory</key>
  <string>${RUNTIME_DIR}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${RUNTIME_DIR}/auth.log</string>
  <key>StandardErrorPath</key>
  <string>${RUNTIME_DIR}/auth.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
sleep 1

tailscale funnel --bg --https="$FUNNEL_PORT" "http://127.0.0.1:${AUTH_PORT}"
echo "✅ Tailscale Funnel（带口令鉴权）已启动！"
