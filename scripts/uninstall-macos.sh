#!/usr/bin/env bash
# ClaudeGuard macOS uninstaller (bundled inside ClaudeGuard.app/Contents/Resources/)
set -euo pipefail

APP_PATH="/Applications/ClaudeGuard.app"
CLI_BIN="${APP_PATH}/Contents/MacOS/claudeguard-cli"
DAEMON_BIN="${APP_PATH}/Contents/MacOS/claudeguard-daemon"
PLIST_PATH="/Library/LaunchDaemons/com.claudeguard.daemon.plist"

echo "🛡️  ClaudeGuard macOS 卸载程序"

# 1. Remove CLI / Claude Code / zsh hooks (non-destructive, user-level)
if [[ -x "${CLI_BIN}" ]]; then
  echo "→ 正在清理 Claude Code 与 zsh CLI 门禁钩子..."
  "${CLI_BIN}" --unhook-all || true
  echo "→ 正在尝试解除网络防护并恢复状态..."
  "${CLI_BIN}" --restore || true
fi

# 2. Stop and unload LaunchDaemon if installed (requires root)
if [[ -f "${PLIST_PATH}" ]]; then
  echo "→ 检测到系统级 LaunchDaemon，需要管理员权限停止并移除..."
  if [[ -x "${DAEMON_BIN}" ]]; then
    sudo "${DAEMON_BIN}" --uninstall-service || true
  else
    sudo /bin/launchctl bootout system/com.claudeguard.daemon 2>/dev/null || true
    sudo rm -f "${PLIST_PATH}"
  fi
fi

# 3. Clean up any residual PF anchor (idempotent)
if command -v pfctl >/dev/null 2>&1; then
  if sudo -n true 2>/dev/null; then
    sudo pfctl -a com.claudeguard -F all 2>/dev/null || true
  fi
fi

# 4. Quit GUI and remove login LaunchAgent if installed
GUI_PLIST="${HOME}/Library/LaunchAgents/com.claudeguard.gui.plist"
if [[ -f "${GUI_PLIST}" ]]; then
  /bin/launchctl bootout "gui/$(id -u)/com.claudeguard.gui" 2>/dev/null || true
  rm -f "${GUI_PLIST}"
fi
pkill -x claudeguard-gui 2>/dev/null || true

# 5. Remove /Applications/ClaudeGuard.app
if [[ -d "${APP_PATH}" ]]; then
  echo "→ 正在移除 ${APP_PATH}..."
  rm -rf "${APP_PATH}" 2>/dev/null || sudo rm -rf "${APP_PATH}"
fi

echo "✅ ClaudeGuard 已卸载完成。个人配置与备份目录保留在 ~/Library/Application Support/ClaudeGuard（如需彻底清空可手动删除）。"
