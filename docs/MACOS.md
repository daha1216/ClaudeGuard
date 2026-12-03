# ClaudeGuard macOS 使用与打包指南

ClaudeGuard macOS 版是基于 `daha1216/ClaudeGuard` v5.0.0 的纯 Rust + Zed GPUI 原生移植，支持 **Apple Silicon（`arm64`）** 与 **Intel（`x86_64`）** 双架构（要求 macOS 13.0+）。

---

## 1. 下载与安装

从 Releases 页面按本机芯片架构下载对应安装包：
- **Apple Silicon（M1 / M2 / M3 / M4 及更新）**：`ClaudeGuard-v<版本>-macos-arm64.dmg`
- **Intel Mac**：`ClaudeGuard-v<版本>-macos-x86_64.dmg`

安装步骤：
1. 双击 `.dmg`，将 `ClaudeGuard.app` 拖入 **应用程序（Applications）**。
2. **首次打开（Ad-hoc 免费签名未公证版本）**：
   - **免终端方式（推荐）**：双击打开后若系统提示「无法验证开发者 / 已损坏」，点击 **好** → 打开 **系统设置 → 隐私与安全性** → 滑到最底部点击 **「仍要打开」** 并验证指纹/密码（仅需一次）。
   - **终端快捷方式**：
     ```bash
     xattr -dr com.apple.quarantine /Applications/ClaudeGuard.app
     ```
3. 打开 App 后，点击界面中的 **「启动守护服务」** 按钮，通过系统原生 Touch ID / 管理员密码授权窗口安装并启动 root 级 LaunchDaemon（`/Library/LaunchDaemons/com.claudeguard.daemon.plist`），即可启用完整的内核级四维防漏与全局熔断功能。

---

## 2. 功能与平台差异说明

| 能力模块 | macOS 原生实现 | 说明 |
|---|---|---|
| 桌面控制台 & 菜单栏 | Zed GPUI + 原生单色模板 `NSStatusItem` | 自动适配浅色/深色菜单栏，支持 `--tray` 静默驻留 |
| 内核防火墙 & 四维防漏 | `pfctl-rs` (`/dev/pf` 动态锚点 `com.claudeguard`) | 不修改 `/etc/pf.conf`；支持 QUIC / DNS / DoH / IPv6 防漏与全局熔断；按系统/接口级生效（`app_quarantine = false`） |
| 崩溃自愈（WAL） | 持久化 `pf_state.json` + WAL 启动回滚 | 崩溃重启自动清理残留锚点，并还原宿主机原始 PF 开关状态 |
| 系统守护服务 | LaunchDaemon (`com.claudeguard.daemon`) + Unix Domain Socket | root 权限常驻 `/var/run/claudeguard/claudeguard.sock`，内核 `getpeereid` 鉴权 |
| 代理 & TUN 探测 | `scutil --proxy` + `getifaddrs` + `netstat` | 自动识别活跃代理 TUN（`198.18.0.0/15`）并忽略 Tailscale / 系统默认 `utun` |
| 主权账号仓 & 防连坐 | `~/Library/Application Support/ClaudeGuard/Vaults` + `ring` AES-256-GCM | 扫描 `~/Library/Application Support/{Claude,ChatGPT,Antigravity}`、`~/.claude`、`~/.codex` |
| CLI 极速门禁 | `~/.claude/settings.json` + `~/.config/claudeguard/shell-gate.zsh` | 纯 zsh 函数包装（不使用 POSIX alias），可无痕卸载 |

---

## 3. 登录自启动与彻底卸载

### 开启登录静默自启动（菜单栏模式）
写入 `~/Library/LaunchAgents/com.claudeguard.gui.plist` 并通过 `launchctl bootstrap` 加载，使用 `--tray` 参数启动即可在登录后静默驻留顶部菜单栏（0 窗口占用）：
```bash
/Applications/ClaudeGuard.app/Contents/MacOS/claudeguard-gui --tray
```

### 一键彻底卸载
`ClaudeGuard.app` 内嵌了完整卸载脚本，会自动清理 Claude Code / zsh 门禁钩子、停止并卸载 LaunchDaemon 与登录自启项、清理残留 PF 锚点并移除应用本体：
```bash
/Applications/ClaudeGuard.app/Contents/Resources/uninstall-macos.sh
```
*(个人配置与 Clean-Room 加密备份默认保留在 `~/Library/Application Support/ClaudeGuard`，如需彻底删除可手动移除。)*

---

## 4. 开发者本地编译、重签名与打包 `.dmg`

### 环境要求
- macOS 13+，已安装完整 **Xcode** 与 Metal Toolchain（`xcodebuild -downloadComponent MetalToolchain`）
- Rust 工具链（`stable`）；如需交叉编译 Intel 版，额外执行：
  ```bash
  rustup target add x86_64-apple-darwin
  ```

### 一键打包 `.app` 与 `.dmg`
仓库提供标准化打包脚本 `scripts/package-macos.sh`（自动生成 `.icns` 图标、分层签名、严格验签、封装 `.dmg` 与 `.sha256`）：
```bash
# 构建 Apple Silicon (arm64) Release 包
./scripts/package-macos.sh --arch arm64 --profile release

# 构建 Intel (x86_64) Release 包
./scripts/package-macos.sh --arch x86_64 --profile release
```

### 关于重签名（Ad-hoc 与 Apple Developer ID 公证）
macOS（尤其是 Apple Silicon）要求所有 Mach-O 二进制都必须具备有效代码签名，且 `.app` 必须按 **先签内部可执行文件 → 再签外层 `.app`** 的分层顺序签名：

1. **本地开发 / 免费 Ad-hoc 重签名（默认）**：
   `scripts/package-macos.sh` 默认使用 `--sign -` 分层签名，并执行 `codesign --verify --deep --strict` 验收。如果你单独重编了裸 debug 二进制，可手动执行：
   ```bash
   codesign --force --sign - target/debug/claudeguard-daemon target/debug/claudeguard-cli
   ```
2. **正式分发（Apple Developer ID 签名 + 公证，零 Gatekeeper 弹窗）**：
   拥有 Apple Developer Program 证书时，直接设置环境变量后运行打包脚本即可自动启用 Hardened Runtime、时间戳、公证（`notarytool`）与票据装订（`stapler`）：
   ```bash
   export APPLE_SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)"
   export APPLE_NOTARY_KEYCHAIN_PROFILE="claudeguard-notary"
   ./scripts/package-macos.sh --arch arm64 --profile release
   ```
3. **GitHub Actions 双架构自动发布**：
   仓库包含独立工作流 `.github/workflows/release-macos.yml`，推送 `v*` tag 或手动触发 `workflow_dispatch` 即可并行构建 `arm64` / `x86_64` 双架构 `.dmg` 并合并 `SHA256SUMS.txt` 自动创建 Release。
