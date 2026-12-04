# Proxy Harbor 1.4.0 发布准备

状态：版本号已定为 1.4.0（`build/windows/info.json` 为版本源，`release.ps1` 据此生成安装包名与 `bin/release-1.4.0/`）。本文件包含发布前验证清单与 GitHub Release 说明草稿，均未发布。

## 一、发布前验证清单

按顺序执行。A 组为发布门槛，任一项不通过不要发布；B 组为记录项，结果写进 Release 说明的「验证情况」。

### A 组 · 门槛（必须全过）

- [ ] **编译**：`scripts/build-guardian.ps1 -BuildClaudeDesktop` 以 `/W4 /WX` 编译守护，无警告无错误。
- [ ] **重新钉指纹**：更新 `app/proxy-harbor/internal/session/approved_guardian.json` 的 `guardianSha256` 与 `sourceHashes`。三个改动文件的 SHA-256 在审计文档清单第 1 项（guardian.c `3c58becc…`、system_dns.c `e4a95b56…`、system_dns.h `9b33591e…`），但应以本机实际文件重新计算为准。注意：发布打包会校验指纹，指纹不对 `release.ps1` 会直接拒绝。
- [ ] **回归测试**：`go vet` / `go test ./...`、前端类型检查与界面测试通过（云端已跑通 Go 相关包，Windows 上需完整重跑一次）。
- [ ] **子进程直连被拦**：受管会话的 Code 模式终端里 `curl --noproxy "*" http://<公网IP>/`、`Invoke-WebRequest -NoProxy` 直连公网全部失败；`status.json` 的 `componentImages` ≥ 1；关掉 TUN / v2rayN 后重试仍失败且会话被结束。
- [ ] **IPv6 不泄露**：本机开原生 IPv6 时，子进程 `curl -6`、`ping -6` 失败；ipleak / test-ipv6 类站点不显示真实 IPv6；Claude 与 Claude Code 经 IPv4 代理正常工作。
- [ ] **DNS 不泄露**：子进程 `nslookup example.com 8.8.8.8` 超时/被拒；dnsleaktest 扩展测试只显示代理侧解析器；直连 DoH（`curl --doh-url https://dns.google/dns-query …`）失败，经代理的正常 HTTPS 不受影响。
- [ ] **崩溃恢复**：会话中强杀守护后 DNS 与组件规则仍保留；执行「核对并恢复限制」后全部规则清除、计数归零、系统解析恢复。
- [ ] **Code 模式无回归**：终端命令、git / wsl 操作正常，无退出码 5 类问题；短命子进程（`git --version` 等）不误触发 `component_coverage_failed`。

### B 组 · 记录（测了哪项就写进说明，没测的如实标注）

- [ ] mDNS / LLMNR：会话期间局域网名称（`.local`、`\\hostname`）解析失败，结束后恢复。
- [ ] 正常结束清理：会话外另开的 git / node 直连恢复正常，全机 53 / 5353 等端口恢复。
- [ ] 附带影响：会话期间会话外同镜像（git / node）直连被挡、经 TUN 可用——确认现象并判断可接受。
- [ ] 安装 / 升级 / 卸载：1.3.x 覆盖安装、托盘常驻、卸载清理各走一遍。
- [ ] 来宾断言同步：`scripts/p0/guest-claude.ps1` 中 `filterCount -eq 20` 的旧断言需按新规则数更新（DNS 规则 +8）后再跑来宾验证。

### 打包与发布动作

1. 完整跑 `scripts/release.ps1`，产物 `Proxy-Harbor-1.4.0-win-x64-setup.exe` + 同名 `.sha256`，核对两者哈希一致。
2. 提交全部改动，推送到 GitHub，打 tag `v1.4.0`（今后统一完整格式）。
3. 建 GitHub Release，标题 `Proxy Harbor 1.4.0`，正文用下方草稿（先按实际验证结果改「验证情况」一节），上传安装包与 `.sha256`。
4. 发布后把 `docs/current-requirements.md` 的「1.4.0 · 未发布」改为正式发布条目并注明日期。

## 二、GitHub Release 说明草稿

> 使用前按实际结果修改「验证情况」：只写真实测过的项目，未测的写「待验证」，不要删掉「已知边界」。

---

# Proxy Harbor 1.4.0

本版本把会话保护从 Claude 主程序扩展到 Claude Code 等子进程，并补齐 DNS 与 IPv6 的防泄露覆盖。受管会话仍为 IPv4-only。

## 主要变化

- **子进程 IP 保护**：当前用户接管模式下，守护程序会为受管进程树中发现的每个子进程镜像（node、git、wsl、shell 工具等）动态安装与 Claude 主程序相同的 WFP 规则：非回环 IPv4 直连阻断、TCP 仅允许连向本机代理入口、UDP 与非回环 IPv6 阻断。覆盖失败时会话以 `component_coverage_failed` 结束（fail-closed）。此前子进程仅依赖 v2rayN 全局模式与 TUN。
- **DNS 防泄露补齐**：会话期间的系统 DNS 临时规则由 6 条扩为 14 条，新增 mDNS（5353）、LLMNR（5355）、NetBIOS（137）与 Teredo（3544），与原有 53 / 853 一并双栈阻断。子进程直连 443 的 DoH 属于非回环直连，同样被会话规则阻断，域名解析只能经本机代理完成。
- **IPv6 全覆盖**：主程序与已覆盖子进程的非回环 IPv6 出入站均被阻断，仅保留回环例外（本机预览 / 进程间通信）；紧急阻断覆盖回环。固定出口核验保持纯 IPv4。

## 已知边界

- 子进程规则在守护扫描发现后安装，存在最长约 2 秒的发现窗口；窗口内由 TUN + 全局模式与出口轮询兜底。主动脱离父进程链的后代可能逃逸扫描，系统级 DNS 规则为其兜底。
- 子进程规则按「镜像 + 当前用户」匹配：会话期间，会话外同一用户运行的同名程序（如另开的 git / node）直连也会被阻断，经 TUN 使用不受影响。
- 会话期间系统 DNS 临时规则为全机范围，其他应用的域名解析可能受影响；正常结束或恢复会话时清理。

## 验证情况

（发布前替换为实际结果）云端完成代码修改、原生规则结构测试与 Go 回归。本机 Windows 验证：编译与指纹更新 □、子进程直连 □、IPv6 □、DNS / DoH □、崩溃恢复 □、Code 模式回归 □。

## 安装

Windows 10 / 11 x64，需已安装官方 Claude Desktop 与 v2rayN（全局模式 + TUN）。安装包未签名，下载后请核对同名 `.sha256` 文件：

```powershell
Get-FileHash .\Proxy-Harbor-1.4.0-win-x64-setup.exe -Algorithm SHA256
Get-Content .\Proxy-Harbor-1.4.0-win-x64-setup.exe.sha256
```
