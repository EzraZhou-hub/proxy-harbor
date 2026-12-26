# Proxy Harbor

Proxy Harbor 是面向官方 Claude Desktop 的 Windows x64 会话保护工具。默认以当前 Windows 账户接管 Claude，沿用原来的登录和配置以及现有的 v2rayN 全局模式和 TUN。守护程序通过 Windows Filtering Platform（WFP）限制受管镜像的公网直连，并在启动前和运行中核验代理公网 IPv4。

**当前版本 1.5.0** · [GitHub Releases](https://github.com/EzraZhou-hub/proxy-harbor/releases) · [开发与构建](app/proxy-harbor/README.md) · [文档索引](docs/README.md) · [MIT 许可证](LICENSE)

## 安装条件

- Windows 10 或 11 x64，当前 Windows 用户已安装官方 Claude Desktop x64（MSIX）。
- 已配置可用节点的 v2rayN。启动会话前手动开启全局模式与 TUN，并确认 HTTP 或混合入口监听在 `127.0.0.1`。默认端口为 `10808`。
- 桌面界面以普通权限运行。启动受保护会话或恢复残留限制时，守护程序会请求管理员授权。
- 桌面界面需要 WebView2 Runtime。安装包附带引导程序，可在系统缺少运行时的情况下尝试安装。

## 安装、升级与卸载

在 [GitHub Releases](https://github.com/EzraZhou-hub/proxy-harbor/releases) 查看已发布的资产。1.5.0 的 Windows x64 安装包名为 `Proxy-Harbor-1.5.0-win-x64-setup.exe`。从源码打包时，安装包与同名 `.sha256` 生成在 `app/proxy-harbor/bin/release-1.5.0/`。

安装包未签名。下载安装包和校验文件后，可以用 PowerShell 对比两条命令输出的 SHA-256。

```powershell
Get-FileHash .\Proxy-Harbor-1.5.0-win-x64-setup.exe -Algorithm SHA256
Get-Content .\Proxy-Harbor-1.5.0-win-x64-setup.exe.sha256
```

运行安装包后，从开始菜单打开 Proxy Harbor。默认安装路径为 `C:\Program Files\Proxy Harbor`。

升级或卸载前，先结束受管会话，完成界面提示的恢复操作，再从托盘退出 Proxy Harbor。升级可覆盖安装。卸载会移除登录启动项，配置和历史会话记录留在数据目录。

## 开始保护会话

1. 在 v2rayN 选择固定出口节点，开启全局模式和 TUN。
2. 在「连接概览」点击「配置固定出口」，保存节点的**固定公网出口 IPv4**和 v2rayN 的本机 HTTP 或混合端口。保存 Claude 中正在处理的工作，再点击「接管并重启 Claude」并授权。成功核对代理和固定出口后，守护程序会关闭已有的 Claude 并用当前账户重启。
3. 等「会话保护中」出现后继续工作。关闭 Proxy Harbor 窗口会收起到通知区域，保护继续运行。从开始菜单或托盘可以再打开窗口。
4. 使用「结束 Claude 会话」主动停止。遇到「需要恢复」时，选择「核对并恢复限制」，按提示授权，并等待清理完成。

托盘菜单提供「登录时启动（最小化到托盘）」和「退出 Proxy Harbor」。退出时若会话仍在保护，程序会要求确认，退出将结束该会话。

出口地址和端口保存后为只读，点击「修改出口设置」可再次编辑。运行中保存的设置在下次启动时生效。「使用 HTTPS 网关启动」是可选的独立临时账户入口，有自己的配置和登录状态。

## 网络保护的范围

| 对象 | 当前行为 |
| --- | --- |
| Claude 主程序和已识别子进程 | WFP 按程序镜像及当前账户 SID 匹配。子进程由守护程序周期识别，识别前依赖 v2rayN 全局和 TUN。同账户在会话外运行的同一镜像也可能受限制。 |
| 本机服务和 IPv6 | 常态规则为本机预览保留回环例外，阻断受管镜像的非回环直接连接。停止或保护失效时，紧急规则覆盖回环。 |
| 系统 DNS | 会话期间临时限制 Windows DNS 服务的出站，并全机阻断 53、853、5353（mDNS）、5355（LLMNR）、137（NetBIOS）与 3544（Teredo）端口的双栈出站。其他应用的域名解析可能受影响，正常结束或恢复会话时会清理临时规则。应用经 HTTPS 隧道发起的 DoH 仍取决于网关的目标策略。 |

启动前必须通过一轮出口核验，实测 IPv4 要与保存值一致。运行中约每 10 秒核验一次，每轮最多尝试两个 HTTPS 站点。核验失败后约 4 秒复核，连续三轮失败或距上次成功核验满 60 秒会断开。测到的出口与固定值不符时立即阻断。

出口核验观测的是**指定代理的探测路径**。v2rayN 的各目标转发方式取决于用户的全局模式及节点配置。真实 Claude Code 兼容性、WSL/Docker 等独立服务的网络路径、外部浏览器回调和 Cowork 仍需分别验证。

## 诊断与恢复

| 界面提示 | 如何处理 |
| --- | --- |
| 出口不一致 | 确认 v2rayN 正在使用预定节点，且出口与保存值一致。计划更换固定出口时，核实新地址后再修改保存值。 |
| 出口无法核对或核验过期 | 确认 v2rayN 全局模式、TUN、本机 HTTP 端口和节点连通性。到「诊断与日志」查看上次通过核验的时间和停止原因。 |
| 需要恢复 | 回到「连接概览」，执行「核对并恢复限制」。 |
| 缺少匹配的守护程序 | 使用同一发行包的桌面程序和守护程序。安装版可用对应版本的安装包覆盖修复。 |

数据目录默认为 `%APPDATA%\ProxyHarbor`，启动前可通过 `PROXY_HARBOR_DATA_DIR` 指定。配置保存在 `config.json`，会话文件在 `sessions\<会话 ID>\` 下。

- `status.json` 记录会话状态、停止原因和上次通过核验的时间。
- `exit-check.json` 记录最近一轮的探测站点、耗时和错误阶段，`exit-failure.json` 保留最近一次失败。

「诊断与日志」可以导出报告。报告包含本机地址和应用路径，公开分享前可先删去与问题无关的本机信息。配置无法加载时，界面提供重新读取和「备份并重置配置」。

独立 Flash 数据清理也在「诊断与日志」中。关闭使用 Flash 的程序后，可按提示清除当前用户的独立 Flash 共享对象。

## 项目导航

| 位置 | 内容 |
| --- | --- |
| [桌面项目](app/proxy-harbor/README.md) | Go/Wails 桌面入口、托盘、配置、会话编排及构建说明 |
| [前端](app/proxy-harbor/frontend/README.md) | Vue 3 界面、Wails 绑定和界面回归 |
| [原生守护](native/session/) | 会话隔离、WFP 规则、固定出口核验、DNS 与恢复 |
| [构建脚本](scripts/) | 开发、编译、测试和 NSIS 打包 |
| [文档索引](docs/README.md) | 当前实现、版本记录与早期 P0 研究 |
| [开发与测试约束](AGENTS.md) | 实验授权范围和项目维护记录 |

1.5.0 更新了[界面和图标](docs/ui26-assets.md)，并包含[应用更新后的会话恢复修复](docs/msix-update-recovery.md)。升级后若任务栏仍保留旧图标，可以取消固定，再从开始菜单重新固定。

本项目采用 [MIT 许可证](LICENSE)。第三方依赖遵循各自许可证。
