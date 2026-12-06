# 子进程 IP / DNS / IPv6 保护审计与修复（未发布）

本页记录最初的代码级审计。1.4.0 当前候选默认通过现有 v2rayN 接管当前 Windows 账户中的 Claude，实际使用与验证范围见[发布准备](release-1.4.0-prep.md)。

日期：2026-12-04。本轮只在云端做代码级审计与修改，**没有在真实 Windows 上编译或运行**，也没有同步到任何发行包。原生守护的指纹文件 `app/proxy-harbor/internal/session/approved_guardian.json` 有意保持旧值：源码哈希已与旧指纹不一致，`scripts/build-guardian.ps1` 因此不会复用旧守护二进制，本机重新编译后必须按既有发布流程更新指纹与 `sourceHashes`，在此之前桌面端会拒绝新编译的守护（指纹不匹配），这是预期行为。

## 一、审计结论（逐项证据）

### 缺口 1（IP）：当前用户接管模式下，WFP 只覆盖 Claude.exe 一个镜像 — 确认

- 修复前 `native/session/guardian.c:431`：每条会话规则的第一条件恒为 `FWPM_CONDITION_ALE_APP_ID = app_ids[image]`，而正式接管模式 `image_count == 1`，`app_ids[0]` 只是 Claude.exe。
- 当前用户模式（`claude-restart`）在规则末尾追加的 SID 条件（修复前 `guardian.c:484` 一带注释 “Match both the installed image and the Windows user's SID”）是与镜像 **AND** 的附加条件，不是按 SID 单独成规则。因此 node、git、wsl、shell 等子进程镜像没有任何 WFP 规则，只能依赖 v2rayN 全局 + TUN；TUN 失效或子进程直连时，守护只能靠约 10 秒一轮的出口轮询事后发现。`docs/claude-code-mode-fix.md`「保护边界」与 README「网络保护的范围」均已如实承认这一点。
- 例外情形（已核对，不属于缺口）：临时账户模式（`client-user` 等，非 `current_user`）下 `make_filter` 把第一条件换成会话临时账户的 SID，**该账户下的全部进程**（含子进程）本来就受同一套规则约束。本次缺口只存在于当前用户接管模式，也就是 1.2.x 正式桌面入口实际使用的模式。

### 缺口 2（DNS）：系统 DNS 规则只挡 Dnscache 与 53/853 — 确认

- 修复前 `native/session/system_dns.h:5` 为 `SYSTEM_DNS_RULES 6`；`system_dns.c:32` 端口只有 `index < 2 ? 53 : 853`。即：双栈 53/853 各一条（全机生效）+ Dnscache 服务 SID 全端口两条。
- 因此以下路径在修复前没有任何规则：子进程**自己**发出的 UDP/TCP 53（不经 Dnscache 时，端口规则其实能挡——端口规则是全机的，这一点修复前已覆盖；真正没覆盖的是下面几项）、mDNS 5353、LLMNR 5355、NetBIOS 137，以及任何进程经 443 的 DoH。
- 共享 Dnscache 代发缺口属实且仍未从根本解决：`docs/p0-dns-coverage.md` 已证明未注入探针经 Dnscache 服务代发查询成功。本项目现行对策是会话期间用服务 SID 规则整体限制 Dnscache 出站，而不是按调用者区分——代价是保护期间全机传统解析受影响，这一点此前已记录并被接受。

### 缺口 3（DNS 生命周期）：规则解除顺序 — 基本正确，保留一条残余风险

- 守护正常结束路径（`guardian.c` finish 段）先确认接管应用退出（`any_existing()`）与临时账户进程清空，才调用 `stop_dns_watch()` 解除 DNS 规则，之后才 `remove_owned()` 解除会话规则；顺序正确。
- 独立 `dns-watch` 进程在守护崩溃时，对临时账户先终止该 SID 全部进程再删规则；对当前用户模式等接管应用退出后才删。双进程同时崩溃时规则保留、等待显式恢复。以上均与 `docs/p0-system-dns-session.md` 一致，本轮未改此顺序。
- 残余风险：`dns-watch` 对当前用户模式只核对 Claude 主进程是否退出（`any_existing()` 只认 Claude.exe 镜像与包身份），不单独核对子进程；依赖接管 Worker 的 Job 在根进程退出/Worker 退出时整树终止来兜底。见待验证清单。

### 缺口 4（IPv6）：主进程已挡，子进程随缺口 1 一起裸奔 — 确认

- 修复前规则 3（ALE_AUTH_CONNECT_V6）在非隔离模式下只豁免 `::1` 与 `::ffff:127.0.0.1` 两个回环地址，其余 IPv6 远端一律阻断；规则 5 阻断全部 IPv6 入站；紧急规则 7 覆盖回环。主进程层面 IPv6 已是硬阻断，且 `::ffff:` 豁免只有回环映射一个地址，不构成 IPv4-mapped 绕过（`::ffff:8.8.8.8` 之类远端不等于任一豁免值，仍被阻断；NAT64 `64:ff9b::/96`、6to4 `2002::/16`、Teredo `2001::/32` 目的地址同理）。问题只在子进程没有规则（缺口 1）。
- 出口核验为纯 IPv4，已核对属实：Go 侧 `internal/domain/validation.go:30` `ValidateExpectedProxyIPv4` 要求 `ip.Is4()`；原生侧 `guardian.c` 的 `ipv4_public()` 用 `AF_INET` 解析且要求规范文本，探测经 `127.0.0.1:端口` 命名代理发出、响应体必须是公网 IPv4，否则按不匹配/失败处理。探测不存在 IPv6 回退路径。
- DNS 代码不产生 AAAA 驱动连接：`internal/engine/dns.go` 的 `DNSForwarder` 只经显式代理传输交换不透明报文、从不调用系统解析；本轮不依赖“过滤 AAAA”作为保证，WFP 层硬阻断才是保证——即使某个子进程拿到 AAAA 并尝试连接，也会被规则 3/7 挡下，Happy Eyeballs 的 IPv6 尝试失败关闭，只剩 IPv4→本机代理一条路。

## 二、本轮改动

### 1. 子进程逐镜像 WFP 规则（`native/session/guardian.c`）

- 新增组件槽位：`MAX_COMPONENTS 32`（guardian.c:40），过滤键从 `image_count` 起编号，与根镜像、紧急规则、代理属主规则（`MAX_IMAGES` 槽）不冲突。`make_filter` 的应用 ID 改经 `filter_app_id()`（guardian.c:420 一带）按槽位解析，组件与根镜像共用同一套规则生成与 `owned()` 校验。
- 守护主循环每 2 秒调用 `scan_components()`（guardian.c:765、2937）：从接管根 PID 出发按父 PID 展开后代集合，对每个与根镜像不同的后代镜像调用 `add_component()`（guardian.c:729），为其安装与根镜像**完全相同**的 6 条常态规则（非回环 IPv4 阻断、非 TCP 阻断、TCP 仅限回环代理端口、非回环 IPv6 阻断、IPv4/IPv6 入站阻断），条件为镜像 + 会话用户 SID（与根镜像在当前用户模式下的现有模式一致）。`verify_binding()` 同步核对组件规则，规则被篡改或删除会按 `policy_changed` 结束会话。
- 覆盖失败即终止：新镜像无法取得 app ID、规则安装失败或组件数超过 32 时，扫描返回错误，会话以 `component_coverage_failed` 结束，不允许子进程在规则外运行。已退出的一闪而过的短命进程在打开失败时跳过（与既有组件检查对已退出进程的处理一致）。
- 关停时对组件槽位同样安装紧急规则（`install_component_slot(i, TRUE)`，guardian.c:2997），组件的回环豁免在紧急阻断下同样消失。
- 组件清单落盘为会话目录内 `component-rules.txt`：先记录、后安装。恢复（recover）与检查（inspect）路径调用 `load_components()` 重建同一批 app ID，`remove_owned()` 按槽位逐条核对归属后删除，崩溃后不残留、也不误删。
- `status.json` 增加 `componentImages` 字段，记录已覆盖的不同子进程镜像数。

不变式（自本轮起，代码层面）：**在当前用户接管模式下，凡被守护扫描到的受管后代镜像，其全部非回环出站（IPv4/IPv6、TCP/UDP）都被 WFP 阻断，唯一出路是回环上的本机代理端口；直接向 443 的 DoH 也因此无法绕过——443 直连属于非回环出站，同样被阻断，能到达 443 的只有经本机代理转发的连接，域名解析随之只能走代理解析。** Claude 本体另有 `--proxy-server=http://127.0.0.1:<端口>` 启动参数（`claude_takeover.c:593`）与此互相印证。

已知代价与窗口（必须如实看待）：

- **发现窗口**：子进程在被 2 秒扫描发现并装上规则之前可以直连。本轮没有消除这个窗口（根进程启动前装规则、子进程只能在出现后装）。窗口内仍靠 TUN + 全局模式承载、靠出口轮询与 TCP 路径检查事后发现。把窗口压到零需要创建时拦截（如调试接管），而那正是 1.1.2/1.1.3 已否决的方案（会破坏 Code 模式子进程）。
- **父 PID 脱钩**：主动脱离父进程链（断开父 PID）的后代不在扫描集合内；Job 归属在 Worker 一侧，但 Worker 无权装 WFP 规则。系统 DNS 端口规则（全机）与 TUN 仍是这类进程的兜底。
- **同镜像同用户附带影响**：规则是“镜像 + 当前用户 SID”，会话期间用户自己在会话外启动的同一镜像（如另开一个 git/node/powershell）也会被同一规则挡下非回环直连——它们仍可经 TUN/全局代理联网，但直连会被阻断。这是当前用户模式下不用专用账户就无法区分“会话内的 git”与“会话外的 git”的固有限制；临时账户模式没有此问题（按账户 SID 隔离）。

### 2. 系统 DNS 规则扩容（`native/session/system_dns.c/.h`）

- 端口表统一为一张表（system_dns.c:16）：`53, 853, 5353, 5355, 137, 3544`，双栈各一条，共 12 条端口规则 + 2 条 Dnscache 服务 SID 规则，`SYSTEM_DNS_RULES` 由 6 改为 14（system_dns.h:14）。ALE 连接层同时匹配 TCP 与 UDP，一个端口条件覆盖两种传输，不需要按协议拆分。
- 新增覆盖：子进程直连的 mDNS（5353）、LLMNR（5355）、NetBIOS 名称服务（137）在会话期间全机阻断；Teredo 的 UDP 3544 全机阻断，切断 IPv6 隧道封装的外发路径（6to4/ISATAP 不经固定端口，但其封装后的 IPv6 目的地址会被会话规则 3 以及 TUN 层处理，见缺口 4 分析）。
- 这些端口规则仍是全机临时规则（与既有 53/853 相同的已接受代价），正常结束或恢复时按归属精确删除；`filterCount` 因此比 1.2.6 多 8。`scripts/p0/guest-claude.ps1` 中 `filterCount -eq 20` 的旧断言需要在下次来宾验证时同步改为新数值（本轮未改该脚本，避免在未实测时写死新期望）。

### 3. 测试（Go，Linux 可运行部分）

- 新增 `app/proxy-harbor/internal/session/native_rules_structure_test.go`：断言组件覆盖符号与流程存在（`MAX_COMPONENTS`、`scan_components`、`add_component`、紧急规则安装）、IPv6 连接/入站层存在、映射回环豁免值精确为 `::ffff:127.0.0.1`、DNS 端口表与规则计数公式正确。原生源码不在打包树内时自动跳过。
- 新增 `app/proxy-harbor/internal/domain/validation_ipv4_test.go`：断言固定出口校验拒绝 `::1`、公网 IPv6、IPv4-mapped IPv6 与链路本地 IPv6，代理主机校验拒绝 IPv6 字面量。
- 云端结果（Go 1.26.0，Linux）：`go test ./internal/session/ ./internal/domain/ ./internal/engine/ ./internal/store/ ./internal/core/` 全部通过；`go vet ./internal/...` 无新增问题。根包与 `internal/desktop`、`build/ios` 在 Linux 上因缺少 GTK/WebKit 与前端 dist 无法构建，与基线一致（改动前同样失败），属 Windows/Wails 目标的预期限制，不是本轮引入。

### 4. 未改动

- 出口轮询的容忍参数（1.2.6 的 3 轮 / 60 秒）、WFP 根镜像规则语义、回环预览豁免（1.2.1）、紧急阻断语义、Job 监管方式、版本号（已定为 1.4.0，本轮内容以“未发布”标注，待本机编译验证后发布）。

## 三、仍须在真实 Windows 上由 Daniel 验证的清单

云端只证明了代码结构与逻辑一致性，以下任何一项未过都不能宣称本轮修复有效：

1. **编译与指纹**：按 `scripts/build-guardian.ps1 -BuildClaudeDesktop` 以 `/W4 /WX` 编译守护，确认无警告；更新 `approved_guardian.json` 的 `guardianSha256` 与三个改动文件的 `sourceHashes`（新哈希见下），再打包。
   - `native/session/guardian.c` SHA-256 `3c58beccebc68692d54b73fc4bac81439370fddc7b2c8bd22f920752b67b442f`
   - `native/session/system_dns.c` SHA-256 `e4a95b5619d1adb7b4f9b88ce95253f5a84785008cec15a9e48c2cedf250fce7`
   - `native/session/system_dns.h` SHA-256 `9b33591e194f39e76fc5ddcdcde4d64d8b7a48cf424d4c9face23fb63cc690ac`
2. **子进程直连（IP）**：受管会话中在 Code 模式终端里分别用 `curl --noproxy "*" http://<公网IP>/`、`ping`、PowerShell `Invoke-WebRequest -NoProxy` 直连公网，应全部失败；`status.json` 的 `componentImages` 应 ≥1，且会话不应因此误杀（直连被 WFP 挡下但不触发 bypass 终止属预期，连接失败即可）。再故意关掉 TUN 或 v2rayN，重试直连，仍应失败且会话被结束。
3. **子进程 IPv6**：在本机网络开启原生 IPv6 的环境下，子进程执行 `curl -6 https://ipv6.google.com`、`ping -6` 应失败；浏览器/工具访问 test-ipv6、ipleak 类站点应显示无 IPv6 地址、DNS 出口与代理一致。Claude 与 Claude Code 经 IPv4 代理仍能正常工作。
4. **DNS 泄露**：会话中用子进程执行 `nslookup example.com 8.8.8.8`、`dig @1.1.1.1`（或等价工具）应超时/被拒；在 dnsleaktest / ipleak 类站点做扩展测试，解析器应只显示代理侧 DNS。另测 mDNS/LLMNR：会话期间局域网名称解析（如访问 `\\hostname`、`.local` 名称）应失败，会话结束后恢复。
5. **DoH**：在子进程里用 `curl --doh-url https://dns.google/dns-query https://example.com`（直连 DoH）应失败；经代理的正常 HTTPS 不受影响。
6. **崩溃恢复**：会话中强杀守护进程，确认 DNS 临时规则仍在（全机解析仍受限）、组件规则仍在；执行界面「核对并恢复限制」，确认全部规则（含 `component-rules.txt` 对应槽位）清除、`inspect` 计数归零、系统解析恢复。
7. **正常结束清理**：主动结束会话后，确认 `component-rules.txt` 所述镜像（如会话外另开的 git/node）直连恢复正常，全机 53/5353 等端口恢复。
8. **附带影响确认**：会话期间在会话外开一个终端用 git/node 直连公网，确认现象与本文「同镜像同用户附带影响」一致（直连被挡、经 TUN 可用），并判断是否可接受。
9. **Code 模式回归**：新建 Code 会话、运行终端命令、git/wsl 操作应与 1.2.6 行为一致，不再出现退出码 5 类问题；短命子进程（`git --version` 等）不应触发 `component_coverage_failed`。
