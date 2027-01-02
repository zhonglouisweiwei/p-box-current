# Changelog

## [v3.2.9] - 2027-01-02

### 后端日志根因治理、Cloudflare GraphQL 绕过、AI QUIC 兼容与数据库历史脏状态自愈 (Root-Cause Error Elimination, Clean Log Separation & Upgrade DB Hygiene)
- **消除非 53 端口误嗅探 DNS 解包错误、Cloudflare GraphQL `EOF` 与 AI XTLS-Vision `UDP/443` 报错 (`pbox-cfg-translate.py`)**：
  - **严格限定 `port: 53` DNS 劫持**：移除无端口约束的 `{"protocol": "dns", "action": "hijack-dns"}` 并确保任何 `hijack-dns` / `dns-out` 规则严格限定在 `port: 53`，由首条 `{"port": 53, "action": "hijack-dns"}` 在 `300ms` 协议嗅探前完整接管 TCP/UDP 53 标准 DNS 请求，彻底消除长连接非 53 端口 UDP 流量被误判为 DNS 后触发 `ERROR router: process DNS packet: unpack request: bad question name: dns: bad rdata / buffer size too small` 的刷屏错误。
  - **`api.cloudflare.com` 独立分流与 DNS 联动**：新增可配置常量 `CLOUDFLARE_API_OUTBOUND = "direct"`（当目标出站存在于 `outbounds` 时自动在通用代理规则前幂等注入 `domain: ["api.cloudflare.com"] -> CLOUDFLARE_API_OUTBOUND`，并同步注入 `dns-cn` / `dns-proxy` 匹配 DNS 规则），防止后台每 10 秒执行的 `UsageSync` `GetAccountAnalytics` GraphQL 请求经过 Cloudflare Worker 代理节点产生 `EOF` 报错及每日约 8,640 次无效 Worker 请求消耗。
  - **扩展 AI 域名精准 `UDP:443` QUIC 抑制与 `SET_LOG_DISABLE_COLOR` 兼容开关**：将精准 `inbound: ["tun-in", "mixed-in"], network: "udp", port: 443, protocol: "quic", action: "reject"` 规则扩展覆盖 `chatgpt.com`、`openai.com`、`oaistatic.com`、`oaiusercontent.com`、`claude.ai`、`anthropic.com`、`gemini.google.com`、`generativelanguage.googleapis.com` 与 `googlevideo.com` 并前置至 AI / Google / YouTube 代理规则之前，消除 VLESS Reality (`xtls-rprx-vision`) 节点拒绝 `UDP/443` 报错并引导客户端无缝使用 HTTP/2；保留可选 `SET_LOG_DISABLE_COLOR = False`（默认关闭以兼容 `sing-box-1.12.19` 配置 schema），并在 `--legacy` 与 `1.13+` 双模式下保持双遍字节级 100% 幂等。
- **`sing-box` 包装层 ANSI 剥离、后端日志致命级分离与前端 `LogsPage` 中性信息渲染**：
  - 加固 `app/data/cores/sing-box` 临时配置目录权限回退（`/run` 不可写或 `mktemp` 失败时安全回退 `/tmp`），杜绝降权健康检查/延迟探测报 `Permission denied`。
  - 修复流式日志过滤器未输出去色文本的缺陷，使用 `\x1b\[[0-9;]*[a-zA-Z]` 在写入 `/var/log/pbox-core.log` 与标准输出前彻底剥离全部 ANSI 颜色码；继续将全部非 `OPT` 的 `dns:`、`WARN`、`ERROR`、`FATAL`、`panic` 完整写入 `/var/log/pbox-core.log`（保障 `:9090` DNS 增强统计 100% 准确），同时仅向父进程 `stdout`（面板 `>_ 后端日志` `/ws/backend-logs` 缓冲池）转发核心致命配置/启动/监听异常（`FATAL`、`PANIC`、`panic:`、`decode config`、`start service`、`listen tcp`、`listen udp`、`configure tun`），不再将单连接瞬时超时/重置/NXDOMAIN 刷入永久错误池（实时连接日志仍通过 Clash API `:9091/logs` 在 `Singbox 日志` 面板完整流式展示）。
  - 同步更新 `app/frontend` 与 `app/public` 中的 `LogsPage-11PZZLSm.js`：前端渲染与复制时兜底剥离 ANSI 控制序列，并在 `后端日志` 视图中自动识别 `[SingBox Outbounds]` / `🔧` / `INFO` 等非错误状态行，采用中性蓝色信息样式（`bg-blue-500/10` + 信息图标）替代全红错误警告样式。
- **本地守护 HTTP 断连静默与升级数据库历史脏记录自愈**：
  - 在 `pbox-version-mock.py`（`:8099` / `:8666`）与 `pbox-core-gateway.py`（`:9090`）的请求处理与 `handle_error` 中静默客户端提前关闭连接产生的良性 `BrokenPipeError` / `ConnectionResetError`，避免向 `journalctl` 输出无害堆栈。
  - 在 `pbox-self-upgrade.py` 与 `sync-pbox.sh` 中新增幂等 SQLite 清理辅助函数：升级时自动删除 `node_health` 与 `delay_cache` 中残留的历史满盘 `no space left on device`、`/run/.pbox-singbox-config Permission denied` 及已不在 `manual_nodes` / `subscription_nodes` 中的孤儿节点记录，并自动清理 `proxy_mode_switch_log` 中超过 1 小时的陈旧 `status='pending'` 记录。

## [v3.2.8] - 2027-01-01

### 双核升级防降级加固、DNS/路由幂等优化与 1GB 旁路由内核调优 (Core Shim Hardening, Idempotent DNS/Route Translation & Safe Kernel/NIC Tuning)
- **Mihomo 透明包装层、现网高版本核心防降级保护与规则源 CDN 迁移 (`A1`)**：
  - 将随包 Mihomo 核心拆分为真实二进制 `app/data/cores/mihomo-real`（`0755`）与 `app/data/cores/mihomo`（`0755` 透明包装脚本：仅单参数 `version` 映射为 `exec "$BASE/mihomo-real" -v`，其余参数原样 `exec` 透传，零残留子进程），并在 `install.sh` 中对真实 ELF `mihomo-real` 生成离线归档包。
  - 在 `pbox-self-upgrade.py`、`sync-pbox.sh` 及其自动生成的 `RESTORE.sh` 回滚快照中新增 Mihomo ELF 识别与原子迁移保护：若目标设备 `/opt/p-box/data/cores/mihomo` 为现网已升级的更高版本 ELF 二进制，升级时优先将其原子保留至 `mihomo-real`（`0755`）再安装包装脚本，仅当 `mihomo-real` 缺失时才从离线核心包补齐，彻底杜绝面板升级将 Mihomo 降回旧版。
  - 在 `pbox-version-mock.py`（在线下载/重装）与 `pbox-core-update.py`（自动核心更新）中引入统一文件锁 `/run/pbox-core-install.lock`：强制校验 x86-64 ELF 头、`-v` 版本输出及现有 `config.yaml` 的 `-t` 配置兼容性，仅原子替换 `mihomo-real` 并维持 `mihomo` 包装脚本完好；当 `sing-box` 为活动核心时不误触发主代理重启，当 `mihomo` 为活动核心时严格验证重启后运行版本与连通性，异常时自动恢复原 `mihomo-real` 并透传真实错误。
  - 将 `app/data/config_template.json` 全部 23 处失效的 `testingcf.jsdelivr.net` 替换为 `fastly.jsdelivr.net`，并在 `pbox-self-upgrade.py` 与 `sync-pbox.sh` 中提供对 `/opt/p-box/data/config_template.json`、`mihomo_my_rulesets` 及 `proxy*.yaml` / `config.yaml` 的幂等迁移，完整保留用户自定义规则 URL 与既有服务配置。
- **Cloudflare 优选 HTTP `530` 过滤、定时替换持久化游标与 Nginx 预览别名 (`A3` & `A4`)**：
  - 加固 `app/bin/pbox-cfip` L7 目标复核：启用真实目标 TLS 证书校验，将触发 HTTP `530`（Cloudflare 源站错误）的边缘 IP 与 `Error 1034/1003/1000` 受限 IP 及握手失败 IP 一并剔除，取消全失败时回退至未通过校验候选 IP 的行为，防止失效 IP 覆盖可用节点。
  - 加固 `pbox-version-mock.py` 中的 `scheduled_scan_apply_watcher()`：在 `/run/pbox-sched-apply.json`（`0600`）中持久化连续游标与乱序完成日志集合，避免启动时 `MAX(id)` 初始化、并发扫描乱序结束或提前推进游标导致漏应用；为 `:8666` `/api/proxy/apply` 增加互斥锁与短冷却去重窗口，仅当 `forward_loopback_proxy_apply()` 确认返回 `200` 后才提交游标，且仅在 `scheduled_scan_tasks` 无启用任务且无在途/待办替换记录时切换为 `60s` 休眠。
  - 在 `install.sh`、`pbox-self-upgrade.py` 与 `sync-pbox.sh` 中按需创建相对符号链接 `/etc/nginx/sites-available/pbox -> p-box`（仅限 `sites-available`，不在 `sites-enabled` 重复启用），修复面板 Nginx 配置预览路径读取。
- **Sing-Box 幂等配置翻译器与无阻塞核心日志降噪 (`A2` & `B1..B5`)**：
  - **`A2` 出站与 `1.13+` 兼容收敛**：在 `pbox-cfg-translate.py` 中仅为 `transport.type == "ws"`、`tls.enabled == true` 且未显式指定 `alpn` 的出站自动补齐 `tls.alpn = ["http/1.1"]`（不改动 `grpc`、`httpupgrade`、`h2`、`hysteria2`）；当 `proxy` 选择器包含 `proxy-main` 且未设置 `default` 时自动补齐 `default: "proxy-main"`；在非 `--legacy`（`1.13+`）模式下严格按上游白名单键集合重建 `failover -> urltest`，确保无定制键泄漏。
  - **`B1` & `B2` 精准 YouTube QUIC 抑制与 `300ms` 嗅探兼容收敛**：语义定位首条指向 `media-proxy` 或 `geosite-youtube` 的路由规则并在其前幂等插入单条 `googlevideo.com` UDP `443` QUIC 拒绝规则，不波及国内直连、游戏、BT 与常规 UDP；将路由层嗅探收敛为 `port 53 hijack-dns -> 300ms sniff -> protocol=dns hijack-dns`（`1.12` 兼容模式保留 `tun-in` / `mixed-in` 入站 `sniff_override_destination` + `300ms` 超时以保障 Cloudflare Worker 节点域名拨号兼容，同时为 `steam-cdn-direct` 直连出站显式绑定 `dns-steam-cn` 本地网关解析器避免回退公网 DNS；`1.13+` 模式自动剥离已弃用的入站嗅探字段）。
  - **`B3` & `B4` 引导域名净化与 DNS 规则加固**：仅针对自动生成的 `dns-local` 与 `direct` 引导域名大表执行大小写不敏感去尾点、去重，并剔除误混入的 `gstatic.com`、`www.bing.com`、`store.ubi.com`、`spring.io`、`mfa.gov.ua` 及非法方括号 IPv6 字符串；在 `dns.rules` 顶部幂等前置 RFC 9462 `resolver.arpa`（`NOERROR`）与私网反查/本地后缀（`NXDOMAIN`）预定义响应，修复错误配置的 `dns-cn-3`、在 `geosite-geolocation-!cn` 前按已启用规则集对齐 `geosite-apple@cn` / `bilibili` / `iqiyi` / `alibaba` 至 `dns-cn`，并将 `dns.cache_capacity` 提升至 `4096`。
  - **`B5` 入站对齐与核心日志流式过滤**：将 `tun-in` MTU 对齐为物理链路一致的 `1500`，为 `dns-in` 启用 `["tcp", "udp"]` 双栈监听；在 `app/data/cores/sing-box` 包装层保持 `exec`、退出码、`0600` 权限与 `O_APPEND` 追加轮转语义，使用无缓冲行级过滤器保留全部非 `OPT` 的 `dns: ` 统计行、`WARN`/`ERROR`/`FATAL`/`panic` 及未知行，仅过滤 `INFO` 连接流水并对连续 `read tun: not pollable` 错误实施首条保留 + 每 500 条汇总限流。
- **1GB 虚拟机安全内核参数收敛与 `vmxnet3` 动态网卡调优服务 (`C1`, `C2`, `C3`)**：
  - 重构 `system/etc/sysctl.d/{99-p-box,99-pbox-network,99-pbox}.conf`，彻底消除三文件间的重复与覆盖冲突：保持内核自动计算的 `net.ipv4.tcp_mem` 阈值不变以保障 1GB 无 Swap 环境内存安全，设置 `tcp_rmem/tcp_wmem = 4096 131072 16777216`、`rmem_default/wmem_default = 262144`、`rmem_max/wmem_max = 16777216`、`somaxconn = 32768`、`tcp_max_syn_backlog = 8192`、`tcp_keepalive_time = 300`，并关闭 `all` / `default` 的 IPv4 `send_redirects` 与 `accept_redirects` 以消除单臂旁路由 ICMP Redirect 旁路泄漏。
  - 新增 `system/etc/systemd/system/pbox-nic-tune.service`（`After=network-online.target`）：从 `/proc/net/route` 动态识别唯一物理默认路由网卡，强制关闭该接口的 `send_redirects` / `accept_redirects`，并在确认驱动为 `vmxnet3` 且硬件上限允许时将环形缓冲区安全提升至 `RX 2048` / `TX 1024`。

## [v3.2.7] - 2026-12-31

### Cloudflare 优选 IP 全链路直连绕过、受限节点过滤与无感热重载 (Cloudflare Preferred-IP End-to-End Integration & Disk Guard)
- **Cloudflare 优选扫描物理 WAN 直连绕过与 `Error 1034` 受限边缘 IP 自动过滤 (`pbox-cfip` 包装层)**：
  - 将原生优选扫描工具迁移为 `pbox-cfip-real`，新增 `pbox-cfip` 透明包装层：无论由面板后端 `CFIPExecutor` 调用或管理员在终端以 `root` 手动执行，均自动降权至 `uid=65534 (nobody)` 运行，直接命中 `sing-box` `nftables` `meta skuid 65534 return` 豁免规则走物理 WAN 出口，无需在扫描期间停止 `sing-box` TUN 代理。
  - 新增本地回环只读探测目标提取接口 `GET 127.0.0.1:8666/internal/cf-probe-targets`（严格校验 `127.0.0.1` 来源并拒绝代理转发头，仅提取本机已启用 L7 `WS`/`HTTPUpgrade`/`gRPC` TLS 节点的公网 `{sni, host}` 域名对，零密钥/路径/UUID 暴露），供降权扫描进程安全获取业务域名。
  - 在 `pbox-cfip scan` 输出阶段自动并发执行真实 `SNI + Host` TLS/HTTP 边缘可达性复核，精准剔除触发 Cloudflare `Error 1034` / `1003` / `1000`（`Edge IP Restricted` / `Direct IP access not allowed`）或握手异常的受限边缘 IP，并在候选阶段自动适度扩容 `--top` 采样窗口以保障过滤后返回足额可用优选结果。
- **节点 IP 替换回环自动应用桥接 (`127.0.0.1:8666`) 与定时优选配置热生效**：
  - 在本地守护服务 `pbox-version-mock.py` 中新增仅绑定 `127.0.0.1:8666` 的回环桥接服务与 Nginx `/api/cloudflare/replace-node-ip` 鉴权令牌同步钩子（令牌缓存于内存及 `/run/pbox-loopback-auth.json` `0600`，未缓存时支持免鉴权直通或回退 `/etc/pbox-guard.conf` 登录），打通主程序 `ReplaceNodeIP` 硬编码请求的 `POST http://127.0.0.1:8666/api/proxy/apply` 至 `127.0.0.1:8383/api/proxy/apply`，替换节点 IP 后自动重新生成配置并热重启 `sing-box`（返回 `"proxy_restarted": true`）。
  - 新增 `scheduled_scan_logs` 定时优选完成监听协程：当后台 `MultiTaskScheduler`（定时优选）自动替换节点 IP 写入数据库后，自动触发 `/api/proxy/apply` 重新生成并加载最新 `sing-box` 运行配置，解决原定时任务仅重启旧配置文件导致新优选 IP 未实际生效的问题。
- **前端 Cloudflare 优选页面节点识别、默认不断网绕过与热重载联动 (`frontend-20261204` & `public`)**：
  - 修复 `TunnelPage` `getProtocolCreatedNodes()` 剥离 `isManual`、`config` 与 `shareUrl` 字段的缺陷，并在 `CloudflarePage` 全部 5 处节点筛选入口（手动替换弹窗、扫描设置智能替换、桌面端与移动端定时优选任务）统一接入通用 Cloudflare L7 节点识别谓词：除 `nodeGroup === "CF"` 节点外，自动识别所有手动添加的 `WS` / `HTTPUpgrade` / `gRPC` L7 节点（严格排除订阅节点以及 `Reality`、`Hysteria/2`、`TUIC`、`WireGuard`、`ShadowTLS` 协议）。
  - 将非 Windows 平台优选扫描与定时优选默认绕过策略更新为 `bypass_strategy: "tool"`（`stop_proxy_on_scan: false`），默认实现零断网后台优选扫描；同时在手动替换确认与零停机自动替换完成回调中补齐 `proxy_restarted` 兜底 `apply()` 与 `nodes-updated` 事件广播。
- **核心日志 50MB 硬限额防满盘加固 (`/etc/logrotate.d/pbox-core`)**：
  - 将 `/etc/logrotate.d/pbox-core` 升级为 `su root root`、`size 50M`、`maxsize 50M`、`rotate 2`、`compress`、`copytruncate`，并在升级与同步流程中强制重启激活每小时 `logrotate.timer` 及预清理超限核心日志，杜绝高并发或异常重试场景下 `/var/log/pbox-core.log` 膨胀占满小容量根分区。

## [v3.2.6] - 2026-12-11

### 核心修复与测速链路加固 (Latency, Streaming Speed Test & Full Web Self-Update Engine)
- **Web 面板全量自更新、强制重装、定时自动更新与双核心在线更新打通**：
  - 移除原 Nginx 对 `/api/system/update` 与 `/api/core/{download,reinstall}` 的 `410` 退役拦截，将系统更新全套接口（检查更新、立即更新、强制重装、自动更新开关持久化、更新代理选择）与核心管理接口统一交由本地守护服务 `127.0.0.1:8099` 接管，全面对接仓库 `zhonglouisweiwei/p-box-current`。
  - 新增独立 cgroup 无损升级守护引擎 `pbox-self-upgrade.py`（通过 `systemd-run` 隔离单元 + `flock` 并发锁运行，避免服务重启自杀），支持实时下载速率/ETA 进度推送、覆盖前强制 `SHA-256` 完整性校验、SQLite 在线热备快照与异常自动无损回滚；新增 `pbox-auto-update.timer` 与面板「自动更新」开关打通每日后台自动检测与静默全量升级。
  - 打通「核心管理」页面 **Sing-Box** 与 **Mihomo** 双核心在线版本检测、更新与重装：Sing-Box 全程保护 `/opt/p-box/data/cores/sing-box` 透明包装层（先经 `pbox-cfg-translate.py` 与 `sing-box check` 校验配置兼容性，再原子更新 `sing-box-<ver>` 与 `sing-box-real` 指针）；Mihomo 对接官方 `MetaCubeX/mihomo` GitHub Release（校验 SHA-256 与 `mihomo -v` 后原子更新），同时保留离线核心备份包导出。
  - 修复 Mihomo 规则集与 Geo 数据库（`geoip.dat`、`geosite.dat`、`country.mmdb`、`GeoLite2-ASN.mmdb` 及 `.mrs` 规则提供者）及配置生成器中残留的 `testingcf.jsdelivr.net` / 默认 `ghfast.top` 问题，所有面板更新、核心下载与规则集拉取均支持「优先所选加速代理、失败自动回退 GitHub 直连」容错与二进制魔数校验。
- **节点真实延迟 (`真延`) 与临时核心降权执行修复**：
  - 修复 `sing-box` 透明配置转换脚本在 `p-box` 以 `uid=65534 (nobody)` 降权拉起临时检测核心（绕过宿主 `nftables` 透明代理）时，因 `/run` 目录无写入权限导致 `mktemp` 报错退出的问题。
  - 对 `sing-box-1.12.19` 非主配置调用直接零开销 `exec` 直通（免去每次节点检测拉起 Python 翻译器的进程开销）；需要创建临时翻译配置时自动检测目录可写性并回退至 `/tmp`（保持 `0600` 权限与异常退出清理）。
  - 修复主程序 `HealthChecker` 与 `SpeedTestService` 并发结束时清理共享 `sing-box-checker-*` 池文件导致的 `fork/exec .../sing-box-checker-0: no such file or directory` 竞态报错，并收敛常规离线节点探测重试对 Web「后端日志」的误告警刷屏与出站配置调试输出。
  - 在 `sync-pbox.sh` 与 `install.sh` 中统一从 `opt/p-box/data/cores/sing-box` 同步包装脚本，并自动清理残留的 `sing-box-checker-*` 历史缓存副本。
- **Nginx SSE 实时流式零缓冲优化**：
  - 为 `/api/nodes/{speed-test-sse,test-batch-sse,health/check-sse}` 与 `/api/speedtest/{start-sse,direct-sse}` 新增独立 Nginx 流式代理规则，显式关闭 `proxy_buffering`、`proxy_cache` 与 `gzip`，解决实时延迟进度与每秒 Mbps 速率帧被反向代理缓冲区滞留吞吐的问题。
- **节点速度测试默认 CDN 源兼容与前端状态机加固**：
  - 将节点测速默认下载源切换为同时兼容 Cloudflare Worker / Pages 代理节点与常规 VPS 节点的全球高速 CDN（`https://mensura.cdn-apple.com/api/v1/gm/large`），解决默认 `speed.cloudflare.com` 被 Cloudflare Worker 运行时拦截导致的下载测速超时问题。
  - 补齐前端单节点与批量测速 `onDone` 兜底状态清理逻辑，消除后端提前结束流时单节点加载动画常驻卡死的边界缺陷；同步修复网络工具独立测速页 `p-box-token` 鉴权参数读取与模式切换源恢复逻辑。

## [v3.2.5] - 2026-12-11

### 核心修复与架构升级 (Core Fixes & Enhancements)
- **本机出口 IP 检测修复**：修复主程序调用 `https://ip.3322.net` 因上游 TLS 证书失效导致的本机出口 IP 检测失败问题（切换至 `http://ip.3322.net/`）。
- **Sing-Box 规则集 `@` 属性截断与凌晨定时更新 401 修复**：
  - 修复原生 Go `RuleSetHandler` 将 `geosite-apple@cn.srs` 截断为 `geosite-apple.srs` 的缺陷，完整保留 `@` 属性并校验二进制 `SRS` 魔数头后原子落盘。
  - 修复每日 `03:00` 内部定时任务请求 `/api/singbox-config/rulesets/update` 缺少鉴权头导致 `401 Unauthorized` 的问题，统一收敛至本地兼容守护服务 `127.0.0.1:8099`。
  - 采用官方 SagerNet (`sing-geosite` / `sing-geoip`) + `star8618/srs-rules` (`geosite-bt` / `geosite-private`) 双通道自动回退（GitHub Raw / Fastly jsDelivr）。
- **移除失效上游 R2 / 污染代理源陷阱**：
  - 接管已退役的 `up.pbox.indevs.in` 版本接口至本地 `pbox-version-mock` (`127.0.0.1:8099`)，消除面板 404 报错与坏死自更新陷阱，并支持可选的社区 GitHub 上游 `version.json` 版本检测。
  - 自动清理数据库中失效污染的 `ghfast.top` 代理前缀，并将 `mihomo_my_rulesets` 中失效的 `testingcf.jsdelivr.net` 迁移至 `fastly.jsdelivr.net`。
- **2.8GB 小磁盘防爆满治理**：
  - 限制 `systemd-journald` 日志上限为 `32MB`，配置 `/etc/logrotate.d/pbox-core` 自动轮转压缩核心日志。
  - 自动清理 `cf_worker_usage` 表中 `usage_count = 0` 的膨胀历史记录并执行 SQLite `WAL checkpoint + VACUUM`；对未配置 Cloudflare 节点的设备自动关闭空转 `SmartWorker`。
- **兼容网关、冗余服务退役与面板安全加固 (`frontend-20261204`)**：
  - 彻底退役 VPN（WireGuard / IKEv2 / L2TP）、Docker 与宿主机虚拟化（libvirt / KVM）功能：前端入口已清理、对应 API 拦截返回 HTTP 404，`sync-pbox.sh` 自动停用相关后台服务、清理虚拟网卡与 VPN 自启配置并卸载冗余大体积软件包以回收根分区空间（保留 `qemu-guest-agent` / `open-vm-tools` 等客户机组件）。
  - 移除无用的 Web 首次访问分步欢迎引导设置向导（Onboarding Wizard）及设置页中的冗余引导开关，新浏览器或清空缓存登录后直达控制台。
  - 部署 `pbox-core-gateway` (`9090 -> 9091`) 与 `sing-box` 透明配置转换 shim (`pbox-cfg-translate.py`)，完整支持规则命中统计、域名/应用流量排行与 DNS 缓存命中率统计。
  - 部署 `pbox-panel-ingress.nft` 将外部 `:8383` 访问统一收敛至 Nginx `:80` 鉴权网关，内置固定核心离线下载包（Sing-Box `1.12.19` & Mihomo `1.19.34`）。
  - 优化系统 `timesyncd` 授时源（`time.apple.com` / `time.cloudflare.com`）与 `pbox-guard` 订阅定时守护。
