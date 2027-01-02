# P-BOX 部署包

这份仓库保存 P-BOX 旁路由的应用部署包与一键无损升级脚本，包含面板、内核、规则库和系统守护配置。部署基线是 **x86-64 P-BOX OS 2.0.6（Debian Bookworm）**。

| 组件 | 当前版本 |
| --- | --- |
| P-BOX 面板 | 3.2.9 |
| sing-box | 1.12.19，P-BOX 兼容构建 |
| Mihomo | 1.19.34（随包基线，升级自动保留现网更高版本并通过透明包装层兼容 `version` 探针） |

## 当前版本（v3.2.9）

- **v3.2.9 核心修复**：
  - **消除非 53 端口 UDP 误劫持导致的 DNS 解包红色错误刷屏 (`pbox-cfg-translate.py`)**：移除无端口限制的 `{"protocol": "dns", "action": "hijack-dns"}` 并强制所有 `hijack-dns` / `dns-out` 路由规则严格限定于 `port: 53`（由首条 `port 53 -> hijack-dns` 在 `300ms` 嗅探前统一接管标准 DNS，彻底根除长连接非 53 端口 UDP 流被误嗅探送入 DNS 解析器导致的 `router: process DNS packet: unpack request: bad question name: dns: bad rdata / buffer size too small` 报错）。
  - **修复 Cloudflare 账号用量同步 `EOF` 与 AI 域名 XTLS-Vision `UDP/443` 拒绝报错 (`pbox-cfg-translate.py`)**：新增可调常量 `CLOUDFLARE_API_OUTBOUND`（默认 `"direct"`，自动联动注入 `api.cloudflare.com -> dns-cn / dns-proxy` 解析规则与前置路由规则），避免后台 10 秒轮询的 `GetAccountAnalytics` GraphQL 请求穿透 Cloudflare Worker 节点触发 `EOF` 并额外消耗每日约 8,640 次 Worker 配额；将精准 `UDP:443` QUIC 拒绝规则从 `googlevideo.com` 扩展至 ChatGPT / OpenAI / Claude / Anthropic / Gemini 核心域名并前置到 AI / Google / YouTube 代理组之前，使客户端平滑切换至 TCP HTTP/2，消除 VLESS Reality (`xtls-rprx-vision`) `UDP/443` 拒绝报错。
  - **核心包装层 ANSI 转义码净化、后端错误日志精准分层与前端日志渲染优化 (`sing-box` shim & `LogsPage`)**：在 `sing-box` 透明包装层加固 `/run` 不可写时自动回退 `/tmp` 的临时配置安全创建逻辑；在无阻塞流式过滤器中于落盘前彻底剥离全部 ANSI 颜色转义序列（保持 `/var/log/pbox-core.log` 及 `:9090` DNS 统计、告警与错误记录 100% 完整），仅向父进程 `stdout`（即面板 `>_ 后端日志` 300 条永久缓冲池）转发核心致命生命周期与配置/端口绑定异常（`FATAL` / `PANIC` / `decode config` / `start service` / `listen tcp|udp` / `configure tun`），避免单连接瞬时超时刷红后台日志（实时连接级日志仍完整通过 `:9091/logs` 推送至顶部 `Singbox 日志`）；同步更新前端 `LogsPage` 剥离残留 ANSI 控制码，并将 `[SingBox Outbounds]` / `🔧` / `INFO` 等信息状态行渲染为中性蓝色信息样式；静默 `pbox-version-mock` 与 `pbox-core-gateway` 中浏览器断开连接触发的良性 `BrokenPipeError` / `ConnectionResetError` 堆栈。
  - **升级状态自愈清理 (`pbox-self-upgrade.py` & `sync-pbox.sh`)**：在面板自更新与一键同步脚本中新增幂等 SQLite 状态清理器，自动移除 `node_health` 与 `delay_cache` 中历史遗留的 `no space left on device`、`/run/.pbox-singbox-config Permission denied` 及已删除孤儿节点记录，并清理 `proxy_mode_switch_log` 中超过 1 小时的陈旧 `pending` 记录。
- **v3.2.8 核心修复**：
  - **Mihomo 透明包装层与不降级核心升级保护**：将随包 Mihomo ELF 拆分为 `mihomo-real` + `0755` `mihomo` 包装脚本（单参数 `version` 自动映射 `-v`）；升级与同步时若检测到线上已是更新版本 ELF 核心，自动原子迁移保留至 `mihomo-real` 绝不回退；在 `pbox-version-mock` 与 `pbox-core-update` 中统一安装锁、x86-64 ELF 与 `-v` / `-t` 配置预检、失败自动回滚 `mihomo-real` 及非活动核心免重启保护；将 `app/data/config_template.json` 全部 23 处 `testingcf.jsdelivr.net` 切换为 `fastly.jsdelivr.net` 并提供幂等无损迁移（完整保留自定义规则源与用户设置）。
  - **Cloudflare 优选 HTTP `530` 源站异常拦截、定时应用持久化游标与 Nginx 预览别名**：`pbox-cfip` 新增真实目标 TLS 证书校验并将 HTTP `530`（源站不可达）与 `Error 1034/1003/1000` 及连接失败统一拦截，禁止回退至失效候选 IP；加固 `scheduled_scan_apply_watcher` 将已应用游标与乱序完成集合持久化至 `/run/pbox-sched-apply.json`（`0600`），配合 `:8666` 并发锁与短窗口去重，仅在确认 `/api/proxy/apply` 返回 `200` 后推进游标，且仅在无启用任务与无待办替换时进入 `60s` 低功耗轮询；自动按需补齐 `/etc/nginx/sites-available/pbox -> p-box` 相对符号链接以支持面板 Nginx 预览。
  - **Sing-Box 配置翻译器幂等优化与核心日志流式降噪 (`pbox-cfg-translate.py` & `sing-box` shim)**：自动为未显式指定 ALPN 的 `WS + TLS` 出站补齐 `alpn: ["http/1.1"]`、为 `proxy` 选择器补齐默认 `proxy-main`，并在 `1.13+` 模式下按严格白名单重建 `urltest`；在 `media-proxy` / `geosite-youtube` 规则前精准插入单条 `googlevideo.com` UDP `443` QUIC 拒绝规则（不误伤微信、Apple、Steam、BT 与游戏 UDP）；将嗅探超时收敛为 `300ms`（路由层规范为 `53 hijack-dns -> 300ms sniff -> protocol=dns`；`1.12` 模式保留入站 `sniff_override_destination` 兼容 Cloudflare Worker 域名拨号并为 `steam-cdn-direct` 绑定 `dns-steam-cn` 本地解析器，`1.13+` 模式自动剥离弃用入站嗅探字段），净化自动生成的 `dns-local` / `direct` 污染域名清单；前置 RFC 9462 `resolver.arpa`（`NOERROR`）与私网反查/本地后缀（`NXDOMAIN`）预定义规则，修正 `dns-cn-3`、对齐直连国内规则集至 `dns-cn` 并将 DNS 缓存容量提升至 `4096`；将 `tun-in` MTU 对齐为 `1500`、为 `dns-in` 启用 `["tcp", "udp"]` 双协议监听；在 `sing-box` 包装层内置无阻塞流式日志过滤器，100% 保留非 `OPT` DNS 统计、告警与错误日志，剔除 `INFO` 连接流水并对连续 `read tun: not pollable` 异常按每 500 次限流汇总。
  - **1GB 内存安全内核参数收敛与 `vmxnet3` 动态网卡调优服务**：清理 `/etc/sysctl.d/99-p-box.conf`、`99-pbox-network.conf` 与 `99-pbox.conf` 跨文件冲突键（保持内核原生 `tcp_mem` 安全阈值不变，收敛 `tcp_rmem/wmem` 默认 `128KB` / 上限 `16MB`、`somaxconn=32768`、`tcp_max_syn_backlog=8192`、`tcp_keepalive_time=300` 并全局关闭单臂旁路由 `send_redirects` / `accept_redirects`）；新增 `pbox-nic-tune.service` 在网络就绪后自动识别唯一物理默认路由网卡，关闭接口级 ICMP 重定向，并对 `vmxnet3` 网卡按硬件上限安全提升环形缓冲区至 `RX 2048 / TX 1024`。
- **v3.2.7 核心修复**：
  - 新增 `pbox-cfip` 物理 WAN 直连绕过与 Cloudflare `Error 1034` 受限边缘 IP 自动过滤包装层（自动降权 `uid=65534` 匹配 `nftables` 豁免直出物理 WAN，无需停用 `sing-box` TUN 代理；结合本地回环只读接口 `127.0.0.1:8666/internal/cf-probe-targets` 对本机 L7 `WS`/`HTTPUpgrade`/`gRPC` TLS 节点域名执行真实 `SNI + Host` 探测，自动剔除触发 `Error 1034/1003/1000` 的受限边缘 IP）。
  - 在 `pbox-version-mock` 中新增 `127.0.0.1:8666` 回环自动应用桥接服务与定时优选日志监听机制，彻底打通节点 IP 替换与后台定时优选后的 `sing-box` 配置自动重生成及热重载闭环（`proxy_restarted: true`）。
  - 升级前端 Cloudflare 优选面板：默认启用 `tool` 零断网扫描绕过模式，支持在手动替换、智能替换与定时优选任务中自动识别手动创建的 `WS`/`HTTPUpgrade`/`gRPC` Cloudflare 兼容节点（自动排除订阅节点及 `Reality`/`Hysteria2`/`TUIC`/`WireGuard` 等协议），并补齐前端配置应用兜底联动。
  - 加固 `/etc/logrotate.d/pbox-core`（`su root root` + `size 50M` / `maxsize 50M` + `rotate 2` + `copytruncate`）与升级前超限日志自动清理，配合每小时 `logrotate.timer` 严控 `/var/log/pbox-core.log` 体积上限，保障小容量磁盘长期稳定运行。
- **v3.2.6 核心修复**：
  - 全面打通 Web 面板「系统更新」（检查更新、立即更新、强制重装、自动更新开关持久化 + `pbox-auto-update.timer` 后台定时升级、GitHub 更新代理选择与失败自动回退直连），基于 `systemd-run` 独立 cgroup 与 `flock` 并发锁执行 `SHA-256` 校验、SQLite 热备快照与全量无损原子替换。
  - 打通「核心管理」页面 Sing-Box 与 Mihomo 双核心在线版本检查、更新与重装（Sing-Box 严格保护 `sing-box` 透明包装脚本与 `sing-box-real` 指针并预检配置兼容性；Mihomo 对接官方 `MetaCubeX/mihomo` Release 并校验可执行性），同时修复 Mihomo GeoIP / GeoSite / MMDB / `.mrs` 规则集更新源与多通道自动回退。
  - 修复 `sing-box` 透明包装脚本在 `nobody` (`uid=65534`) 降权模式下无法写入 `/run` 导致节点「真实延迟」报 `Timeout` 及临时测速核心无法就绪的问题（`1.12.19` 非主配置零开销直通，`mktemp` 自适应回退 `/tmp`，升级时自动清理 `sing-box-checker-*` 旧缓存副本）。
  - 修复主程序批量真延与测速并发共享 `sing-box-checker-*` 时的竞态误删（`no such file or directory`），并消除离线/IPv6 节点常规探测重试在 Web 面板「后端日志」中的误报错刷屏及冗余调试配置输出。
  - 为 Nginx 所有 `*-sse` 流式检测与测速接口关闭 `proxy_buffering` 与 `gzip`，确保逐节点真延进度与实时 Mbps 下载速率毫秒级推送至浏览器。
  - 将节点默认下载测速源切换为兼容 Cloudflare Worker / Pages 节点与常规 VPS 节点的全球高速 CDN（`https://mensura.cdn-apple.com/api/v1/gm/large`），补齐单节点测速异常结束时的 UI 状态复位，并修复独立网络测速页 `p-box-token` 鉴权参数读取。
- **v3.2.5 核心修复**：
  - 修复主程序调用 `ip.3322.net` 因上游 TLS 证书异常导致的本机出口 IP 检测失败问题。
  - 修复原生 Sing-Box 规则集处理器截断 `@` 属性（如将 `geosite-apple@cn.srs` 错误写为 `geosite-apple.srs`）及凌晨 `03:00` 内部定时刷新返回 `401` 的缺陷；由本地 `pbox-version-mock`（`127.0.0.1:8099`）统一执行 `SRS` 魔数头校验、原子落盘与 SagerNet / `star8618` 双通道回退更新。
  - 自动清理数据库中失效污染的 `ghfast.top` 代理前缀，并将 `mihomo_my_rulesets` 中失效的 `testingcf.jsdelivr.net` 迁移至 `fastly.jsdelivr.net`。
  - 针对 2.8GB 小容量磁盘加固：限制 `systemd-journald` 上限为 `32MB`，支持清理 `cf_worker_usage` 零用量膨胀记录与 SQLite `VACUUM` 瘦身，并在未配置 Cloudflare 节点时自动关闭空转 `SmartWorker`。
  - 支持通过 `/etc/pbox-upstream.conf` 与 `pbox-sync-update` 检测并一键跟进本仓库后续版本。
- 面板只使用 Apple Pro 深色，已移除首次访问的分步欢迎引导设置向导及冗余引导开关，新浏览器登录后直达主界面。旧浏览器的主题设置会自动迁移。导航底部的 GitHub 入口指向本仓库。
- 支持实时速率、直连与代理流量、DNS 计数和历史统计。域名排行按连接采样，可能漏掉两次采样之间结束的连接。应用排行需要内核提供进程信息。
- 保留 GeoIP、GeoSite、分流规则和 sing-box 的嗅探覆盖。核心管理页同时支持双核心在线检查/更新/重装与离线备份包导出。
- VPN、Docker 和虚拟机功能已移除：前端页面与导航入口已清理，面板对应 API 统一拦截返回 HTTP 404，一键同步脚本会自动停用并清理目标设备上的相关后台服务、虚拟网卡与自启配置。

## 部署前准备

- 使用具备管理员权限的 x86-64 主机或虚拟机。Mihomo 采用 amd64-v3 构建，CPU 需支持该指令集级别。
- 目标环境需要 Bash、systemd、Nginx、nftables、Python 3.11 或更新版本、curl、GNU coreutils、gzip 和 logrotate。作为透明旁路由使用时，还需要 Linux TUN 和可用的局域网路由配置。
- 仓库包含应用文件。普通 Debian 或 Ubuntu 从空系统到旁路由可用的完整流程尚未验收。当前版本已验证现有 P-BOX OS 上的面板与代理链路，以及安装脚本的临时目录模式。

## 安装与更新

### 方式一：设备一键无损 SSH 同步升级（推荐已有 P-BOX 设备使用）

在已有 P-BOX 设备上以 `root`（或 `sudo`）通过 SSH 执行以下单行命令，即可自动完成磁盘急救瘦身、完整备份快照、Release 安装包 SHA-256 校验、退役冗余 Docker/虚拟机/VPN 后台服务、无损配置迁移与本地 `.srs` 规则集刷新（**100% 保留原有节点、订阅、面板登录密码、Cloudflare 账号及自定义分流组**）：

~~~bash
curl -fsSL https://raw.githubusercontent.com/zhonglouisweiwei/p-box-current/main/sync-pbox.sh | sudo bash
~~~

若目标设备尚未配置可用代理节点、无法直连 `raw.githubusercontent.com`，可使用 jsDelivr 加速入口（脚本内部自带双通道镜像自动回退）：

~~~bash
curl -fsSL https://fastly.jsdelivr.net/gh/zhonglouisweiwei/p-box-current@main/sync-pbox.sh | sudo bash
~~~

- **后续一键更新**：升级完成后系统会安装全局命令 `pbox-sync-update`，日后随时可执行 `pbox-sync-update --check` 检查新版本，或执行 `sudo pbox-sync-update` 一键同步最新发行版。
- **一键无损回滚**：每次升级前均会在 `/root/pbox-sync-backup-<时间戳>/` 保存原二进制、配置与热备数据库，执行 `sudo bash /root/pbox-sync-backup-<时间戳>/RESTORE.sh` 即可一键回滚（附加 `--keep-db` 可保留升级后新增的节点数据）。

### 方式二：克隆仓库完整部署（`install.sh`）

~~~bash
git clone https://github.com/zhonglouisweiwei/p-box-current.git
cd p-box-current
sha256sum --check --quiet SHA256SUMS
~~~

可以先将文件装到临时目录，检查布局和压缩包。该模式只写入指定目录，不启用系统服务。

~~~bash
staging="$(mktemp -d)"
bash install.sh --root "$staging"
~~~

在已准备好的 P-BOX OS 上执行安装并启用服务。

~~~bash
sudo bash install.sh --activate
~~~

覆盖现有部署时，先保存当前应用和服务配置，并备份面板数据库、节点、订阅及运行配置。安排维护窗口并停止 `p-box.service` 后，再运行安装脚本。作为网关使用的客户端在停服期间可能中断。保留原部署文件与同一时间的数据库备份，便于回滚。

安装后，从局域网访问 `http://盒子的局域网IP/`。首次部署依次设置面板管理员、导入节点或订阅、选择内核并配置 TUN。用一台客户端先验证 DNS、直连与代理访问，再让其他设备使用这个旁路由。

## 内核下载与恢复

在面板的 **核心管理** 页面下载固定版本。部署时会在 `/opt/p-box/core-downloads/` 生成独立的压缩副本。

| 内核 | 随包提供的二进制 | 官方发布文件 |
| --- | --- | --- |
| sing-box 1.12.19 | [P-BOX 兼容构建](app/data/cores/sing-box-1.12.19) | [SagerNet Linux amd64](https://github.com/SagerNet/sing-box/releases/download/v1.12.19/sing-box-1.12.19-linux-amd64.tar.gz) |
| Mihomo 1.19.34 | [Linux amd64-v3](app/data/cores/mihomo-real) | [MetaCubeX Linux amd64-v3](https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v3-v1.19.34.gz) |

官方 Mihomo 压缩包解压后的二进制与随包 `mihomo-real` 文件完全一致（`app/data/cores/mihomo` 为兼容面板单参数 `version` 探针的 `0755` 透明包装脚本）。官方 sing-box 同版本与 P-BOX 兼容构建的二进制不同，现有面板统计依赖兼容构建的扩展接口。恢复 sing-box 时请保留 `app/data/cores/sing-box` 启动脚本与 `sing-box-real` 版本指针，并使用随包的兼容二进制。

核心管理页面已原生支持 Mihomo（对接 `MetaCubeX/mihomo` 官方 Release）与 Sing-Box（保护 `sing-box` 透明包装层与 `sing-box-real` 指针，并经 `sing-box check` 预检）的在线检测、更新、重装及离线归档导出。系统的后台内核检查定时器仍由 `/etc/pbox-core-update.conf` 管理，默认 `MODE=check`。需要试验新内核时，先在单独的测试环境核对 DNS、TUN、分流、故障切换和统计接口。

## 配置与数据

| 路径 | 内容 |
| --- | --- |
| `/opt/p-box/` | 面板、内核、规则、前端以及目标机器的应用数据 |
| `/etc/nginx/sites-available/p-box` | 面板入口、核心下载和 API 代理配置 |
| `/etc/pbox-panel-ingress.nft` | 局域网端口 8383 到 Nginx 面板入口的转发规则 |
| `/etc/pbox-core-update.conf` | 内核版本检查策略 |
| `/etc/pbox-upstream.conf` | 社区上游 GitHub 仓库与版本检测配置 |
| `/var/lib/pbox-gateway/` | 统计兼容层的本机状态 |

现场数据库、管理员凭证、节点、订阅、运行配置、统计记录和机器专用的流量校正数据均由部署者留在目标机器或自行迁移。

如需启用订阅守护任务，在目标机器上将 `/etc/pbox-guard.conf.example` 复制为 `/etc/pbox-guard.conf`，填入本机面板凭证并设为 `0600`，再运行 `sudo systemctl enable --now pbox-guard.timer`。

## 安装后检查

~~~bash
sudo nginx -t
sudo systemctl status p-box.service pbox-core-gateway.service pbox-version-mock.service pbox-nic-tune.service nginx.service --no-pager
systemctl list-timers pbox-core-update.timer pbox-auto-update.timer pbox-guard.timer
/opt/p-box/data/cores/sing-box version
/opt/p-box/data/cores/mihomo version
~~~

- 面板无法打开时，检查 Nginx 的 80 端口、局域网地址和 `p-box.service` 日志。
- 面板能打开但客户端无法联网时，确认目标机器的 TUN、默认网关和 DNS 设置，再检查代理日志。
- 核心下载返回 HTTP 401 时，先登录面板。历史图表只显示目标机器上实际记录的流量。

~~~bash
sudo journalctl -u p-box.service -u pbox-core-gateway.service -u pbox-version-mock.service -n 100 --no-pager
~~~

## 仓库结构

- `app/` 保存可部署的面板、内核和规则文件。
- `system/` 保存 Nginx、nftables、systemd、日志轮转和兼容脚本。
- `sync-pbox.sh` 提供已有设备一键无损 SSH 同步升级与自动备份回滚。
- `install.sh` 完整安装应用并生成核心下载包。
- `version.json` 与 `CHANGELOG.md` 记录当前发行版本元数据与更新日志。
- `SHA256SUMS` 用于核对随包部署文件。

原作者面板和 P-BOX 兼容内核以部署二进制形式保存。第三方组件遵循各自的许可条款。
