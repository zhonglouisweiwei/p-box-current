# Changelog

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
