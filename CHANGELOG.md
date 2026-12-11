# Changelog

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
