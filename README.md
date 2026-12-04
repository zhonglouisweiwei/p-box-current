# P-BOX 部署包

这份仓库保存 P-BOX 旁路由的应用部署包，包含面板、内核、规则库和安装脚本。部署基线是 **x86-64 P-BOX OS 2.0.6（Debian Bookworm）**。

| 组件 | 当前版本 |
| --- | --- |
| P-BOX 面板 | 3.2.3 |
| sing-box | 1.12.19，P-BOX 兼容构建 |
| Mihomo | 1.19.34，Linux amd64-v3 |

## 当前版本

- 面板只使用 Apple Pro 深色。旧浏览器的主题设置会自动迁移。导航底部的 GitHub 入口指向本仓库。
- 支持实时速率、直连与代理流量、DNS 计数和历史统计。域名排行按连接采样，可能漏掉两次采样之间结束的连接。应用排行需要内核提供进程信息。
- 保留 GeoIP、GeoSite、分流规则和 sing-box 的嗅探覆盖。核心管理页提供两个固定版本的下载。
- VPN、Docker 和虚拟机页面与导航入口已移除，对应的面板管理 API 返回 HTTP 404。原始面板二进制仍包含相关实现。

## 部署前准备

- 使用具备管理员权限的 x86-64 主机或虚拟机。Mihomo 采用 amd64-v3 构建，CPU 需支持该指令集级别。
- 目标环境需要 Bash、systemd、Nginx、nftables、Python 3.11 或更新版本、curl、GNU coreutils、gzip 和 logrotate。作为透明旁路由使用时，还需要 Linux TUN 和可用的局域网路由配置。
- 仓库包含应用文件。普通 Debian 或 Ubuntu 从空系统到旁路由可用的完整流程尚未验收。当前版本已验证现有 P-BOX OS 上的面板与代理链路，以及安装脚本的临时目录模式。
- 仓库为私有项目，拉取时使用有权限的 GitHub 账号。

## 安装与更新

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
| Mihomo 1.19.34 | [Linux amd64-v3](app/data/cores/mihomo) | [MetaCubeX Linux amd64-v3](https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v3-v1.19.34.gz) |

官方 Mihomo 压缩包解压后的二进制与随包文件完全一致。官方 sing-box 同版本与 P-BOX 兼容构建的二进制不同，现有面板统计依赖兼容构建的扩展接口。恢复 sing-box 时请保留 `app/data/cores/sing-box` 启动脚本与 `sing-box-real` 版本指针，并使用随包的兼容二进制。

下载按钮保存文件，旧版面板的自动下载和重装接口返回 HTTP 410。系统的内核更新器仍由 `/etc/pbox-core-update.conf` 管理，默认 `MODE=check`，只报告上游版本。需要试验新内核时，先在单独的测试环境核对 DNS、TUN、分流、故障切换和统计接口。

## 配置与数据

| 路径 | 内容 |
| --- | --- |
| `/opt/p-box/` | 面板、内核、规则、前端以及目标机器的应用数据 |
| `/etc/nginx/sites-available/p-box` | 面板入口、核心下载和 API 代理配置 |
| `/etc/pbox-panel-ingress.nft` | 局域网端口 8383 到 Nginx 面板入口的转发规则 |
| `/etc/pbox-core-update.conf` | 内核版本检查策略 |
| `/var/lib/pbox-gateway/` | 统计兼容层的本机状态 |

现场数据库、管理员凭证、节点、订阅、运行配置、统计记录和机器专用的流量校正数据均由部署者留在目标机器或自行迁移。

如需启用订阅守护任务，在目标机器上将 `/etc/pbox-guard.conf.example` 复制为 `/etc/pbox-guard.conf`，填入本机面板凭证并设为 `0600`，再运行 `sudo systemctl enable --now pbox-guard.timer`。

## 安装后检查

~~~bash
sudo nginx -t
sudo systemctl status p-box.service pbox-core-gateway.service nginx.service --no-pager
systemctl list-timers pbox-core-update.timer pbox-guard.timer
/opt/p-box/data/cores/sing-box version
/opt/p-box/data/cores/mihomo -v
~~~

- 面板无法打开时，检查 Nginx 的 80 端口、局域网地址和 `p-box.service` 日志。
- 面板能打开但客户端无法联网时，确认目标机器的 TUN、默认网关和 DNS 设置，再检查代理日志。
- 核心下载返回 HTTP 401 时，先登录面板。历史图表只显示目标机器上实际记录的流量。

~~~bash
sudo journalctl -u p-box.service -u pbox-core-gateway.service -n 100 --no-pager
~~~

## 仓库结构

- `app/` 保存可部署的面板、内核和规则文件。
- `system/` 保存 Nginx、nftables、systemd、日志轮转和兼容脚本。
- `install.sh` 安装应用并生成核心下载包。
- `SHA256SUMS` 用于核对随包文件。

原作者面板和 P-BOX 兼容内核以部署二进制形式保存。第三方组件遵循各自的许可条款。
