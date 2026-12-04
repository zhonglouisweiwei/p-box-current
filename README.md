# P-BOX 当前版本

当前 P-BOX 旁路由应用部署快照，适用于 x86-64 P-BOX OS 2.0.6（Debian Bookworm）。包括现用面板二进制和前端、原版 sing-box **1.12.19**、已安装的 Mihomo **1.19.34**、规则库、兼容脚本、服务及 Nginx 配置。面板显示版本为 **3.2.3**。

- sing-box 启动时启用原版「嗅探覆盖目标」，沿用 Geosite、GeoIP 和面板管理的分流分组。
- 内核更新器只检查版本。日志轮转每小时检查。已移除 VPN、Docker 和虚拟机的 Web 页面与导航。Nginx 对对应管理接口返回 404，局域网访问 8383 时也经过 Nginx。原版面板二进制仍包含实现代码。
- 现场数据库、用户生成的配置、节点、订阅、面板凭证和运行数据由部署者在目标机器上保留或重新配置。仓库只包含当前应用部署文件。

## 2026-12-04 部署快照

- 面板统一使用 Apple Pro 深色。旧浏览器保存的主题会自动迁移。部署使用带版本路径的 Web 资源，缺失资源和已移除的模块入口返回 404。
- 统计兼容层使用 P-BOX sing-box 1.12.19 的原生流量分类与 DNS 计数。域名排行按连接采样，可能漏计采样间隔内结束的连接。应用排行需要内核提供进程信息。
- 同步了已纳入仓库的 GeoIP、GeoSite 和部分代理规则。当前运行配置与机器专用的流量校正数据由目标机器保留。

## 内核下载与恢复

核心管理页提供此包内两个固定版本的 Linux x86-64 下载。下载包内的二进制与仓库内对应内核一致。部署时会保留单独的压缩副本。

| 内核 | 本部署包文件 | 官方发布 |
| --- | --- | --- |
| sing-box 1.12.19 | [P-BOX 兼容构建](app/data/cores/sing-box-1.12.19) | [SagerNet v1.12.19](https://github.com/SagerNet/sing-box/releases/tag/v1.12.19) |
| Mihomo 1.19.34 | [Linux amd64-v3](app/data/cores/mihomo) | [MetaCubeX Linux amd64-v3](https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v3-v1.19.34.gz) |

两份 Mihomo 的解压二进制一致。官方 sing-box 同版本的二进制与 P-BOX 构建不同，当前面板依赖后者的扩展统计接口。恢复时保留随包提供的 sing-box 启动脚本，并按照下方安装步骤使用同包内的固定版本。

## 验证和部署

依赖 systemd、Nginx、nftables、Python 3.11 或更新版本、curl、GNU coreutils、gzip 和 logrotate。安装脚本针对已有 P-BOX OS 基础环境。覆盖现有部署时，在维护窗口先停止 `p-box.service`。

```bash
sha256sum --check --quiet SHA256SUMS
sudo bash install.sh --activate
```

新部署通过面板初始化管理员、节点、订阅和 TUN 设置。启用订阅守护任务时，把 `/etc/pbox-guard.conf.example` 复制为 `/etc/pbox-guard.conf`，在盒子上填入真实凭证并设为 `0600`，再执行 `sudo systemctl enable --now pbox-guard.timer`。

`bash install.sh --root /absolute/staging/path` 可在临时目录验证文件布局。此模式只写入指定目录。

原作者面板和定制内核以部署二进制形式保存。第三方组件仍适用各自条款。
