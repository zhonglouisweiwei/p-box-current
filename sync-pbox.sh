#!/usr/bin/env bash
# PBOX_SYNC_SCRIPT_V1
# ==============================================================================
# P-BOX v3.2.9 一键无损同步升级脚本 (保留全部节点/订阅/密码/分流配置)
# One-Click Non-Destructive SSH Upgrade & Synchronization Script
# ==============================================================================

# ====== [仓库配置 / Repository Config] ======
GITHUB_REPO="${PBOX_GITHUB_REPO:-zhonglouisweiwei/p-box-current}"
GITHUB_BRANCH="${PBOX_GITHUB_BRANCH:-main}"
TARGET_VERSION="3.2.9"
# ==============================================================================

set -euo pipefail
umask 022

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

log_info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_err()   { echo -e "${RED}[ERROR]${NC} $*" >&2; }
log_step()  { echo -e "\n${BOLD}${CYAN}==> $*${NC}"; }

DRY_RUN=0
LOCAL_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --local-dir)
      LOCAL_DIR="${2:-}"
      shift 2
      ;;
    --repo)
      GITHUB_REPO="${2:-}"
      shift 2
      ;;
    --branch)
      GITHUB_BRANCH="${2:-main}"
      shift 2
      ;;
    --help|-h)
      echo "Usage: bash sync-pbox.sh [--repo owner/repo] [--local-dir ./dist] [--dry-run]"
      exit 0
      ;;
    *)
      log_err "未知参数 / Unknown argument: $1"
      exit 1
      ;;
  esac
done

TARBALL_NAME="p-box-${TARGET_VERSION}-linux-amd64.tar.gz"
TIMESTAMP="$(date '+%Y%m%d-%H%M%S')"
BACKUP_DIR="/root/pbox-sync-backup-${TIMESTAMP}"
STAGE_DIR=""

cleanup() {
  if [[ -n "$STAGE_DIR" && -d "$STAGE_DIR" ]]; then
    rm -rf "$STAGE_DIR"
  fi
}
trap cleanup EXIT

# ------------------------------------------------------------------------------
# 双通道下载器：优先直连 GitHub (及本机 7890 代理)，无节点时自动降级镜像加速
# Dual-channel downloader: direct GitHub (+ optional local 7890) -> mirrors
# ------------------------------------------------------------------------------
local_proxy_alive() {
  python3 - <<'PY' >/dev/null 2>&1
import socket
s = socket.socket()
s.settimeout(0.8)
s.connect(("127.0.0.1", 7890))
s.close()
PY
}

try_curl() {
  local url="$1"
  local dest="$2"
  local max_time="${3:-300}"
  if curl -fsSL --connect-timeout 6 --max-time "$max_time" "$url" -o "$dest" 2>/dev/null; then
    return 0
  fi
  if local_proxy_alive; then
    if curl -fsSL -x "http://127.0.0.1:7890" --connect-timeout 6 --max-time "$max_time" "$url" -o "$dest" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

download_with_fallback() {
  local dest="$1"
  local asset_name="$2"
  local repo_rel_path="${3:-}"
  local max_time="${4:-300}"

  if [[ -n "$LOCAL_DIR" && -f "${LOCAL_DIR}/${asset_name}" ]]; then
    cp -f "${LOCAL_DIR}/${asset_name}" "$dest"
    log_ok "已从本地目录加载 ${asset_name} (${LOCAL_DIR})"
    return 0
  fi

  local release_url="https://github.com/${GITHUB_REPO}/releases/download/v${TARGET_VERSION}/${asset_name}"
  local urls=("$release_url")

  if [[ -n "$repo_rel_path" ]]; then
    urls+=(
      "https://raw.githubusercontent.com/${GITHUB_REPO}/${GITHUB_BRANCH}/${repo_rel_path}"
      "https://fastly.jsdelivr.net/gh/${GITHUB_REPO}@${GITHUB_BRANCH}/${repo_rel_path}"
    )
  fi

  urls+=(
    "https://gh-proxy.com/${release_url}"
    "https://mirror.ghproxy.com/${release_url}"
  )

  if [[ -n "$repo_rel_path" ]]; then
    urls+=(
      "https://gh-proxy.com/https://raw.githubusercontent.com/${GITHUB_REPO}/${GITHUB_BRANCH}/${repo_rel_path}"
    )
  fi

  local u
  for u in "${urls[@]}"; do
    log_info "尝试下载: ${u}"
    if try_curl "$u" "$dest" "$max_time" && [[ -s "$dest" ]]; then
      log_ok "下载成功: ${asset_name}"
      return 0
    fi
  done

  log_err "无法下载 ${asset_name}，请检查网络或确认仓库 ${GITHUB_REPO} 已发布 v${TARGET_VERSION}。"
  return 1
}

install_atomic() {
  local src="$1"
  local dst="$2"
  local mode="$3"
  local dir
  dir="$(dirname "$dst")"
  mkdir -p "$dir"
  local tmp="${dir}/.pbox-sync-tmp.$$.${RANDOM}"
  cp -f "$src" "$tmp"
  chmod "$mode" "$tmp"
  chown root:root "$tmp"
  mv -f "$tmp" "$dst"
}

# ==============================================================================
# Step 1: 环境预检 (Pre-flight Checks)
# ==============================================================================
log_step "[1/7] 环境预检 (Pre-flight Checks)"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  log_err "请使用 root 权限运行本脚本 (sudo bash sync-pbox.sh)。"
  exit 1
fi

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [[ "$OS_NAME" != "Linux" || "$ARCH_NAME" != "x86_64" ]]; then
  log_err "仅支持 Linux x86_64 P-Box 设备，当前系统: ${OS_NAME} ${ARCH_NAME}"
  exit 1
fi

if [[ ! -d "/opt/p-box" || ! -f "/opt/p-box/data/db/p-box.db" ]]; then
  log_err "未检测到 /opt/p-box 或 /opt/p-box/data/db/p-box.db，请确认这是 P-Box 设备。"
  exit 1
fi

for cmd in python3 curl tar sha256sum systemctl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    log_err "缺少必要系统组件: ${cmd}"
    exit 1
  fi
done

python3 -c "import sqlite3" >/dev/null 2>&1 || {
  log_err "python3 缺少 sqlite3 标准库支持。"
  exit 1
}

ROOT_AVAIL_KB="$(df -Pk /opt/p-box | awk 'NR==2 {print $4}')"
SHM_AVAIL_KB="$(df -Pk /dev/shm 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
log_ok "系统架构验证通过 (Linux x86_64)，当前根分区可用空间: $((ROOT_AVAIL_KB / 1024)) MB"

if [[ "$DRY_RUN" -eq 1 ]]; then
  log_warn "当前为 --dry-run 演练模式：仅验证下载、校验与数据库状态，不修改任何线上文件或服务。"
  STAGE_DIR="$(mktemp -d /tmp/pbox-sync-dryrun.XXXXXX)"
  download_with_fallback "$STAGE_DIR/SHA256SUMS" "SHA256SUMS" "" 30
  download_with_fallback "$STAGE_DIR/$TARBALL_NAME" "$TARBALL_NAME" "" 300
  EXPECTED_HASH="$(awk -v f="$TARBALL_NAME" '$2 == f || $2 == "*"f {print $1; exit}' "$STAGE_DIR/SHA256SUMS")"
  ACTUAL_HASH="$(sha256sum "$STAGE_DIR/$TARBALL_NAME" | awk '{print $1}')"
  if [[ -z "$EXPECTED_HASH" || "$EXPECTED_HASH" != "$ACTUAL_HASH" ]]; then
    log_err "SHA256 校验失败! 期望: ${EXPECTED_HASH:-<missing>} 实际: ${ACTUAL_HASH}"
    exit 1
  fi
  log_ok "SHA256 校验通过: ${ACTUAL_HASH}"
  tar -tzf "$STAGE_DIR/$TARBALL_NAME" >/dev/null
  python3 - <<'PY'
import json, os, sqlite3, subprocess
conn = sqlite3.connect("file:/opt/p-box/data/db/p-box.db?mode=ro", uri=True)
subs = conn.execute("SELECT COUNT(*) FROM subscriptions").fetchone()[0]
mnodes = conn.execute("SELECT COUNT(*) FROM manual_nodes").fetchone()[0]
snodes = conn.execute("SELECT COUNT(*) FROM subscription_nodes").fetchone()[0]
bloat = conn.execute("SELECT COUNT(*) FROM cf_worker_usage WHERE usage_count = 0").fetchone()[0]
conn.close()
retired_candidates = {
    "docker-ce", "docker-ce-cli", "docker.io", "containerd.io", "containerd",
    "qemu-system", "qemu-system-x86", "qemu-kvm", "libvirt-daemon", "libvirt-daemon-system",
    "strongswan", "strongswan-starter", "strongswan-charon", "xl2tpd", "wireguard", "wireguard-tools",
}
out = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Package}\n"], capture_output=True, text=True)
installed_retired = [
    line.split("\t", 1)[1] for line in out.stdout.splitlines()
    if line.startswith("ii\t") and line.split("\t", 1)[1].split(":", 1)[0] in retired_candidates
]
print(f"[DRY-RUN] 检测到现有订阅: {subs} 个, 节点: {mnodes + snodes} 个, 可清理 cf_worker_usage 膨胀记录: {bloat} 条, 待退役冗余软件包: {len(installed_retired)} 个")
PY
  log_ok "--dry-run 演练完成，线上服务未做任何改动。"
  exit 0
fi

# ==============================================================================
# Step 2: 升级前磁盘空间急救 (Pre-upgrade Disk Rescue for 2.8GB Disks)
# ==============================================================================
log_step "[2/7] 磁盘空间急救与数据库瘦身 (Pre-upgrade Disk Rescue)"

mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/pbox-size-cap.conf <<'EOF'
[Journal]
SystemMaxUse=32M
RuntimeMaxUse=16M
MaxRetentionSec=14day
EOF
systemctl restart systemd-journald 2>/dev/null || true
journalctl --vacuum-size=32M >/dev/null 2>&1 || true
if [[ -f /etc/logrotate.d/pbox-core ]] && command -v logrotate >/dev/null 2>&1; then
  logrotate /etc/logrotate.d/pbox-core >/dev/null 2>&1 || true
fi
if [[ -f /var/log/pbox-core.log ]] && (( $(stat -c %s /var/log/pbox-core.log 2>/dev/null || echo 0) > 52428800 )); then
  truncate -s 0 /var/log/pbox-core.log 2>/dev/null || true
fi
apt-get clean >/dev/null 2>&1 || true
rm -rf /tmp/pbox-sync-stage.* /tmp/pbox-web-stage.* /tmp/p-box-update* 2>/dev/null || true

# 自动轮转保留最近 2 份历史升级备份快照，防止 2.8GB 小磁盘长期升级占满 /root
mapfile -t OLD_SNAPS < <(ls -1dt /root/pbox-sync-backup-* 2>/dev/null | tail -n +3 || true)
if (( ${#OLD_SNAPS[@]} > 0 )); then
  rm -rf "${OLD_SNAPS[@]}" 2>/dev/null || true
fi

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

# 先用 SQLite 在线一致性备份 API 备份 p-box.db (若根分区极度紧张则借道 /dev/shm 中转)
DB_SIZE_KB="$(du -k /opt/p-box/data/db/p-box.db | awk '{print $1}')"
ROOT_AVAIL_KB="$(df -Pk /opt/p-box | awk 'NR==2 {print $4}')"
TEMP_DB_BACKUP="${BACKUP_DIR}/p-box.db"
USE_SHM_DB=0
if (( ROOT_AVAIL_KB < DB_SIZE_KB * 2 + 40960 )) && (( SHM_AVAIL_KB > DB_SIZE_KB + 32768 )); then
  TEMP_DB_BACKUP="/dev/shm/pbox-db-backup-${TIMESTAMP}.db"
  USE_SHM_DB=1
fi

python3 - "$TEMP_DB_BACKUP" <<'PY'
import os, sqlite3, sys

backup_dst = sys.argv[1]
db_path = "/opt/p-box/data/db/p-box.db"

src = sqlite3.connect(db_path, timeout=20)
dst = sqlite3.connect(backup_dst)
with dst:
    src.backup(dst)
dst.close()
os.chmod(backup_dst, 0o600)

cur = src.cursor()
bloat = cur.execute("SELECT COUNT(*) FROM cf_worker_usage WHERE usage_count = 0").fetchone()[0]
if bloat > 0:
    cur.execute("DELETE FROM cf_worker_usage WHERE usage_count = 0")
    src.commit()
cur.execute("PRAGMA wal_checkpoint(TRUNCATE)")
if bloat > 100 or os.path.getsize(db_path) > 15 * 1024 * 1024:
    src.isolation_level = None
    cur.execute("VACUUM")
src.close()
print(f"Purged {bloat} zero-usage cf_worker_usage rows; consistent DB backup saved.")
PY

if [[ "$USE_SHM_DB" -eq 1 ]]; then
  mv -f "$TEMP_DB_BACKUP" "${BACKUP_DIR}/p-box.db"
fi

ROOT_AVAIL_KB="$(df -Pk /opt/p-box | awk 'NR==2 {print $4}')"
log_ok "磁盘瘦身与数据库热备完成，当前根分区可用空间: $((ROOT_AVAIL_KB / 1024)) MB"

# ==============================================================================
# Step 3: 生成完整回滚快照与一键 RESTORE.sh (Automatic Rollback Backup)
# ==============================================================================
log_step "[3/7] 创建完整回滚备份 (${BACKUP_DIR})"

mkdir -p "${BACKUP_DIR}/files"

backup_if_exists() {
  local target="$1"
  if [[ -e "$target" || -L "$target" ]]; then
    local rel="${target#/}"
    mkdir -p "${BACKUP_DIR}/files/$(dirname "$rel")"
    cp -a "$target" "${BACKUP_DIR}/files/${rel}"
  fi
}

backup_if_exists "/opt/p-box/p-box"
backup_if_exists "/opt/p-box/VERSION"
backup_if_exists "/opt/p-box/start.sh"
backup_if_exists "/usr/local/bin/pbox-sync-update"
backup_if_exists "/opt/p-box/scripts/cleanup-firewall.sh"
backup_if_exists "/opt/p-box/scripts/sing-box-shim.sh"
backup_if_exists "/opt/p-box/scripts/mihomo-shim.sh"
backup_if_exists "/opt/p-box/data/config_template.json"
backup_if_exists "/opt/p-box/data/configs/singbox-config.json"
backup_if_exists "/etc/nginx/sites-available/p-box"
backup_if_exists "/etc/nginx/sites-available/pbox"
backup_if_exists "/etc/nginx/sites-enabled/p-box"
backup_if_exists "/etc/nginx/sites-enabled/default"
backup_if_exists "/etc/pbox-guard.conf"
backup_if_exists "/etc/pbox-core-update.conf"
backup_if_exists "/etc/pbox-panel-ingress.nft"
backup_if_exists "/etc/pbox-upstream.conf"
backup_if_exists "/etc/systemd/timesyncd.conf"
backup_if_exists "/opt/p-box/data/ikev2/ikev2.json"
backup_if_exists "/opt/p-box/data/l2tp/l2tp.json"
backup_if_exists "/opt/p-box/data/wireguard"
backup_if_exists "/opt/p-box/data/wireguard.json"
backup_if_exists "/opt/p-box/data/inbound/server.db"
backup_if_exists "/etc/wireguard"

for f in /usr/local/sbin/pbox-*.py /etc/systemd/system/p-box.service /etc/systemd/system/pbox-*.service /etc/systemd/system/pbox-*.timer /etc/sysctl.d/99-*.conf; do
  [[ -e "$f" || -L "$f" ]] && backup_if_exists "$f"
done

# 备份当前生效的前端目录
ACTIVE_FRONTEND=""
if [[ -f /etc/nginx/sites-enabled/p-box ]]; then
  ACTIVE_FRONTEND="$(awk '$1 == "root" {gsub(/;/, "", $2); print $2; exit}' /etc/nginx/sites-enabled/p-box || true)"
fi
if [[ -n "$ACTIVE_FRONTEND" && -d "$ACTIVE_FRONTEND" && "$ACTIVE_FRONTEND" != "/opt/p-box" ]]; then
  backup_if_exists "$ACTIVE_FRONTEND"
elif [[ -d /opt/p-box/frontend-20261204 ]]; then
  backup_if_exists "/opt/p-box/frontend-20261204"
fi

# 记录 sing-box 与 mihomo 核心原先是否为原生 ELF 还是 wrapper shim
CORE_WAS_SHIM=0
if [[ -f /opt/p-box/data/cores/sing-box ]]; then
  if head -c 2 /opt/p-box/data/cores/sing-box 2>/dev/null | grep -q '#!'; then
    CORE_WAS_SHIM=1
    backup_if_exists "/opt/p-box/data/cores/sing-box"
    backup_if_exists "/opt/p-box/data/cores/sing-box-real"
    backup_if_exists "/opt/p-box/data/cores/sing-box.version"
  fi
fi
MIHOMO_WAS_SHIM=0
if [[ -f /opt/p-box/data/cores/mihomo && ! -L /opt/p-box/data/cores/mihomo ]]; then
  if head -c 2 /opt/p-box/data/cores/mihomo 2>/dev/null | grep -q '#!'; then
    MIHOMO_WAS_SHIM=1
    backup_if_exists "/opt/p-box/data/cores/mihomo"
  fi
fi
NGINX_PBOX_ALIAS_PREEXISTED=0
if [[ -e /etc/nginx/sites-available/pbox || -L /etc/nginx/sites-available/pbox ]]; then
  NGINX_PBOX_ALIAS_PREEXISTED=1
fi
cat > "${BACKUP_DIR}/meta.env" <<EOF
CORE_WAS_SHIM=${CORE_WAS_SHIM}
MIHOMO_WAS_SHIM=${MIHOMO_WAS_SHIM}
NGINX_PBOX_ALIAS_PREEXISTED=${NGINX_PBOX_ALIAS_PREEXISTED}
EOF

cat > "${BACKUP_DIR}/RESTORE.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[ERROR] Please run RESTORE.sh as root." >&2
  exit 1
fi

SNAP_DIR="$(cd "$(dirname "$0")" && pwd)"
KEEP_DB=0
[[ "${1:-}" == "--keep-db" ]] && KEEP_DB=1

echo "[INFO] Stopping P-Box services for rollback..."
systemctl stop p-box.service pbox-core-gateway.service pbox-version-mock.service pbox-guard.timer pbox-core-update.timer 2>/dev/null || true

# Restore sing-box and mihomo binaries if they were previously raw ELF binaries before shim conversion
if [[ -f "${SNAP_DIR}/meta.env" ]]; then
  # shellcheck disable=SC1091
  source "${SNAP_DIR}/meta.env"
  if [[ "${CORE_WAS_SHIM:-0}" -eq 0 && -f /opt/p-box/data/cores/sing-box-real ]]; then
    REAL_BIN="$(cat /opt/p-box/data/cores/sing-box-real)"
    if [[ -n "$REAL_BIN" && -f "/opt/p-box/data/cores/${REAL_BIN}" ]]; then
      cp -f "/opt/p-box/data/cores/${REAL_BIN}" /opt/p-box/data/cores/sing-box
      chmod 755 /opt/p-box/data/cores/sing-box
      rm -f /opt/p-box/data/cores/sing-box-real /opt/p-box/data/cores/sing-box.version
    fi
  fi
  if [[ "${MIHOMO_WAS_SHIM:-0}" -eq 0 ]]; then
    if [[ -f /opt/p-box/data/cores/mihomo-real ]] && head -c 4 /opt/p-box/data/cores/mihomo-real 2>/dev/null | grep -q $'\x7fELF'; then
      chmod 755 /opt/p-box/data/cores/mihomo-real
      chown root:root /opt/p-box/data/cores/mihomo-real
      mv -f /opt/p-box/data/cores/mihomo-real /opt/p-box/data/cores/mihomo
    fi
  elif [[ -f /opt/p-box/data/cores/mihomo ]] && head -c 4 /opt/p-box/data/cores/mihomo 2>/dev/null | grep -q $'\x7fELF'; then
    chmod 755 /opt/p-box/data/cores/mihomo
    chown root:root /opt/p-box/data/cores/mihomo
    mv -f /opt/p-box/data/cores/mihomo /opt/p-box/data/cores/mihomo-real
  fi
  if [[ "${NGINX_PBOX_ALIAS_PREEXISTED:-1}" -eq 0 && -L /etc/nginx/sites-available/pbox ]]; then
    rm -f /etc/nginx/sites-available/pbox
  fi
fi

if [[ -d "${SNAP_DIR}/files" ]]; then
  cp -a "${SNAP_DIR}/files/." /
fi
rm -f /opt/p-box/data/cores/sing-box-checker-*

if [[ "$KEEP_DB" -eq 0 && -f "${SNAP_DIR}/p-box.db" ]]; then
  rm -f /opt/p-box/data/db/p-box.db-wal /opt/p-box/data/db/p-box.db-shm
  cp -f "${SNAP_DIR}/p-box.db" /opt/p-box/data/db/p-box.db
  chmod 644 /opt/p-box/data/db/p-box.db
fi

sysctl --system >/dev/null 2>&1 || true
systemctl daemon-reload
nginx -t && systemctl reload nginx || systemctl restart nginx
systemctl restart pbox-version-mock.service 2>/dev/null || true
systemctl restart pbox-core-gateway.service 2>/dev/null || true
systemctl restart p-box.service
echo "[OK] Rollback completed from ${SNAP_DIR}"
EOF
chmod 755 "${BACKUP_DIR}/RESTORE.sh"
log_ok "回滚快照与一键恢复脚本已就绪: ${BACKUP_DIR}/RESTORE.sh"

# ==============================================================================
# Step 4: 下载、SHA256 校验与原子替换安装 (Download, Verify & Atomic Install)
# ==============================================================================
log_step "[4/7] 下载并校验 v${TARGET_VERSION} 发行包"

ROOT_AVAIL_KB="$(df -Pk /opt/p-box | awk 'NR==2 {print $4}')"
SHM_AVAIL_KB="$(df -Pk /dev/shm 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
if (( ROOT_AVAIL_KB < 280000 )) && (( SHM_AVAIL_KB >= 220000 )); then
  STAGE_DIR="$(mktemp -d /dev/shm/pbox-sync-stage.XXXXXX)"
else
  STAGE_DIR="$(mktemp -d /tmp/pbox-sync-stage.XXXXXX)"
fi

download_with_fallback "${STAGE_DIR}/SHA256SUMS" "SHA256SUMS" "" 30
download_with_fallback "${STAGE_DIR}/${TARBALL_NAME}" "${TARBALL_NAME}" "" 600

EXPECTED_HASH="$(awk -v f="$TARBALL_NAME" '$2 == f || $2 == "*"f {print $1; exit}' "${STAGE_DIR}/SHA256SUMS")"
ACTUAL_HASH="$(sha256sum "${STAGE_DIR}/${TARBALL_NAME}" | awk '{print $1}')"
if [[ -z "$EXPECTED_HASH" || "$EXPECTED_HASH" != "$ACTUAL_HASH" ]]; then
  log_err "安装包 SHA256 校验不匹配! 期望: ${EXPECTED_HASH:-<empty>} 实际: ${ACTUAL_HASH}"
  log_err "已安全中止升级，现有系统未受任何影响。"
  exit 1
fi
log_ok "SHA256 完整性校验通过 (${ACTUAL_HASH})"

EXTRACT_DIR="${STAGE_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "${STAGE_DIR}/${TARBALL_NAME}" -C "$EXTRACT_DIR"
rm -f "${STAGE_DIR}/${TARBALL_NAME}"

if [[ ! -x "${EXTRACT_DIR}/opt/p-box/p-box" || ! -f "${EXTRACT_DIR}/opt/p-box/frontend-20261204/index.html" ]]; then
  log_err "解压后的安装包结构不完整，已安全中止。"
  exit 1
fi

log_info "暂停 p-box 主进程以执行无竞争原子更新..."
systemctl stop p-box.service 2>/dev/null || true

# 1) 主程序、辅助工具与固定核心包
install_atomic "${EXTRACT_DIR}/opt/p-box/p-box" "/opt/p-box/p-box" 755
install_atomic "${EXTRACT_DIR}/opt/p-box/start.sh" "/opt/p-box/start.sh" 755
printf '%s\n' "$TARGET_VERSION" > /opt/p-box/VERSION
chmod 644 /opt/p-box/VERSION
install_atomic "${EXTRACT_DIR}/opt/p-box/scripts/cleanup-firewall.sh" "/opt/p-box/scripts/cleanup-firewall.sh" 755
if [[ -f "${EXTRACT_DIR}/opt/p-box/data/cores/sing-box" ]]; then
  install_atomic "${EXTRACT_DIR}/opt/p-box/data/cores/sing-box" "/opt/p-box/scripts/sing-box-shim.sh" 755
elif [[ -f "${EXTRACT_DIR}/opt/p-box/scripts/sing-box-shim.sh" ]]; then
  install_atomic "${EXTRACT_DIR}/opt/p-box/scripts/sing-box-shim.sh" "/opt/p-box/scripts/sing-box-shim.sh" 755
fi
if [[ -f "${EXTRACT_DIR}/opt/p-box/data/cores/mihomo" ]] && head -c 2 "${EXTRACT_DIR}/opt/p-box/data/cores/mihomo" 2>/dev/null | grep -q '#!'; then
  install_atomic "${EXTRACT_DIR}/opt/p-box/data/cores/mihomo" "/opt/p-box/scripts/mihomo-shim.sh" 755
elif [[ -f "${EXTRACT_DIR}/opt/p-box/scripts/mihomo-shim.sh" ]]; then
  install_atomic "${EXTRACT_DIR}/opt/p-box/scripts/mihomo-shim.sh" "/opt/p-box/scripts/mihomo-shim.sh" 755
fi

if [[ -d "${EXTRACT_DIR}/opt/p-box/bin" ]]; then
  for b in "${EXTRACT_DIR}/opt/p-box/bin/"*; do
    [[ -f "$b" ]] && install_atomic "$b" "/opt/p-box/bin/$(basename "$b")" 755
  done
fi

if [[ -d "${EXTRACT_DIR}/opt/p-box/core-downloads" ]]; then
  mkdir -p /opt/p-box/core-downloads
  for c in "${EXTRACT_DIR}/opt/p-box/core-downloads/"*; do
    [[ -f "$c" ]] && install_atomic "$c" "/opt/p-box/core-downloads/$(basename "$c")" 644
  done
fi

# 2) 前端静态资源原子切换
FRONTEND_TMP="/opt/p-box/.frontend-20261204.new.$$"
rm -rf "$FRONTEND_TMP"
cp -a "${EXTRACT_DIR}/opt/p-box/frontend-20261204" "$FRONTEND_TMP"
chown -R root:root "$FRONTEND_TMP"
find "$FRONTEND_TMP" -type d -exec chmod 755 {} +
find "$FRONTEND_TMP" -type f -exec chmod 644 {} +
if [[ -d /opt/p-box/frontend-20261204 ]]; then
  mv /opt/p-box/frontend-20261204 "/opt/p-box/.frontend-20261204.old.$$"
  mv "$FRONTEND_TMP" /opt/p-box/frontend-20261204
  rm -rf "/opt/p-box/.frontend-20261204.old.$$"
else
  mv "$FRONTEND_TMP" /opt/p-box/frontend-20261204
fi
if [[ -d /opt/p-box/public/panel-20261204-nav ]]; then
  PUBLIC_TMP="/opt/p-box/.public.new.$$"
  rm -rf "$PUBLIC_TMP"
  cp -a /opt/p-box/frontend-20261204 "$PUBLIC_TMP"
  mv /opt/p-box/public "/opt/p-box/.public.old.$$"
  mv "$PUBLIC_TMP" /opt/p-box/public
  rm -rf "/opt/p-box/.public.old.$$"
fi

# 3) Python sidecars 与 CLI 升级工具
for py in "${EXTRACT_DIR}/usr/local/sbin/"*.py; do
  [[ -f "$py" ]] && install_atomic "$py" "/usr/local/sbin/$(basename "$py")" 755
done
install_atomic "${EXTRACT_DIR}/usr/local/bin/pbox-sync-update" "/usr/local/bin/pbox-sync-update" 755

# 4) Systemd 服务、Nginx 与系统基线配置 (保留用户已有 pbox-guard.conf / pbox-core-update.conf)
for unit in "${EXTRACT_DIR}/etc/systemd/system/"*; do
  [[ -f "$unit" ]] && install_atomic "$unit" "/etc/systemd/system/$(basename "$unit")" 644
done

if [[ -f "${EXTRACT_DIR}/etc/systemd/system/logrotate.timer.d/pbox-hourly.conf" ]]; then
  install_atomic "${EXTRACT_DIR}/etc/systemd/system/logrotate.timer.d/pbox-hourly.conf" "/etc/systemd/system/logrotate.timer.d/pbox-hourly.conf" 644
fi
if [[ -f "${EXTRACT_DIR}/etc/systemd/journald.conf.d/pbox-size-cap.conf" ]]; then
  install_atomic "${EXTRACT_DIR}/etc/systemd/journald.conf.d/pbox-size-cap.conf" "/etc/systemd/journald.conf.d/pbox-size-cap.conf" 644
fi

install_atomic "${EXTRACT_DIR}/etc/pbox-panel-ingress.nft" "/etc/pbox-panel-ingress.nft" 644
install_atomic "${EXTRACT_DIR}/etc/logrotate.d/pbox-core" "/etc/logrotate.d/pbox-core" 644
if [[ -f "${EXTRACT_DIR}/etc/logrotate.d/nginx" ]]; then
  install_atomic "${EXTRACT_DIR}/etc/logrotate.d/nginx" "/etc/logrotate.d/nginx" 644
fi

if [[ -d "${EXTRACT_DIR}/etc/sysctl.d" ]]; then
  for sc in "${EXTRACT_DIR}/etc/sysctl.d/"*.conf; do
    [[ -f "$sc" ]] && install_atomic "$sc" "/etc/sysctl.d/$(basename "$sc")" 644
  done
  python3 - <<'PY'
import glob, os, tempfile

managed_keys = {
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.core.rmem_default",
    "net.core.wmem_default",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
    "net.ipv4.tcp_mem",
    "net.core.netdev_max_backlog",
}
z_link = "/etc/sysctl.d/99-z-pbox-speed.conf"
if os.path.islink(z_link):
    try:
        os.unlink(z_link)
    except OSError:
        pass
for path in sorted(glob.glob("/etc/sysctl.d/99-*pbox-speed*.conf")):
    if os.path.islink(path) or not os.path.isfile(path):
        continue
    with open(path, "r", encoding="utf-8") as fh:
        lines = fh.readlines()
    kept = []
    changed = False
    for line in lines:
        s = line.strip()
        if s and not s.startswith(("#", ";")) and "=" in s and s.split("=", 1)[0].strip() in managed_keys:
            changed = True
            continue
        kept.append(line)
    if changed:
        fd, tmp = tempfile.mkstemp(dir="/etc/sysctl.d", prefix=".pbox-sysctl-")
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            wf.writelines(kept)
            os.fchmod(wf.fileno(), 0o644)
        os.replace(tmp, path)
PY
  if ! sysctl --system >/dev/null 2>&1; then
    log_warn "sysctl --system 返回非零状态，请复核 /etc/sysctl.d/ 配置项"
  fi
fi
if [[ -f "${EXTRACT_DIR}/etc/security/limits.d/99-pbox.conf" ]]; then
  install_atomic "${EXTRACT_DIR}/etc/security/limits.d/99-pbox.conf" "/etc/security/limits.d/99-pbox.conf" 644
fi

if [[ ! -f /etc/pbox-core-update.conf ]]; then
  install_atomic "${EXTRACT_DIR}/etc/pbox-core-update.conf" "/etc/pbox-core-update.conf" 644
fi
if [[ ! -f /etc/pbox-guard.conf ]]; then
  install_atomic "${EXTRACT_DIR}/etc/pbox-guard.conf" "/etc/pbox-guard.conf" 600
else
  chmod 600 /etc/pbox-guard.conf
fi

install_atomic "${EXTRACT_DIR}/etc/nginx/sites-available/p-box" "/etc/nginx/sites-available/p-box" 644
if [[ -e /etc/nginx/sites-available/p-box && ! -e /etc/nginx/sites-available/pbox && ! -L /etc/nginx/sites-available/pbox ]]; then
  ln -s p-box /etc/nginx/sites-available/pbox
fi
ln -sfn /etc/nginx/sites-available/p-box /etc/nginx/sites-enabled/p-box
if [[ -e /etc/nginx/sites-enabled/default ]]; then
  rm -f /etc/nginx/sites-enabled/default
fi

# 5) 确保 sing-box 透明兼容网关 shim 与核心指针就绪
mkdir -p /opt/p-box/data/cores
if [[ -f /opt/p-box/data/cores/sing-box ]]; then
  if ! head -c 2 /opt/p-box/data/cores/sing-box 2>/dev/null | grep -q '#!'; then
    DETECTED_SB_VER="$(/opt/p-box/data/cores/sing-box version 2>/dev/null | awk '/sing-box version/ {print $3; exit}' || true)"
    DETECTED_SB_VER="${DETECTED_SB_VER:-1.12.19}"
    mv -f /opt/p-box/data/cores/sing-box "/opt/p-box/data/cores/sing-box-${DETECTED_SB_VER}"
    chmod 755 "/opt/p-box/data/cores/sing-box-${DETECTED_SB_VER}"
    printf 'sing-box-%s\n' "$DETECTED_SB_VER" > /opt/p-box/data/cores/sing-box-real
    printf '%s\n' "$DETECTED_SB_VER" > /opt/p-box/data/cores/sing-box.version
    log_ok "已将原生 sing-box (${DETECTED_SB_VER}) 迁移至兼容网关透明 shim 架构"
  fi
else
  if [[ -f /opt/p-box/core-downloads/sing-box-pbox-1.12.19-linux-amd64.gz ]]; then
    gzip -dc /opt/p-box/core-downloads/sing-box-pbox-1.12.19-linux-amd64.gz > /opt/p-box/data/cores/sing-box-1.12.19
    chmod 755 /opt/p-box/data/cores/sing-box-1.12.19
    printf 'sing-box-1.12.19\n' > /opt/p-box/data/cores/sing-box-real
    printf '1.12.19\n' > /opt/p-box/data/cores/sing-box.version
  fi
fi
if [[ -f "${EXTRACT_DIR}/opt/p-box/data/cores/sing-box" ]]; then
  install_atomic "${EXTRACT_DIR}/opt/p-box/data/cores/sing-box" "/opt/p-box/data/cores/sing-box" 755
elif [[ -f "${EXTRACT_DIR}/opt/p-box/scripts/sing-box-shim.sh" ]]; then
  install_atomic "${EXTRACT_DIR}/opt/p-box/scripts/sing-box-shim.sh" "/opt/p-box/data/cores/sing-box" 755
elif [[ -f "/opt/p-box/scripts/sing-box-shim.sh" ]]; then
  install_atomic "/opt/p-box/scripts/sing-box-shim.sh" "/opt/p-box/data/cores/sing-box" 755
fi
rm -f /opt/p-box/data/cores/sing-box-checker-*

# 保护并保留现网已有的 Mihomo ELF 核心 (例如 v1.19.36)，原子迁移至 mihomo-real 后再部署 0755 shim
if [[ -f /opt/p-box/data/cores/mihomo && ! -L /opt/p-box/data/cores/mihomo ]]; then
  if head -c 4 /opt/p-box/data/cores/mihomo 2>/dev/null | grep -q $'\x7fELF'; then
    chmod 755 /opt/p-box/data/cores/mihomo
    chown root:root /opt/p-box/data/cores/mihomo
    mv -f /opt/p-box/data/cores/mihomo /opt/p-box/data/cores/mihomo-real
    log_ok "已保留现有 Mihomo ELF 核心至 /opt/p-box/data/cores/mihomo-real"
  fi
fi
if [[ ! -f /opt/p-box/data/cores/mihomo-real ]] || ! head -c 4 /opt/p-box/data/cores/mihomo-real 2>/dev/null | grep -q $'\x7fELF'; then
  if [[ -f "${EXTRACT_DIR}/opt/p-box/data/cores/mihomo-real" ]]; then
    install_atomic "${EXTRACT_DIR}/opt/p-box/data/cores/mihomo-real" "/opt/p-box/data/cores/mihomo-real" 755
  else
    MH_GZ="$(ls -1 /opt/p-box/core-downloads/mihomo-*.gz 2>/dev/null | tail -n 1 || true)"
    if [[ -n "$MH_GZ" && -f "$MH_GZ" ]]; then
      MH_TMP="/opt/p-box/data/cores/.mihomo-real.tmp.$$"
      gzip -dc "$MH_GZ" > "$MH_TMP"
      chmod 755 "$MH_TMP"
      chown root:root "$MH_TMP"
      mv -f "$MH_TMP" /opt/p-box/data/cores/mihomo-real
    fi
  fi
fi
if [[ -f "${EXTRACT_DIR}/opt/p-box/data/cores/mihomo" ]] && head -c 2 "${EXTRACT_DIR}/opt/p-box/data/cores/mihomo" 2>/dev/null | grep -q '#!'; then
  install_atomic "${EXTRACT_DIR}/opt/p-box/data/cores/mihomo" "/opt/p-box/data/cores/mihomo" 755
elif [[ -f "/opt/p-box/scripts/mihomo-shim.sh" ]]; then
  install_atomic "/opt/p-box/scripts/mihomo-shim.sh" "/opt/p-box/data/cores/mihomo" 755
else
  MH_SHIM_TMP="/opt/p-box/data/cores/.mihomo-shim.tmp.$$"
  cat > "$MH_SHIM_TMP" <<'SHIMEOF'
#!/bin/bash
set -eu
BASE="$(cd "$(dirname "$0")" && pwd)"
if [ "$#" -eq 1 ] && [ "$1" = "version" ]; then
  exec "$BASE/mihomo-real" -v
else
  exec "$BASE/mihomo-real" "$@"
fi
SHIMEOF
  chmod 755 "$MH_SHIM_TMP"
  chown root:root "$MH_SHIM_TMP"
  mv -f "$MH_SHIM_TMP" /opt/p-box/data/cores/mihomo
fi

log_ok "v${TARGET_VERSION} 核心组件、前端与守护服务已全部原子安装到位"

# ==============================================================================
# Step 5: 退役 Docker/VM/VPN 后台服务与无损配置迁移 (Retire Legacy Services & Safe Migrations)
# ==============================================================================
log_step "[5/7] 退役 Docker/虚拟机/VPN 后台服务并执行无损配置迁移"

# 5A) 停止并禁用 Docker、宿主机虚拟化 (libvirt/KVM，保留客户机工具 qemu-guest-agent / open-vm-tools!) 及旧 IKEv2/L2TP 服务 (保留用户 WireGuard 配置!)
for unit in docker.service docker.socket containerd.service \
            libvirtd.service libvirtd.socket libvirtd-ro.socket libvirtd-admin.socket \
            libvirtd-tcp.socket libvirtd-tls.socket libvirt-guests.service \
            virtlogd.service virtlogd.socket virtlockd.service virtlockd.socket \
            xl2tpd.service strongswan-starter.service strongswan.service ipsec.service charon.service; do
  systemctl stop "$unit" >/dev/null 2>&1 || true
  systemctl disable "$unit" >/dev/null 2>&1 || true
done

# 5B) 移除残留的 docker0 / virbr0 虚拟网桥并清理旧 IKEv2/L2TP/Docker 防火墙规则链
for br_if in docker0 virbr0 virbr0-nic; do
  if ip link show "$br_if" >/dev/null 2>&1; then
    ip link set "$br_if" down >/dev/null 2>&1 || true
    ip link delete "$br_if" >/dev/null 2>&1 || true
  fi
done

for chain in IKEV2_PROXY L2TP_PROXY; do
  iptables -t mangle -D PREROUTING -j "$chain" 2>/dev/null || true
  iptables -t nat -D PREROUTING -j "$chain" 2>/dev/null || true
  iptables -t nat -D POSTROUTING -j "$chain" 2>/dev/null || true
  iptables -D FORWARD -j "$chain" 2>/dev/null || true
  for tbl in mangle nat filter; do
    iptables -t "$tbl" -F "$chain" 2>/dev/null || true
    iptables -t "$tbl" -X "$chain" 2>/dev/null || true
  done
done

if command -v nft >/dev/null 2>&1; then
  for tbl in "inet docker" "ip docker"; do
    nft flush table $tbl 2>/dev/null || true
    nft delete table $tbl 2>/dev/null || true
  done
fi

# 5C) 关闭 P-Box 数据目录中的旧 IKEv2 / L2TP 自启配置 (保护用户已有 WireGuard 设置不变)
VPN_RETIRE_NOTE="$(python3 - <<'PY'
import json, os

retired_items = []

def disable_vpn_json(path, label):
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return
    if not isinstance(data, dict):
        return
    changed = False
    for key in ("enabled", "auto_start", "autoStart"):
        if key in data and data[key] is not False:
            data[key] = False
            changed = True
    cfg = data.get("config")
    if isinstance(cfg, dict):
        for key in ("enabled", "auto_start", "autoStart"):
            if key in cfg and cfg[key] is not False:
                cfg[key] = False
                changed = True
    servers = data.get("servers")
    if isinstance(servers, list):
        for srv in servers:
            if isinstance(srv, dict):
                for key in ("enabled", "auto_start", "autoStart"):
                    if key in srv and srv[key] is not False:
                        srv[key] = False
                        changed = True
    if changed:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
        retired_items.append(label)

disable_vpn_json("/opt/p-box/data/ikev2/ikev2.json", "ikev2.json")
disable_vpn_json("/opt/p-box/data/l2tp/l2tp.json", "l2tp.json")

print(", ".join(retired_items) if retired_items else "clean")
PY
)"

# 5D) 若检测到已安装的冗余 Docker / 宿主机 QEMU-libvirt / IKEv2-L2TP 软件包，在无 apt 锁冲突时自动卸载回收空间 (绝不卸载客户机工具与基础网络组件)
RETIRED_CANDIDATES=(
  docker-ce docker-ce-cli docker-buildx-plugin docker-compose-plugin docker-ce-rootless-extras
  docker.io docker-cli docker-compose containerd.io containerd runc
  qemu-system qemu-system-x86 qemu-system-common qemu-system-data qemu-system-gui qemu-kvm qemu-block-extra qemu-utils
  libvirt-daemon libvirt-daemon-system libvirt-daemon-system-systemd libvirt-daemon-driver-qemu libvirt-clients virtinst
  strongswan strongswan-starter strongswan-charon strongswan-libcharon libcharon-extra-plugins charon-systemd
  xl2tpd
)
INSTALLED_RETIRED=()
if command -v dpkg-query >/dev/null 2>&1; then
  while IFS= read -r pkg_name; do
    [[ -n "$pkg_name" ]] && INSTALLED_RETIRED+=("$pkg_name")
  done < <(
    dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\n' "${RETIRED_CANDIDATES[@]}" 2>/dev/null \
      | awk -F'\t' '$1 ~ /^ii/ {split($2, a, ":"); print a[1]}' | sort -u
  )
fi

if (( ${#INSTALLED_RETIRED[@]} > 0 )); then
  APT_LOCKED=0
  if command -v fuser >/dev/null 2>&1; then
    if fuser /var/lib/dpkg/lock /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock >/dev/null 2>&1; then
      APT_LOCKED=1
    fi
  fi
  if [[ "$APT_LOCKED" -eq 0 ]]; then
    log_info "检测到已退役的冗余软件包 (${INSTALLED_RETIRED[*]})，正在自动卸载以回收根分区空间..."
    apt-mark manual iproute2 nftables iptables nginx nginx-common python3 curl openssl ca-certificates \
                    logrotate systemd systemd-timesyncd procps gzip tar coreutils \
                    qemu-guest-agent open-vm-tools >/dev/null 2>&1 || true
    if DEBIAN_FRONTEND=noninteractive apt-get -y -o DPkg::Lock::Timeout=5 \
         -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
         purge "${INSTALLED_RETIRED[@]}" >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get -y -o DPkg::Lock::Timeout=5 autoremove --purge >/dev/null 2>&1 || true
      apt-get clean >/dev/null 2>&1 || true
      log_ok "已卸载冗余 Docker/VM/VPN 软件包并回收磁盘空间"
    else
      log_warn "冗余软件包卸载未完成 (服务与自启已全部停用，不影响主流程)"
    fi
  else
    log_warn "检测到系统 apt/dpkg 锁正被占用，跳过软件包卸载 (相关后台服务与自启已全部停用)"
  fi
fi
log_ok "Docker / 虚拟机 / VPN 后台服务与自启配置已退役对齐 (VPN 数据状态: ${VPN_RETIRE_NOTE})"

MIGRATION_SUMMARY="$(python3 - <<'PY'
import datetime, json, re, sqlite3

db_path = "/opt/p-box/data/db/p-box.db"
conn = sqlite3.connect(db_path, timeout=20)
cur = conn.cursor()

tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}
changes = []

core_type = "singbox"
if "proxy_profile" in tables:
    row = cur.execute("SELECT core_type FROM proxy_profile WHERE id = 1").fetchone()
    if row and row[0]:
        core_type = row[0].strip().lower()

# 1. 清理 singbox_ruleset_settings 中失效的 ghfast.top
if "singbox_ruleset_settings" in tables:
    row = cur.execute("SELECT proxy_url, custom_proxy_url FROM singbox_ruleset_settings WHERE id = 1").fetchone()
    if row:
        p_url, c_url = (row[0] or ""), (row[1] or "")
        new_p = "" if "ghfast.top" in p_url else p_url
        new_c = "" if "ghfast.top" in c_url else c_url
        if (new_p, new_c) != (p_url, c_url):
            cur.execute("UPDATE singbox_ruleset_settings SET proxy_url = ?, custom_proxy_url = ? WHERE id = 1", (new_p, new_c))
            changes.append("cleared ghfast.top in singbox_ruleset_settings")

# 2. 清理 ruleset_config 中失效的 ghfast.top，统一交由侧车/pbox-auto-update 管理以避免 Go 旧版协程请求死链
if "ruleset_config" in tables:
    row = cur.execute("SELECT auto_update, github_proxy, github_proxies FROM ruleset_config WHERE id = 1").fetchone()
    if row:
        auto_up, gh_proxy, gh_proxies = row[0], (row[1] or ""), (row[2] or "")
        new_auto = 0
        new_gh = "" if "ghfast.top" in gh_proxy else gh_proxy
        new_list = gh_proxies
        if "ghfast.top" in gh_proxies:
            try:
                parsed = json.loads(gh_proxies)
                if isinstance(parsed, list):
                    new_list = json.dumps([x for x in parsed if "ghfast.top" not in str(x)], ensure_ascii=False)
                else:
                    new_list = "null"
            except Exception:
                new_list = "null"
        if (new_auto, new_gh, new_list) != (auto_up, gh_proxy, gh_proxies):
            cur.execute(
                "UPDATE ruleset_config SET auto_update = ?, github_proxy = ?, github_proxies = ? WHERE id = 1",
                (new_auto, new_gh, new_list),
            )
            changes.append("sanitized ruleset_config")

# 3. 完整保留用户在面板配置的 settings.update_settings (autoUpdate / updateProxy / customProxy)
if "settings" in tables:
    row = cur.execute("SELECT value FROM settings WHERE key = 'update_settings'").fetchone()
    if row and row[0]:
        try:
            obj = json.loads(row[0])
        except Exception:
            obj = None
        if isinstance(obj, dict):
            changed = False
            if not obj.get("updateProxy"):
                obj["updateProxy"] = "direct"
                changed = True
            if "ghfast.top" in str(obj.get("customProxy", "")):
                obj["customProxy"] = ""
                if obj.get("updateProxy") == "custom":
                    obj["updateProxy"] = "direct"
                changed = True
            if changed:
                cur.execute("UPDATE settings SET value = ? WHERE key = 'update_settings'", (json.dumps(obj, ensure_ascii=False),))
                changes.append("normalized settings.update_settings")

if "update_settings" in tables:
    cols = {r[1] for r in cur.execute("PRAGMA table_info(update_settings)")}
    if "proxy_url" in cols:
        cur.execute("UPDATE update_settings SET proxy_url = '' WHERE proxy_url LIKE '%ghfast.top%'")

# 4. 将 mihomo_my_rulesets 中损坏的 testingcf.jsdelivr.net 替换为 fastly.jsdelivr.net
if "mihomo_my_rulesets" in tables:
    cur.execute(
        "UPDATE mihomo_my_rulesets SET url = REPLACE(url, 'testingcf.jsdelivr.net', 'fastly.jsdelivr.net') "
        "WHERE url LIKE '%testingcf.jsdelivr.net%'"
    )
    if cur.rowcount > 0:
        changes.append(f"fixed {cur.rowcount} testingcf.jsdelivr.net URLs in mihomo_my_rulesets")
    cur.execute(
        "UPDATE mihomo_my_rulesets SET url = REPLACE(url, 'https://ghfast.top/', '') "
        "WHERE url LIKE 'https://ghfast.top/%'"
    )

# 5. 仅当用户没有任何 Cloudflare 节点/账号时，自动关闭空转的 SmartWorker
if "smart_worker_config" in tables:
    cf_count = 0
    if "cloudflare_accounts" in tables:
        cf_count += cur.execute("SELECT COUNT(*) FROM cloudflare_accounts WHERE TRIM(COALESCE(api_token, '')) != ''").fetchone()[0]
    if "cloudflare_config" in tables:
        cf_count += cur.execute("SELECT COUNT(*) FROM cloudflare_config WHERE TRIM(COALESCE(api_token, '')) != ''").fetchone()[0]
    if "cf_node_health" in tables:
        cf_count += cur.execute("SELECT COUNT(*) FROM cf_node_health").fetchone()[0]
    if "ech_deployments" in tables:
        cf_count += cur.execute("SELECT COUNT(*) FROM ech_deployments").fetchone()[0]
    if cf_count == 0:
        sw = cur.execute("SELECT enabled FROM smart_worker_config WHERE id = 1").fetchone()
        if sw and sw[0]:
            cur.execute("UPDATE smart_worker_config SET enabled = 0 WHERE id = 1")
            changes.append("disabled idle SmartWorker (0 CF nodes)")

# 6. 安全幂等迁移 config_template.json 及 Mihomo proxy*.yaml / config.yaml 中的 testingcf.jsdelivr.net -> fastly.jsdelivr.net (完整保留自定义 URL 与用户设置)
import glob, os, tempfile
cdn_targets = ["/opt/p-box/data/config_template.json"]
for pat in ("/opt/p-box/data/mihomo/proxy*.yaml", "/opt/p-box/data/configs/*.yaml"):
    cdn_targets.extend(sorted(glob.glob(pat)))
seen_cdn = set()
cdn_files_updated = 0
for cpath in cdn_targets:
    if cpath in seen_cdn or not os.path.isfile(cpath) or os.path.islink(cpath):
        continue
    seen_cdn.add(cpath)
    try:
        st_mode = os.stat(cpath).st_mode & 0o777
        with open(cpath, "r", encoding="utf-8") as fh:
            raw_txt = fh.read()
        if "testingcf.jsdelivr.net" not in raw_txt:
            continue
        new_txt = raw_txt.replace("testingcf.jsdelivr.net", "fastly.jsdelivr.net")
        if cpath.endswith(".json"):
            json.loads(new_txt)
        fd, tmp_c = tempfile.mkstemp(dir=os.path.dirname(cpath), prefix=".pbox-cdn-")
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            wf.write(new_txt)
            os.fchmod(wf.fileno(), st_mode or 0o644)
        os.replace(tmp_c, cpath)
        cdn_files_updated += 1
    except Exception:
        pass
if cdn_files_updated > 0:
    changes.append(f"migrated testingcf->fastly in {cdn_files_updated} template/yaml files")

# 7. 幂等清理 node_health / delay_cache 中残留的 ENOSPC / Permission denied / 孤儿节点记录，以及超过 1 小时的 pending 切换日志
def _is_pending_switch_stale(raw_ts, cutoff_utc):
    s = str(raw_ts or "").strip()
    if not s:
        return True
    norm = s.replace(" ", "T", 1)
    if norm.endswith(("Z", "z")):
        norm = norm[:-1] + "+00:00"
    norm = re.sub(r"(\.\d{6})\d+", r"\1", norm)
    try:
        dt = datetime.datetime.fromisoformat(norm)
        dt = dt.replace(tzinfo=datetime.timezone.utc) if dt.tzinfo is None else dt.astimezone(datetime.timezone.utc)
        return dt <= cutoff_utc
    except ValueError:
        return False

has_node_tables = ("manual_nodes" in tables) or ("subscription_nodes" in tables)
valid_ids, valid_names, name_to_ids = set(), set(), {}
for tbl in ("manual_nodes", "subscription_nodes"):
    if tbl not in tables:
        continue
    tcols = {r[1] for r in cur.execute(f"PRAGMA table_info({tbl})")}
    scols = [c for c in ("id", "name", "protocol_node_name") if c in tcols]
    if not scols:
        continue
    for row in cur.execute(f"SELECT {', '.join(scols)} FROM {tbl}").fetchall():
        rec = dict(zip(scols, row))
        nid = str(rec.get("id") or "").strip()
        nname = str(rec.get("name") or "").strip()
        pname = str(rec.get("protocol_node_name") or "").strip()
        if nid:
            valid_ids.add(nid)
        for nm in (nname, pname):
            if nm:
                valid_names.add(nm)
                if nid:
                    name_to_ids.setdefault(nm, set()).add(nid)
valid_all = valid_ids | valid_names
tainted_keys = set()

if "node_health" in tables:
    nh_cols = {r[1] for r in cur.execute("PRAGMA table_info(node_health)")}
    nh_key = "node_name" if "node_name" in nh_cols else ("node_id" if "node_id" in nh_cols else "")
    if nh_key:
        sel = f"SELECT {nh_key}, COALESCE(error_msg, '') FROM node_health" if "error_msg" in nh_cols else f"SELECT {nh_key}, '' FROM node_health"
        nh_del = []
        for k_val, err_val in cur.execute(sel).fetchall():
            k_str = str(k_val or "")
            err_low = str(err_val or "").lower()
            stale_err = ("no space left on device" in err_low or "permission denied" in err_low or "/run/.pbox-singbox-config" in err_low)
            orphan = has_node_tables and (k_str not in valid_all)
            if stale_err:
                tainted_keys.add(k_str)
                tainted_keys.update(name_to_ids.get(k_str, ()))
            if stale_err or orphan:
                nh_del.append((k_val,))
        if nh_del:
            cur.executemany(f"DELETE FROM node_health WHERE {nh_key} = ?", nh_del)
            changes.append(f"purged {len(nh_del)} stale/orphan node_health rows")

if "delay_cache" in tables:
    dc_cols = {r[1] for r in cur.execute("PRAGMA table_info(delay_cache)")}
    dc_key = "node_id" if "node_id" in dc_cols else ("node_name" if "node_name" in dc_cols else "")
    if dc_key:
        sel = f"SELECT {dc_key}, COALESCE(error_msg, '') FROM delay_cache" if "error_msg" in dc_cols else f"SELECT {dc_key}, '' FROM delay_cache"
        dc_del = []
        for k_val, err_val in cur.execute(sel).fetchall():
            k_str = str(k_val or "")
            err_low = str(err_val or "").lower()
            stale_err = (k_str in tainted_keys or "no space left on device" in err_low or "permission denied" in err_low or "/run/.pbox-singbox-config" in err_low)
            orphan = has_node_tables and (k_str not in valid_all)
            if stale_err or orphan:
                dc_del.append((k_val,))
        if dc_del:
            cur.executemany(f"DELETE FROM delay_cache WHERE {dc_key} = ?", dc_del)
            changes.append(f"purged {len(dc_del)} stale/orphan delay_cache rows")

if "proxy_mode_switch_log" in tables:
    sw_cols = {r[1] for r in cur.execute("PRAGMA table_info(proxy_mode_switch_log)")}
    if {"id", "status", "requested_at"} <= sw_cols:
        cutoff_utc = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
        sw_del = [
            (rid,)
            for rid, req_at in cur.execute("SELECT id, requested_at FROM proxy_mode_switch_log WHERE status = 'pending'").fetchall()
            if _is_pending_switch_stale(req_at, cutoff_utc)
        ]
        if sw_del:
            cur.executemany("DELETE FROM proxy_mode_switch_log WHERE id = ?", sw_del)
            changes.append(f"cleared {len(sw_del)} stale pending switch logs")

subs_cnt = cur.execute("SELECT COUNT(*) FROM subscriptions").fetchone()[0] if "subscriptions" in tables else 0
mnodes_cnt = cur.execute("SELECT COUNT(*) FROM manual_nodes").fetchone()[0] if "manual_nodes" in tables else 0
snodes_cnt = cur.execute("SELECT COUNT(*) FROM subscription_nodes").fetchone()[0] if "subscription_nodes" in tables else 0

conn.commit()
cur.execute("PRAGMA wal_checkpoint(TRUNCATE)")
conn.close()

summary = ", ".join(changes) if changes else "already clean"
print(f"core={core_type} | preserved subscriptions={subs_cnt}, nodes={mnodes_cnt + snodes_cnt} | migrations: {summary}")
PY
)"
log_ok "数据库无损迁移完成: ${MIGRATION_SUMMARY}"

# 修复未同步的 NTP 时钟源
NTP_SYNCED="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo "no")"
if [[ "$NTP_SYNCED" != "yes" ]] || ! grep -q '^NTP=' /etc/systemd/timesyncd.conf 2>/dev/null; then
  cat > /etc/systemd/timesyncd.conf <<'EOF'
[Time]
NTP=time.apple.com time.cloudflare.com
FallbackNTP=cn.ntp.org.cn ntp.aliyun.com
EOF
  timedatectl set-ntp true >/dev/null 2>&1 || true
  systemctl restart systemd-timesyncd >/dev/null 2>&1 || true
  log_ok "已优化系统 NTP 授时源 (time.apple.com / time.cloudflare.com)"
fi

# ==============================================================================
# Step 6: 写入上游仓库配置与一键同步命令 (Configure Upstream Auto-Check / Re-Sync)
# ==============================================================================
log_step "[6/7] 配置上游版本检测与 pbox-sync-update 命令"

cat > /etc/pbox-upstream.conf <<EOF
# P-BOX community upstream repository configuration
# Run 'pbox-sync-update' anytime to pull newer releases from GitHub
GITHUB_REPO="${GITHUB_REPO}"
GITHUB_BRANCH="${GITHUB_BRANCH}"
CHECK_UPSTREAM=1
EOF
chmod 644 /etc/pbox-upstream.conf
log_ok "已保存上游配置 /etc/pbox-upstream.conf (后续随时可执行 pbox-sync-update 一键跟进新版本)"

# ==============================================================================
# Step 7: 重载守护服务并安全刷新 Sing-Box 本地规则集 (Reload & Refresh Rulesets)
# ==============================================================================
log_step "[7/7] 启动服务并安全刷新 Sing-Box 规则集"

systemctl daemon-reload

if command -v nft >/dev/null 2>&1; then
  systemctl enable --now pbox-panel-ingress.service >/dev/null 2>&1 || systemctl restart pbox-panel-ingress.service >/dev/null 2>&1 || true
fi

systemctl enable --now pbox-nic-tune.service >/dev/null 2>&1 || true
systemctl enable pbox-version-mock.service pbox-core-gateway.service p-box.service pbox-core-update.timer pbox-auto-update.timer pbox-guard.timer logrotate.timer >/dev/null 2>&1 || true
systemctl restart pbox-version-mock.service
systemctl restart pbox-core-gateway.service
systemctl restart p-box.service
systemctl start pbox-core-update.timer pbox-auto-update.timer pbox-guard.timer >/dev/null 2>&1 || true
systemctl restart logrotate.timer >/dev/null 2>&1 || true

if nginx -t >/dev/null 2>&1; then
  systemctl enable --now nginx >/dev/null 2>&1 || true
  systemctl reload nginx
  log_ok "Nginx 配置校验通过并已热重载"
else
  log_err "Nginx 配置校验异常，正在打印诊断信息:"
  nginx -t || true
  exit 1
fi

# 等待 127.0.0.1:8099 与 127.0.0.1:8383 就绪
for _ in $(seq 1 15); do
  if curl -fsS --max-time 2 "http://127.0.0.1:8099/p-box/version.json" >/dev/null 2>&1 && \
     curl -s --max-time 2 -o /dev/null "http://127.0.0.1:8383/api/proxy/status" 2>/dev/null; then
    break
  fi
  sleep 1
done

# 并发刷新用户启用的 Sing-Box .srs 规则集并在 sing-box check 通过后启用 use_local=1
log_info "正在通过 127.0.0.1:8099 并发刷新已启用的 Sing-Box .srs 规则集..."
RULESET_RESP="$(curl -sS --max-time 240 -X POST "http://127.0.0.1:8099/api/singbox-config/rulesets/update" || echo '{}')"
log_info "规则集刷新响应: $(echo "$RULESET_RESP" | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin)
    print(d.get("message") or d)
except Exception:
    print("completed")')"

LOCAL_SRS_RESULT="$(python3 - <<'PY'
import json, os, sqlite3, subprocess, tempfile

db_path = "/opt/p-box/data/db/p-box.db"
cfg_path = "/opt/p-box/data/configs/singbox-config.json"
rulesets_dir = "/opt/p-box/data/singbox/rulesets"
singbox_bin = "/opt/p-box/data/cores/sing-box"

conn = sqlite3.connect(db_path, timeout=15)
cur = conn.cursor()
rows = cur.execute("SELECT rule_sets FROM singbox_traffic_split_groups ORDER BY sort_order ASC").fetchall()
core_row = cur.execute("SELECT core_type FROM proxy_profile WHERE id = 1").fetchone()
core_type = (core_row[0] if core_row and core_row[0] else "").lower()

tags = []
seen = set()
for (rs_json,) in rows:
    try:
        items = json.loads(rs_json or "[]")
    except Exception:
        items = []
    if isinstance(items, list):
        for t in items:
            if isinstance(t, str) and (t.startswith("geosite-") or t.startswith("geoip-")) and t not in seen:
                seen.add(t)
                tags.append(t)

def valid_srs(tag):
    p = os.path.join(rulesets_dir, f"{tag}.srs")
    if not os.path.isfile(p) or os.path.getsize(p) < 12:
        return False
    with open(p, "rb") as f:
        return f.read(3) == b"SRS"

missing = [t for t in tags if not valid_srs(t)]
if tags and missing:
    conn.close()
    print(f"KEEP_CURRENT: {len(missing)}/{len(tags)} rulesets missing ({', '.join(missing[:4])})")
    raise SystemExit(0)

cfg_rewritten = False
if os.path.isfile(cfg_path) and os.path.isfile(singbox_bin):
    with open(cfg_path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    rsets = cfg.get("route", {}).get("rule_set", [])
    changed = False
    new_rsets = []
    for item in rsets:
        tag = item.get("tag", "")
        local_p = os.path.join(rulesets_dir, f"{tag}.srs")
        if tag and valid_srs(tag):
            desired = {"tag": tag, "type": "local", "format": "binary", "path": local_p}
            if item != desired:
                changed = True
            new_rsets.append(desired)
        else:
            new_rsets.append(item)
    if changed and "route" in cfg:
        cfg["route"]["rule_set"] = new_rsets
    fd, candidate = tempfile.mkstemp(dir=os.path.dirname(cfg_path), prefix=".sb-verify-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        chk = subprocess.run([singbox_bin, "check", "-D", "/opt/p-box/data", "-c", candidate], capture_output=True, text=True, timeout=45)
        if chk.returncode != 0:
            conn.close()
            err = (chk.stderr or chk.stdout).strip().splitlines()[-1:] or ["check failed"]
            print(f"CHECK_FAILED: {err[0]}")
            raise SystemExit(0)
        if changed:
            os.chmod(candidate, 0o644)
            os.replace(candidate, cfg_path)
            cfg_rewritten = True
    finally:
        if os.path.exists(candidate):
            os.unlink(candidate)

cur.execute("UPDATE singbox_ruleset_settings SET use_local = 1 WHERE id = 1")
conn.commit()
conn.close()
print("RELOAD_NEEDED" if (cfg_rewritten and core_type == "singbox") else f"OK_LOCAL ({len(tags)} verified)")
PY
)"

if [[ "$LOCAL_SRS_RESULT" == "RELOAD_NEEDED" ]]; then
  log_info "已将 singbox-config.json 切换为已验证的本地 .srs 规则集，正在平滑重启 p-box..."
  systemctl restart p-box.service
  log_ok "Sing-Box 本地规则集 (use_local=1) 已验证并生效"
elif [[ "$LOCAL_SRS_RESULT" == OK_LOCAL* ]]; then
  log_ok "Sing-Box 本地规则集校验通过: ${LOCAL_SRS_RESULT}"
else
  log_warn "规则集状态提示: ${LOCAL_SRS_RESULT} (未强行修改现有 singbox-config.json，确保代理不断网)"
fi

FINAL_AVAIL_MB="$(df -Pm /opt/p-box | awk 'NR==2 {print $4}')"

echo -e "\n${GREEN}======================================================================${NC}"
echo -e "${BOLD}${GREEN}  P-BOX v${TARGET_VERSION} 无损同步升级已完成！${NC}"
echo -e "${GREEN}======================================================================${NC}"
echo -e "  当前版本      : ${BOLD}v${TARGET_VERSION}${NC}"
echo -e "  上游仓库      : ${CYAN}${GITHUB_REPO}${NC}"
echo -e "  个人数据状态  : ${GREEN}100% 完整保留 (${MIGRATION_SUMMARY})${NC}"
echo -e "  剩余可用磁盘  : ${CYAN}${FINAL_AVAIL_MB} MB${NC}"
echo -e "  后续一键更新  : ${BOLD}pbox-sync-update${NC}  (检测版本: ${CYAN}pbox-sync-update --check${NC})"
echo -e "  一键回滚命令  : ${YELLOW}bash ${BACKUP_DIR}/RESTORE.sh${NC}"
echo -e "${GREEN}======================================================================${NC}"
