#!/usr/bin/env python3
"""Cgroup-isolated non-destructive P-BOX self-upgrade, reinstall & auto-update engine.

Invoked either:
1. Via `systemd-run --unit=pbox-web-upgrade-<ts>` from `pbox-version-mock.py`
   when the user clicks "立即更新" or "重装" in the Web panel; or
2. Via `pbox-auto-update.timer` / `pbox-auto-update.service` (`--auto-check`)
   when "自动更新" is enabled in the Web panel settings.
"""

import argparse
import datetime
import fcntl
import glob
import gzip
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_REPO = "zhonglouisweiwei/p-box-current"
DEFAULT_BRANCH = "main"
FALLBACK_VERSION = "3.2.9"

MIHOMO_SHIM_BYTES = (
    b"#!/bin/bash\n"
    b"set -eu\n"
    b'BASE="$(cd "$(dirname "$0")" && pwd)"\n'
    b'if [ "$#" -eq 1 ] && [ "$1" = "version" ]; then\n'
    b'  exec "$BASE/mihomo-real" -v\n'
    b"else\n"
    b'  exec "$BASE/mihomo-real" "$@"\n'
    b"fi\n"
)

UPSTREAM_CONF = "/etc/pbox-upstream.conf"
DB_PATH = "/opt/p-box/data/db/p-box.db"
VERSION_FILE = "/opt/p-box/VERSION"
PBOX_BIN = "/opt/p-box/p-box"

LOCK_PATH = "/run/pbox-upgrade.lock"
STATUS_PATH = "/run/pbox-web-upgrade.json"
RUN_LOG_PATH = "/run/pbox-web-upgrade.log"
PERSIST_LOG_PATH = "/var/log/pbox-upgrade.log"
MAX_LOG_BYTES = 131072

SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
PROXY_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._/-]*)?$")

PRESET_PROXY_MAP = {
    "": "",
    "direct": "",
    "ghfast": "https://ghfast.top",
    "gh-proxy": "https://gh-proxy.com",
    "ghddlc": "https://gh.ddlc.top",
    "cfghproxy": "https://cf.ghproxy.cc",
}

UA = "P-BOX-SelfUpdater/3.2"
CST = datetime.timezone(datetime.timedelta(hours=8))
DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
LOCAL_PROXY_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"})
)


def parse_semver(ver):
    m = SEMVER_RE.fullmatch((ver or "").strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def normalize_semver_str(ver):
    t = parse_semver(ver)
    return f"{t[0]}.{t[1]}.{t[2]}" if t else ""


def append_log(msg):
    ts = datetime.datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}\n"
    sys.stdout.write(line)
    sys.stdout.flush()
    for p in (RUN_LOG_PATH, PERSIST_LOG_PATH):
        try:
            parent = os.path.dirname(p)
            if parent:
                os.makedirs(parent, exist_ok=True)
            if os.path.isfile(p) and os.path.getsize(p) > MAX_LOG_BYTES:
                with open(p, "rb") as rf:
                    rf.seek(-MAX_LOG_BYTES // 2, os.SEEK_END)
                    tail = rf.read()
                with open(p, "wb") as wf:
                    wf.write(tail)
            with open(p, "a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:
            pass


def write_status(status, progress, message, version="", error="", speed="", eta=""):
    payload = {
        "status": status,
        "progress": max(0, min(100, int(progress))),
        "message": message,
        "error": error,
        "version": version,
        "speed": speed,
        "eta": eta,
        "pid": os.getpid(),
        "updated_at": time.time(),
    }
    parent = os.path.dirname(STATUS_PATH)
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".pbox-upg-state-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
            os.fchmod(fh.fileno(), 0o644)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, STATUS_PATH)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def load_upstream_conf():
    cfg = {}
    try:
        with open(UPSTREAM_CONF, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    repo = cfg.get("GITHUB_REPO", "").strip() or DEFAULT_REPO
    branch = cfg.get("GITHUB_BRANCH", "").strip() or DEFAULT_BRANCH
    if not SAFE_REPO_RE.fullmatch(repo):
        repo = DEFAULT_REPO
    return repo, branch


def get_installed_version():
    try:
        if os.path.isfile(VERSION_FILE):
            with open(VERSION_FILE, encoding="utf-8") as fh:
                v = normalize_semver_str(fh.read().strip())
                if v:
                    return v
    except OSError:
        pass
    try:
        if os.path.isfile(PBOX_BIN):
            with open(PBOX_BIN, "rb") as fh:
                data = fh.read()
            m = re.search(rb"main\.Version=([0-9]+\.[0-9]+\.[0-9]+)", data)
            if m:
                return m.group(1).decode("ascii")
    except OSError:
        pass
    return FALLBACK_VERSION


def read_db_update_settings():
    defaults = {"autoUpdate": False, "updateProxy": "direct", "customProxy": ""}
    if not os.path.isfile(DB_PATH):
        return defaults
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)
        try:
            row = conn.execute("SELECT value FROM settings WHERE key = 'update_settings'").fetchone()
        finally:
            conn.close()
        if row and row[0]:
            parsed = json.loads(row[0])
            if isinstance(parsed, dict):
                return {
                    "autoUpdate": bool(parsed.get("autoUpdate", False)),
                    "updateProxy": str(parsed.get("updateProxy") or "direct").strip() or "direct",
                    "customProxy": str(parsed.get("customProxy") or "").strip(),
                }
    except Exception:
        pass
    return defaults


def sanitize_proxy_prefix(raw_proxy, custom_proxy=""):
    raw = (raw_proxy or "").strip()
    if raw in PRESET_PROXY_MAP:
        raw = PRESET_PROXY_MAP[raw]
    elif raw == "custom":
        raw = (custom_proxy or "").strip()
    raw = raw.strip().rstrip("/")
    if not raw:
        return ""
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    if not PROXY_URL_RE.fullmatch(raw):
        return ""
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").lower()
    if not host or host in ("localhost", "ip6-localhost") or host.endswith(".local"):
        return ""
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return ""
    except ValueError:
        pass
    return raw


def local_proxy_alive():
    try:
        with socket.create_connection(("127.0.0.1", 7890), timeout=0.6):
            return True
    except OSError:
        return False


def get_openers():
    openers = [("direct", DIRECT_OPENER)]
    if local_proxy_alive():
        openers.append(("local-7890", LOCAL_PROXY_OPENER))
    return openers


def build_candidate_urls(base_urls, proxy_prefix):
    candidates = []
    seen = set()
    if proxy_prefix:
        for u in base_urls:
            if "github.com/" in u or "raw.githubusercontent.com/" in u:
                pu = f"{proxy_prefix}/{u}"
                if pu not in seen:
                    seen.add(pu)
                    candidates.append(("proxy", pu))
    for u in base_urls:
        if u not in seen:
            seen.add(u)
            candidates.append(("direct", u))
    return candidates


def fetch_json_with_fallback(base_urls, proxy_prefix, timeout=8):
    openers = get_openers()
    errors = []
    for channel, url in build_candidate_urls(base_urls, proxy_prefix):
        for opener_name, opener in openers:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
                with opener.open(req, timeout=timeout) as resp:
                    if resp.status != 200:
                        errors.append(f"{url} ({opener_name}): HTTP {resp.status}")
                        continue
                    raw = resp.read(262144)
                data = json.loads(raw.decode("utf-8"))
                if isinstance(data, dict):
                    return data, url, f"{channel}/{opener_name}"
            except Exception as exc:
                errors.append(f"{url} ({opener_name}): {exc}")
    raise RuntimeError("; ".join(errors[:4]) or "无法获取上游版本元数据")


def fetch_text_with_fallback(base_urls, proxy_prefix, timeout=12):
    openers = get_openers()
    errors = []
    for channel, url in build_candidate_urls(base_urls, proxy_prefix):
        for opener_name, opener in openers:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with opener.open(req, timeout=timeout) as resp:
                    if resp.status != 200:
                        errors.append(f"{url} ({opener_name}): HTTP {resp.status}")
                        continue
                    text = resp.read(262144).decode("utf-8", errors="replace")
                if "<html" in text[:512].lower() or "<!doctype" in text[:512].lower():
                    errors.append(f"{url} ({opener_name}): unexpected HTML response")
                    continue
                return text, url
            except Exception as exc:
                errors.append(f"{url} ({opener_name}): {exc}")
    raise RuntimeError("; ".join(errors[:4]) or "无法获取校验文件")


def format_speed(bps):
    if bps <= 0:
        return ""
    if bps >= 1048576:
        return f"{bps / 1048576:.1f} MB/s"
    return f"{bps / 1024:.0f} KB/s"


def format_eta(seconds):
    if seconds is None or seconds < 0 or seconds > 86400:
        return ""
    sec = int(round(seconds))
    if sec < 60:
        return f"{sec}s"
    return f"{sec // 60}m{sec % 60:02d}s"


def download_tarball_with_progress(repo, target_ver, tarball_name, dest_path, proxy_prefix, expected_size=0):
    release_url = f"https://github.com/{repo}/releases/download/v{target_ver}/{tarball_name}"
    candidates = build_candidate_urls([release_url], proxy_prefix)
    openers = get_openers()
    errors = []

    for channel, url in candidates:
        for opener_name, opener in openers:
            append_log(f"尝试下载发行包 ({channel}/{opener_name}): {url}")
            part_path = dest_path + ".part"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with opener.open(req, timeout=45) as resp:
                    if resp.status != 200:
                        errors.append(f"{channel}/{opener_name}: HTTP {resp.status}")
                        continue
                    ctype = (resp.headers.get("Content-Type") or "").lower()
                    if "text/html" in ctype:
                        errors.append(f"{channel}/{opener_name}: returned HTML page instead of archive")
                        continue
                    total = int(resp.headers.get("Content-Length") or expected_size or 0)
                    downloaded = 0
                    t0 = time.monotonic()
                    last_report = 0.0
                    first_chunk = True
                    with open(part_path, "wb") as out_f:
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            if first_chunk:
                                first_chunk = False
                                if len(chunk) >= 2 and chunk[:2] != b"\x1f\x8b":
                                    raise RuntimeError("响应内容不是有效的 gzip 压缩包")
                            out_f.write(chunk)
                            downloaded += len(chunk)
                            now = time.monotonic()
                            if now - last_report >= 0.35:
                                elapsed = max(0.05, now - t0)
                                bps = downloaded / elapsed
                                if total > 0:
                                    ratio = min(1.0, downloaded / total)
                                    pct = 10 + int(ratio * 46)
                                    rem = max(0.0, (total - downloaded) / bps) if bps > 0 else None
                                    msg = (
                                        f"正在下载 v{target_ver} 发行包 "
                                        f"({downloaded / 1048576:.1f} MB / {total / 1048576:.1f} MB)..."
                                    )
                                else:
                                    pct = min(55, 10 + int(downloaded / (2 * 1048576)))
                                    rem = None
                                    msg = f"正在下载 v{target_ver} 发行包 ({downloaded / 1048576:.1f} MB)..."
                                write_status(
                                    "downloading",
                                    pct,
                                    msg,
                                    version=target_ver,
                                    speed=format_speed(bps),
                                    eta=format_eta(rem),
                                )
                                last_report = now
                        out_f.flush()
                        os.fsync(out_f.fileno())
                if downloaded < 1048576:
                    raise RuntimeError(f"下载文件体积异常 ({downloaded} bytes)")
                os.replace(part_path, dest_path)
                append_log(f"发行包下载完成: {downloaded} bytes via {channel}/{opener_name}")
                return
            except Exception as exc:
                errors.append(f"{channel}/{opener_name}: {exc}")
                append_log(f"下载通道失败 ({channel}/{opener_name}): {exc}")
                if os.path.exists(part_path):
                    try:
                        os.unlink(part_path)
                    except OSError:
                        pass
        if channel == "proxy" and proxy_prefix:
            append_log("所选 GitHub 加速代理下载失败，正在自动回退至 GitHub 直连...")

    raise RuntimeError("所有下载通道均失败: " + ("; ".join(errors[:3]) or "网络连接异常"))


def resolve_expected_sha256(repo, branch, target_ver, tarball_name, proxy_prefix, local_dir=""):
    if local_dir:
        sums_file = os.path.join(local_dir, "SHA256SUMS")
        if os.path.isfile(sums_file):
            with open(sums_file, encoding="utf-8") as fh:
                h = parse_sha256sums_for_file(fh.read(), tarball_name)
                if h:
                    return h, 0
        vj_file = os.path.join(local_dir, "version.json")
        if os.path.isfile(vj_file):
            with open(vj_file, encoding="utf-8") as fh:
                vj = json.load(fh)
            h, sz = extract_hash_from_version_json(vj, target_ver, tarball_name)
            if h:
                return h, sz
        raise RuntimeError(f"本地目录 {local_dir} 中未找到 {tarball_name} 的 SHA256 校验值")

    expected_hash = ""
    expected_size = 0

    sums_urls = [f"https://github.com/{repo}/releases/download/v{target_ver}/SHA256SUMS"]
    try:
        sums_text, src_url = fetch_text_with_fallback(sums_urls, proxy_prefix, timeout=12)
        h = parse_sha256sums_for_file(sums_text, tarball_name)
        if h:
            append_log(f"已从 Release SHA256SUMS 获取校验值 ({h[:16]}...) [{src_url}]")
            expected_hash = h
    except Exception as exc:
        append_log(f"读取 Release SHA256SUMS 提示: {exc}")

    vj_urls = [
        f"https://github.com/{repo}/releases/download/v{target_ver}/version.json",
        f"https://raw.githubusercontent.com/{repo}/{branch}/version.json",
        f"https://fastly.jsdelivr.net/gh/{repo}@{branch}/version.json",
    ]
    try:
        vj, _, _ = fetch_json_with_fallback(vj_urls, proxy_prefix, timeout=10)
        vh, vsz = extract_hash_from_version_json(vj, target_ver, tarball_name)
        if vsz > 0:
            expected_size = vsz
        if vh:
            if expected_hash and expected_hash != vh:
                append_log(f"注意: version.json 哈希 ({vh[:12]}) 与 Release SHA256SUMS ({expected_hash[:12]}) 不同，以 Release SHA256SUMS 为准")
            elif not expected_hash:
                expected_hash = vh
                append_log(f"已从 version.json 获取校验值 ({vh[:16]}...)")
    except Exception as exc:
        if not expected_hash:
            append_log(f"读取 version.json 提示: {exc}")

    if not expected_hash:
        raise RuntimeError(f"无法获取 v{target_ver} 的 SHA-256 校验清单，为保护系统安全已中止升级")
    return expected_hash, expected_size


def parse_sha256sums_for_file(text, filename):
    for line in (text or "").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            digest = parts[0].strip().lower()
            fname = parts[1].lstrip("*").strip()
            if os.path.basename(fname) == filename and re.fullmatch(r"[0-9a-f]{64}", digest):
                return digest
    return ""


def extract_hash_from_version_json(vj, target_ver, tarball_name):
    if not isinstance(vj, dict):
        return "", 0
    for asset in vj.get("assets") or []:
        if isinstance(asset, dict) and asset.get("name") == tarball_name:
            h = str(asset.get("sha256") or "").strip().lower()
            sz = int(asset.get("size") or 0)
            if re.fullmatch(r"[0-9a-f]{64}", h):
                return h, sz
    vj_ver = normalize_semver_str(str(vj.get("version") or vj.get("latest_version") or ""))
    if vj_ver == target_ver:
        h = str(vj.get("sha256") or "").strip().lower()
        sz = int(vj.get("file_size") or 0)
        if re.fullmatch(r"[0-9a-f]{64}", h):
            return h, sz
    return "", 0


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1048576)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def safe_extract_tar_gz(tar_path, extract_dir):
    abs_root = os.path.realpath(extract_dir)
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            name = member.name
            if name.startswith("/") or ".." in name.split("/"):
                raise RuntimeError(f"发行包存在非法路径条目: {name}")
            dest = os.path.realpath(os.path.join(abs_root, name))
            if dest != abs_root and not dest.startswith(abs_root + os.sep):
                raise RuntimeError(f"发行包路径越界: {name}")
            if member.issym() or member.islnk():
                link_target = member.linkname
                if os.path.isabs(link_target):
                    raise RuntimeError(f"发行包包含绝对路径符号链接: {name} -> {link_target}")
                link_dest = os.path.realpath(os.path.join(os.path.dirname(dest), link_target))
                if link_dest != abs_root and not link_dest.startswith(abs_root + os.sep):
                    raise RuntimeError(f"发行包符号链接越界: {name} -> {link_target}")
        tf.extractall(abs_root)


def install_atomic(src, dst, mode):
    parent = os.path.dirname(dst)
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".pbox-upg-")
    try:
        with open(src, "rb") as rf, os.fdopen(fd, "wb") as wf:
            shutil.copyfileobj(rf, wf)
            os.fchmod(wf.fileno(), mode)
            os.fchown(wf.fileno(), 0, 0)
            wf.flush()
            os.fsync(wf.fileno())
        os.replace(tmp, dst)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_bytes_atomic(dst, content_bytes, mode):
    parent = os.path.dirname(dst)
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".pbox-upg-")
    try:
        with os.fdopen(fd, "wb") as wf:
            wf.write(content_bytes)
            os.fchmod(wf.fileno(), mode)
            os.fchown(wf.fileno(), 0, 0)
            wf.flush()
            os.fsync(wf.fileno())
        os.replace(tmp, dst)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def prune_old_backups(keep=2):
    backups = sorted(glob.glob("/root/pbox-sync-backup-*"))
    if len(backups) > keep:
        for old in backups[:-keep]:
            if os.path.isdir(old):
                shutil.rmtree(old, ignore_errors=True)
                append_log(f"已清理历史旧备份快照释放空间: {old}")


def disk_rescue_and_backup(backup_dir, exclude_stage_dir=""):
    os.makedirs("/etc/systemd/journald.conf.d", exist_ok=True)
    write_bytes_atomic(
        "/etc/systemd/journald.conf.d/pbox-size-cap.conf",
        b"[Journal]\nSystemMaxUse=32M\nRuntimeMaxUse=16M\nMaxRetentionSec=14day\n",
        0o644,
    )
    subprocess.run(["systemctl", "restart", "systemd-journald"], capture_output=True)
    subprocess.run(["journalctl", "--vacuum-size=32M"], capture_output=True)
    if os.path.isfile("/etc/logrotate.d/pbox-core") and shutil.which("logrotate"):
        subprocess.run(["logrotate", "/etc/logrotate.d/pbox-core"], capture_output=True)
    if os.path.isfile("/var/log/pbox-core.log"):
        try:
            if os.path.getsize("/var/log/pbox-core.log") > 50 * 1048576:
                with open("/var/log/pbox-core.log", "r+b") as lfh:
                    lfh.truncate(0)
        except OSError:
            pass
    subprocess.run(["apt-get", "clean"], capture_output=True)
    excl = os.path.realpath(exclude_stage_dir) if exclude_stage_dir else ""
    for pattern in ("/tmp/pbox-sync-stage.*", "/tmp/pbox-web-stage.*", "/tmp/p-box-update*"):
        for stale in glob.glob(pattern):
            if excl and os.path.realpath(stale) == excl:
                continue
            shutil.rmtree(stale, ignore_errors=True)
    prune_old_backups(keep=2)

    os.makedirs(os.path.join(backup_dir, "files"), exist_ok=True)
    os.chmod(backup_dir, 0o700)

    # Consistent online SQLite backup
    root_avail = shutil.disk_usage("/opt/p-box").free
    shm_avail = shutil.disk_usage("/dev/shm").free if os.path.isdir("/dev/shm") else 0
    db_size = os.path.getsize(DB_PATH)
    use_shm = root_avail < (db_size * 2 + 40 * 1048576) and shm_avail > (db_size + 32 * 1048576)
    temp_db = f"/dev/shm/pbox-db-backup-{os.getpid()}.db" if use_shm else os.path.join(backup_dir, "p-box.db")

    src_conn = sqlite3.connect(DB_PATH, timeout=20)
    dst_conn = sqlite3.connect(temp_db)
    with dst_conn:
        src_conn.backup(dst_conn)
    dst_conn.close()
    os.chmod(temp_db, 0o600)

    cur = src_conn.cursor()
    tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    bloat = 0
    if "cf_worker_usage" in tables:
        bloat = cur.execute("SELECT COUNT(*) FROM cf_worker_usage WHERE usage_count = 0").fetchone()[0]
        if bloat > 0:
            cur.execute("DELETE FROM cf_worker_usage WHERE usage_count = 0")
            src_conn.commit()
    cur.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    if bloat > 100 or os.path.getsize(DB_PATH) > 15 * 1048576:
        src_conn.isolation_level = None
        cur.execute("VACUUM")
    src_conn.close()

    if use_shm:
        shutil.move(temp_db, os.path.join(backup_dir, "p-box.db"))

    def backup_item(target):
        if os.path.lexists(target):
            rel = target.lstrip("/")
            dst = os.path.join(backup_dir, "files", rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.islink(target):
                if os.path.lexists(dst):
                    os.unlink(dst)
                os.symlink(os.readlink(target), dst)
            elif os.path.isdir(target):
                shutil.copytree(target, dst, symlinks=True, dirs_exist_ok=True)
            else:
                shutil.copy2(target, dst)

    for item in (
        "/opt/p-box/p-box",
        "/opt/p-box/VERSION",
        "/opt/p-box/start.sh",
        "/opt/p-box/scripts/cleanup-firewall.sh",
        "/opt/p-box/scripts/sing-box-shim.sh",
        "/opt/p-box/scripts/mihomo-shim.sh",
        "/opt/p-box/data/config_template.json",
        "/opt/p-box/data/configs/singbox-config.json",
        "/opt/p-box/frontend-20261204",
        "/etc/nginx/sites-available/p-box",
        "/etc/nginx/sites-available/pbox",
        "/etc/nginx/sites-enabled/p-box",
        "/etc/pbox-guard.conf",
        "/etc/pbox-core-update.conf",
        "/etc/pbox-panel-ingress.nft",
        "/etc/pbox-upstream.conf",
        "/usr/local/bin/pbox-sync-update",
    ):
        backup_item(item)

    for pat in ("/usr/local/sbin/pbox-*.py", "/etc/systemd/system/p-box.service",
                "/etc/systemd/system/pbox-*.service", "/etc/systemd/system/pbox-*.timer",
                "/etc/sysctl.d/99-*.conf"):
        for f in glob.glob(pat):
            backup_item(f)

    core_was_shim = 0
    sb_path = "/opt/p-box/data/cores/sing-box"
    if os.path.isfile(sb_path):
        with open(sb_path, "rb") as fh:
            if fh.read(2) == b"#!":
                core_was_shim = 1
                backup_item(sb_path)
                backup_item("/opt/p-box/data/cores/sing-box-real")
                backup_item("/opt/p-box/data/cores/sing-box.version")

    mihomo_was_shim = 0
    mh_path = "/opt/p-box/data/cores/mihomo"
    if os.path.isfile(mh_path) and not os.path.islink(mh_path):
        with open(mh_path, "rb") as fh:
            if fh.read(2) == b"#!":
                mihomo_was_shim = 1
                backup_item(mh_path)

    ngx_alias_preexisted = 1 if os.path.lexists("/etc/nginx/sites-available/pbox") else 0
    meta_body = (
        f"CORE_WAS_SHIM={core_was_shim}\n"
        f"MIHOMO_WAS_SHIM={mihomo_was_shim}\n"
        f"NGINX_PBOX_ALIAS_PREEXISTED={ngx_alias_preexisted}\n"
    )
    write_bytes_atomic(os.path.join(backup_dir, "meta.env"), meta_body.encode("ascii"), 0o600)

    restore_script = """#!/usr/bin/env bash
set -euo pipefail
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "[ERROR] Please run RESTORE.sh as root." >&2
  exit 1
fi
SNAP_DIR="$(cd "$(dirname "$0")" && pwd)"
KEEP_DB=0
[[ "${1:-}" == "--keep-db" ]] && KEEP_DB=1
systemctl stop p-box.service pbox-core-gateway.service pbox-version-mock.service 2>/dev/null || true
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
    if [[ -f /opt/p-box/data/cores/mihomo-real ]] && head -c 4 /opt/p-box/data/cores/mihomo-real 2>/dev/null | grep -q $'\\x7fELF'; then
      chmod 755 /opt/p-box/data/cores/mihomo-real
      chown root:root /opt/p-box/data/cores/mihomo-real
      mv -f /opt/p-box/data/cores/mihomo-real /opt/p-box/data/cores/mihomo
    fi
  elif [[ -f /opt/p-box/data/cores/mihomo ]] && head -c 4 /opt/p-box/data/cores/mihomo 2>/dev/null | grep -q $'\\x7fELF'; then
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
"""
    write_bytes_atomic(os.path.join(backup_dir, "RESTORE.sh"), restore_script.encode("utf-8"), 0o755)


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
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        else:
            dt = dt.astimezone(datetime.timezone.utc)
        return dt <= cutoff_utc
    except ValueError:
        return False


def cleanup_stale_sqlite_state(cur, tables):
    stats = {"node_health": 0, "delay_cache": 0, "switch_log": 0}
    has_node_tables = ("manual_nodes" in tables) or ("subscription_nodes" in tables)
    valid_ids = set()
    valid_names = set()
    name_to_ids = {}
    for tbl in ("manual_nodes", "subscription_nodes"):
        if tbl not in tables:
            continue
        cols = {r[1] for r in cur.execute(f"PRAGMA table_info({tbl})")}
        sel_cols = [c for c in ("id", "name", "protocol_node_name") if c in cols]
        if not sel_cols:
            continue
        for row in cur.execute(f"SELECT {', '.join(sel_cols)} FROM {tbl}").fetchall():
            rec = dict(zip(sel_cols, row))
            nid = str(rec.get("id") or "").strip()
            nname = str(rec.get("name") or "").strip()
            pname = str(rec.get("protocol_node_name") or "").strip()
            if nid:
                valid_ids.add(nid)
            if nname:
                valid_names.add(nname)
                if nid:
                    name_to_ids.setdefault(nname, set()).add(nid)
            if pname:
                valid_names.add(pname)
                if nid:
                    name_to_ids.setdefault(pname, set()).add(nid)
    valid_all = valid_ids | valid_names

    tainted_keys = set()
    if "node_health" in tables:
        nh_cols = {r[1] for r in cur.execute("PRAGMA table_info(node_health)")}
        nh_key = "node_name" if "node_name" in nh_cols else ("node_id" if "node_id" in nh_cols else "")
        has_err = "error_msg" in nh_cols
        if nh_key:
            sel = (
                f"SELECT {nh_key}, COALESCE(error_msg, '') FROM node_health"
                if has_err
                else f"SELECT {nh_key}, '' FROM node_health"
            )
            to_del = []
            for k_val, err_val in cur.execute(sel).fetchall():
                k_str = str(k_val or "")
                err_low = str(err_val or "").lower()
                is_stale_err = (
                    "no space left on device" in err_low
                    or "permission denied" in err_low
                    or "/run/.pbox-singbox-config" in err_low
                )
                is_orphan = has_node_tables and (k_str not in valid_all)
                if is_stale_err:
                    tainted_keys.add(k_str)
                    tainted_keys.update(name_to_ids.get(k_str, ()))
                if is_stale_err or is_orphan:
                    to_del.append((k_val,))
            if to_del:
                cur.executemany(f"DELETE FROM node_health WHERE {nh_key} = ?", to_del)
                stats["node_health"] = len(to_del)

    if "delay_cache" in tables:
        dc_cols = {r[1] for r in cur.execute("PRAGMA table_info(delay_cache)")}
        dc_key = "node_id" if "node_id" in dc_cols else ("node_name" if "node_name" in dc_cols else "")
        has_dc_err = "error_msg" in dc_cols
        if dc_key:
            sel = (
                f"SELECT {dc_key}, COALESCE(error_msg, '') FROM delay_cache"
                if has_dc_err
                else f"SELECT {dc_key}, '' FROM delay_cache"
            )
            to_del = []
            for k_val, err_val in cur.execute(sel).fetchall():
                k_str = str(k_val or "")
                err_low = str(err_val or "").lower()
                is_stale_err = (
                    k_str in tainted_keys
                    or "no space left on device" in err_low
                    or "permission denied" in err_low
                    or "/run/.pbox-singbox-config" in err_low
                )
                is_orphan = has_node_tables and (k_str not in valid_all)
                if is_stale_err or is_orphan:
                    to_del.append((k_val,))
            if to_del:
                cur.executemany(f"DELETE FROM delay_cache WHERE {dc_key} = ?", to_del)
                stats["delay_cache"] = len(to_del)

    if "proxy_mode_switch_log" in tables:
        sw_cols = {r[1] for r in cur.execute("PRAGMA table_info(proxy_mode_switch_log)")}
        if {"id", "status", "requested_at"} <= sw_cols:
            cutoff_utc = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
            stale_ids = [
                (rid,)
                for rid, req_at in cur.execute(
                    "SELECT id, requested_at FROM proxy_mode_switch_log WHERE status = 'pending'"
                ).fetchall()
                if _is_pending_switch_stale(req_at, cutoff_utc)
            ]
            if stale_ids:
                cur.executemany("DELETE FROM proxy_mode_switch_log WHERE id = ?", stale_ids)
                stats["switch_log"] = len(stale_ids)
    return stats


def run_safe_db_migrations():
    conn = sqlite3.connect(DB_PATH, timeout=20)
    cur = conn.cursor()
    tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    core_type = "singbox"
    if "proxy_profile" in tables:
        row = cur.execute("SELECT core_type FROM proxy_profile WHERE id = 1").fetchone()
        if row and row[0]:
            core_type = row[0].strip().lower()

    # Disable Go's internal broken Mihomo ruleset autoUpdateLoop (sidecar manages updates cleanly)
    if "ruleset_config" in tables:
        row = cur.execute("SELECT auto_update, github_proxy FROM ruleset_config WHERE id = 1").fetchone()
        if row:
            auto_up, gh_proxy = row[0], (row[1] or "")
            new_gh = "" if "ghfast.top" in gh_proxy else gh_proxy
            if auto_up != 0 or new_gh != gh_proxy:
                cur.execute(
                    "UPDATE ruleset_config SET auto_update = 0, github_proxy = ? WHERE id = 1",
                    (new_gh,),
                )

    if "mihomo_my_rulesets" in tables:
        cur.execute(
            "UPDATE mihomo_my_rulesets SET url = REPLACE(url, 'testingcf.jsdelivr.net', 'fastly.jsdelivr.net') "
            "WHERE url LIKE '%testingcf.jsdelivr.net%'"
        )

    cleaned = cleanup_stale_sqlite_state(cur, tables)
    if any(cleaned.values()):
        append_log(
            "已清理历史残留数据库状态: "
            f"node_health={cleaned['node_health']}, delay_cache={cleaned['delay_cache']}, "
            f"pending_switch_log={cleaned['switch_log']}"
        )

    conn.commit()
    cur.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    migrate_jsdelivr_cdn_files()
    return core_type


def migrate_jsdelivr_cdn_files():
    targets = ["/opt/p-box/data/config_template.json"]
    for pat in ("/opt/p-box/data/mihomo/proxy*.yaml", "/opt/p-box/data/configs/*.yaml"):
        targets.extend(sorted(glob.glob(pat)))
    seen = set()
    for path in targets:
        if path in seen or not os.path.isfile(path) or os.path.islink(path):
            continue
        seen.add(path)
        try:
            st_mode = os.stat(path).st_mode & 0o777
            with open(path, "r", encoding="utf-8") as fh:
                content = fh.read()
            if "testingcf.jsdelivr.net" not in content:
                continue
            updated = content.replace("testingcf.jsdelivr.net", "fastly.jsdelivr.net")
            if path.endswith(".json"):
                json.loads(updated)
            write_bytes_atomic(path, updated.encode("utf-8"), st_mode or 0o644)
        except Exception as exc:
            append_log(f"CDN 域名迁移提示 ({path}): {exc}")


def reconcile_unmanaged_sysctl_conflicts():
    managed_conflict_keys = {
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
        try:
            with open(path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
            kept = []
            changed = False
            for line in lines:
                stripped = line.strip()
                if stripped and not stripped.startswith(("#", ";")) and "=" in stripped:
                    key = stripped.split("=", 1)[0].strip()
                    if key in managed_conflict_keys:
                        changed = True
                        continue
                kept.append(line)
            if changed:
                write_bytes_atomic(path, "".join(kept).encode("utf-8"), 0o644)
        except OSError:
            pass


def apply_extracted_release(extract_dir, target_ver, repo, branch):
    install_atomic(os.path.join(extract_dir, "opt/p-box/p-box"), "/opt/p-box/p-box", 0o755)
    install_atomic(os.path.join(extract_dir, "opt/p-box/start.sh"), "/opt/p-box/start.sh", 0o755)
    write_bytes_atomic(VERSION_FILE, f"{target_ver}\n".encode("ascii"), 0o644)

    cleanup_fw = os.path.join(extract_dir, "opt/p-box/scripts/cleanup-firewall.sh")
    if os.path.isfile(cleanup_fw):
        install_atomic(cleanup_fw, "/opt/p-box/scripts/cleanup-firewall.sh", 0o755)

    ext_sb = os.path.join(extract_dir, "opt/p-box/data/cores/sing-box")
    if os.path.isfile(ext_sb):
        install_atomic(ext_sb, "/opt/p-box/scripts/sing-box-shim.sh", 0o755)

    ext_mh_shim = os.path.join(extract_dir, "opt/p-box/data/cores/mihomo")
    ext_mh_shim_alt = os.path.join(extract_dir, "opt/p-box/scripts/mihomo-shim.sh")
    if os.path.isfile(ext_mh_shim):
        with open(ext_mh_shim, "rb") as fh:
            if fh.read(2) == b"#!":
                install_atomic(ext_mh_shim, "/opt/p-box/scripts/mihomo-shim.sh", 0o755)
    elif os.path.isfile(ext_mh_shim_alt):
        install_atomic(ext_mh_shim_alt, "/opt/p-box/scripts/mihomo-shim.sh", 0o755)

    bin_dir = os.path.join(extract_dir, "opt/p-box/bin")
    if os.path.isdir(bin_dir):
        for name in os.listdir(bin_dir):
            src = os.path.join(bin_dir, name)
            if os.path.isfile(src):
                install_atomic(src, os.path.join("/opt/p-box/bin", name), 0o755)

    cd_dir = os.path.join(extract_dir, "opt/p-box/core-downloads")
    if os.path.isdir(cd_dir):
        os.makedirs("/opt/p-box/core-downloads", exist_ok=True)
        for name in os.listdir(cd_dir):
            src = os.path.join(cd_dir, name)
            if os.path.isfile(src):
                install_atomic(src, os.path.join("/opt/p-box/core-downloads", name), 0o644)

    # Atomic swap of frontend static bundle
    fe_src = os.path.join(extract_dir, "opt/p-box/frontend-20261204")
    fe_tmp = f"/opt/p-box/.frontend-20261204.new.{os.getpid()}"
    fe_old = f"/opt/p-box/.frontend-20261204.old.{os.getpid()}"
    shutil.rmtree(fe_tmp, ignore_errors=True)
    shutil.copytree(fe_src, fe_tmp)
    for root, dirs, files in os.walk(fe_tmp):
        os.chown(root, 0, 0)
        os.chmod(root, 0o755)
        for d in dirs:
            p = os.path.join(root, d)
            os.chown(p, 0, 0)
            os.chmod(p, 0o755)
        for f in files:
            p = os.path.join(root, f)
            os.chown(p, 0, 0)
            os.chmod(p, 0o644)
    if os.path.isdir("/opt/p-box/frontend-20261204"):
        shutil.rmtree(fe_old, ignore_errors=True)
        os.rename("/opt/p-box/frontend-20261204", fe_old)
        os.rename(fe_tmp, "/opt/p-box/frontend-20261204")
        shutil.rmtree(fe_old, ignore_errors=True)
    else:
        os.rename(fe_tmp, "/opt/p-box/frontend-20261204")

    # Also sync /opt/p-box/public if present in release (or mirror frontend-20261204 if /opt/p-box/public exists)
    pub_src = os.path.join(extract_dir, "opt/p-box/public")
    if not os.path.isdir(pub_src) and os.path.isdir("/opt/p-box/public/panel-20261204-nav"):
        pub_src = fe_src
    if os.path.isdir(pub_src):
        pub_tmp = f"/opt/p-box/.public.new.{os.getpid()}"
        pub_old = f"/opt/p-box/.public.old.{os.getpid()}"
        shutil.rmtree(pub_tmp, ignore_errors=True)
        shutil.copytree(pub_src, pub_tmp)
        for root, dirs, files in os.walk(pub_tmp):
            os.chown(root, 0, 0)
            os.chmod(root, 0o755)
            for f in files:
                p = os.path.join(root, f)
                os.chown(p, 0, 0)
                os.chmod(p, 0o644)
        if os.path.isdir("/opt/p-box/public"):
            shutil.rmtree(pub_old, ignore_errors=True)
            os.rename("/opt/p-box/public", pub_old)
            os.rename(pub_tmp, "/opt/p-box/public")
            shutil.rmtree(pub_old, ignore_errors=True)
        else:
            os.rename(pub_tmp, "/opt/p-box/public")

    # Python sidecars & CLI helpers
    sbin_dir = os.path.join(extract_dir, "usr/local/sbin")
    if os.path.isdir(sbin_dir):
        for name in os.listdir(sbin_dir):
            src = os.path.join(sbin_dir, name)
            if os.path.isfile(src) and name.endswith(".py"):
                install_atomic(src, os.path.join("/usr/local/sbin", name), 0o755)

    usr_bin_dir = os.path.join(extract_dir, "usr/local/bin")
    if os.path.isdir(usr_bin_dir):
        for name in os.listdir(usr_bin_dir):
            src = os.path.join(usr_bin_dir, name)
            if os.path.isfile(src):
                install_atomic(src, os.path.join("/usr/local/bin", name), 0o755)

    # Systemd units & configs
    sysd_dir = os.path.join(extract_dir, "etc/systemd/system")
    if os.path.isdir(sysd_dir):
        for name in os.listdir(sysd_dir):
            src = os.path.join(sysd_dir, name)
            if os.path.isfile(src):
                install_atomic(src, os.path.join("/etc/systemd/system", name), 0o644)

    for rel_file in (
        "etc/systemd/system/logrotate.timer.d/pbox-hourly.conf",
        "etc/systemd/journald.conf.d/pbox-size-cap.conf",
        "etc/pbox-panel-ingress.nft",
        "etc/logrotate.d/pbox-core",
        "etc/logrotate.d/nginx",
        "etc/security/limits.d/99-pbox.conf",
        "etc/nginx/sites-available/p-box",
    ):
        src = os.path.join(extract_dir, rel_file)
        if os.path.isfile(src):
            install_atomic(src, "/" + rel_file, 0o644)

    sysctl_dir = os.path.join(extract_dir, "etc/sysctl.d")
    if os.path.isdir(sysctl_dir):
        for name in os.listdir(sysctl_dir):
            src = os.path.join(sysctl_dir, name)
            if os.path.isfile(src) and name.endswith(".conf"):
                install_atomic(src, os.path.join("/etc/sysctl.d", name), 0o644)
        reconcile_unmanaged_sysctl_conflicts()
        sc_res = subprocess.run(["sysctl", "--system"], capture_output=True, text=True)
        if sc_res.returncode != 0:
            append_log(f"sysctl --system 提示 (rc={sc_res.returncode}): {(sc_res.stderr or sc_res.stdout).strip()[:200]}")

    if not os.path.isfile("/etc/pbox-core-update.conf"):
        src_cu = os.path.join(extract_dir, "etc/pbox-core-update.conf")
        if os.path.isfile(src_cu):
            install_atomic(src_cu, "/etc/pbox-core-update.conf", 0o644)

    if os.path.isfile("/etc/pbox-guard.conf"):
        os.chmod("/etc/pbox-guard.conf", 0o600)

    os.makedirs("/etc/nginx/sites-enabled", exist_ok=True)
    if os.path.isfile("/etc/nginx/sites-available/p-box") and not os.path.lexists("/etc/nginx/sites-available/pbox"):
        os.symlink("p-box", "/etc/nginx/sites-available/pbox")
    site_link = "/etc/nginx/sites-enabled/p-box"
    tmp_link = f"/etc/nginx/sites-enabled/.p-box.tmp.{os.getpid()}"
    if os.path.lexists(tmp_link):
        os.unlink(tmp_link)
    os.symlink("/etc/nginx/sites-available/p-box", tmp_link)
    os.replace(tmp_link, site_link)
    if os.path.lexists("/etc/nginx/sites-enabled/default"):
        try:
            os.unlink("/etc/nginx/sites-enabled/default")
        except OSError:
            pass

    # Preserve sing-box shim architecture & cores
    os.makedirs("/opt/p-box/data/cores", exist_ok=True)
    live_sb = "/opt/p-box/data/cores/sing-box"
    if os.path.isfile(live_sb):
        with open(live_sb, "rb") as fh:
            is_shim = fh.read(2) == b"#!"
        if not is_shim:
            out = subprocess.run([live_sb, "version"], capture_output=True, text=True, timeout=10)
            m = re.search(r"sing-box version (\S+)", out.stdout + out.stderr)
            ver = m.group(1) if m else "1.12.19"
            real_dst = f"/opt/p-box/data/cores/sing-box-{ver}"
            os.replace(live_sb, real_dst)
            os.chmod(real_dst, 0o755)
            write_bytes_atomic("/opt/p-box/data/cores/sing-box-real", f"sing-box-{ver}\n".encode(), 0o644)
            write_bytes_atomic("/opt/p-box/data/cores/sing-box.version", f"{ver}\n".encode(), 0o644)
    else:
        gz_sb = "/opt/p-box/core-downloads/sing-box-pbox-1.12.19-linux-amd64.gz"
        if os.path.isfile(gz_sb) and not os.path.isfile("/opt/p-box/data/cores/sing-box-1.12.19"):
            with gzip.open(gz_sb, "rb") as rf:
                write_bytes_atomic("/opt/p-box/data/cores/sing-box-1.12.19", rf.read(), 0o755)
            write_bytes_atomic("/opt/p-box/data/cores/sing-box-real", b"sing-box-1.12.19\n", 0o644)
            write_bytes_atomic("/opt/p-box/data/cores/sing-box.version", b"1.12.19\n", 0o644)

    if os.path.isfile(ext_sb):
        install_atomic(ext_sb, live_sb, 0o755)
    elif os.path.isfile("/opt/p-box/scripts/sing-box-shim.sh"):
        install_atomic("/opt/p-box/scripts/sing-box-shim.sh", live_sb, 0o755)

    for checker in glob.glob("/opt/p-box/data/cores/sing-box-checker-*"):
        try:
            os.unlink(checker)
        except OSError:
            pass

    # Preserve existing newer Mihomo ELF (e.g. live v1.19.36) at mihomo-real before installing 0755 shim
    live_mh = "/opt/p-box/data/cores/mihomo"
    live_mh_real = "/opt/p-box/data/cores/mihomo-real"
    if os.path.isfile(live_mh) and not os.path.islink(live_mh):
        with open(live_mh, "rb") as fh:
            is_mh_elf = fh.read(4) == b"\x7fELF"
        if is_mh_elf:
            os.chmod(live_mh, 0o755)
            os.chown(live_mh, 0, 0)
            os.replace(live_mh, live_mh_real)
            append_log("已保留现有 Mihomo ELF 核心至 /opt/p-box/data/cores/mihomo-real")

    mh_real_valid = False
    if os.path.isfile(live_mh_real) and not os.path.islink(live_mh_real):
        with open(live_mh_real, "rb") as fh:
            mh_real_valid = fh.read(4) == b"\x7fELF"
    if not mh_real_valid:
        ext_mh_real = os.path.join(extract_dir, "opt/p-box/data/cores/mihomo-real")
        if os.path.isfile(ext_mh_real):
            install_atomic(ext_mh_real, live_mh_real, 0o755)
        else:
            gz_cands = sorted(glob.glob("/opt/p-box/core-downloads/mihomo-*.gz"))
            if gz_cands:
                with gzip.open(gz_cands[-1], "rb") as rf:
                    write_bytes_atomic(live_mh_real, rf.read(), 0o755)

    mh_shim_payload = None
    for cand_shim in (ext_mh_shim, "/opt/p-box/scripts/mihomo-shim.sh"):
        if os.path.isfile(cand_shim):
            with open(cand_shim, "rb") as fh:
                raw_s = fh.read()
            if raw_s[:2] == b"#!" and b"mihomo-real" in raw_s:
                mh_shim_payload = raw_s
                break
    write_bytes_atomic(live_mh, mh_shim_payload or MIHOMO_SHIM_BYTES, 0o755)
    write_bytes_atomic("/opt/p-box/scripts/mihomo-shim.sh", mh_shim_payload or MIHOMO_SHIM_BYTES, 0o755)

    upstream_body = (
        "# P-BOX community upstream repository configuration\n"
        "# Managed automatically by P-BOX updater\n"
        f'GITHUB_REPO="{repo}"\n'
        f'GITHUB_BRANCH="{branch}"\n'
        "CHECK_UPSTREAM=1\n"
    )
    write_bytes_atomic(UPSTREAM_CONF, upstream_body.encode("utf-8"), 0o644)


def wait_backend_healthy(timeout_sec=18):
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            req = urllib.request.Request("http://127.0.0.1:8383/api/auth/check")
            with DIRECT_OPENER.open(req, timeout=2) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.8)
    return False


def execute_upgrade(target_ver, proxy_prefix, force_reinstall=False, local_dir="", restart_mock=True):
    repo, branch = load_upstream_conf()
    installed_ver = get_installed_version()

    if not target_ver:
        write_status("downloading", 3, "正在查询上游最新版本信息...", version=installed_ver)
        vj_urls = [
            f"https://github.com/{repo}/releases/latest/download/version.json",
            f"https://raw.githubusercontent.com/{repo}/{branch}/version.json",
            f"https://fastly.jsdelivr.net/gh/{repo}@{branch}/version.json",
        ]
        vj, _, _ = fetch_json_with_fallback(vj_urls, proxy_prefix, timeout=10)
        target_ver = normalize_semver_str(str(vj.get("version") or vj.get("latest_version") or ""))
        if not target_ver:
            raise RuntimeError("上游 version.json 未返回有效版本号")

    target_tuple = parse_semver(target_ver)
    installed_tuple = parse_semver(installed_ver) or (0, 0, 0)
    if not target_tuple:
        raise RuntimeError(f"无效的目标版本号: {target_ver}")

    if not force_reinstall and target_tuple <= installed_tuple:
        raise RuntimeError(f"当前已是最新版本 (v{installed_ver})，如需强制修复请使用「重装」")

    tarball_name = f"p-box-{target_ver}-linux-amd64.tar.gz"
    mode_label = "强制重装" if force_reinstall else f"升级 (v{installed_ver} -> v{target_ver})"
    append_log(f"开始执行 P-BOX {mode_label} | 仓库: {repo} | 代理前缀: {proxy_prefix or '直连'}")

    if os.uname().sysname != "Linux" or os.uname().machine != "x86_64":
        raise RuntimeError(f"仅支持 Linux x86_64 设备，当前架构: {os.uname().sysname} {os.uname().machine}")
    if not os.path.isfile(DB_PATH):
        raise RuntimeError("未检测到 /opt/p-box/data/db/p-box.db，无法执行升级")

    root_avail_kb = shutil.disk_usage("/opt/p-box").free // 1024
    shm_avail_kb = (shutil.disk_usage("/dev/shm").free // 1024) if os.path.isdir("/dev/shm") else 0
    stage_parent = "/dev/shm" if (root_avail_kb < 280000 and shm_avail_kb >= 220000) else "/tmp"
    stage_dir = tempfile.mkdtemp(prefix="pbox-web-stage.", dir=stage_parent)

    backup_dir = f"/root/pbox-sync-backup-{datetime.datetime.now(CST).strftime('%Y%m%d-%H%M%S')}"
    services_stopped = False

    try:
        # 1. Fetch expected SHA-256
        write_status("downloading", 6, f"正在获取 v{target_ver} SHA-256 校验清单...", version=target_ver)
        expected_hash, expected_size = resolve_expected_sha256(
            repo, branch, target_ver, tarball_name, proxy_prefix, local_dir=local_dir
        )

        # 2. Download tarball
        tar_path = os.path.join(stage_dir, tarball_name)
        if local_dir and os.path.isfile(os.path.join(local_dir, tarball_name)):
            write_status("downloading", 25, f"正在读取本地发行包 {tarball_name}...", version=target_ver)
            shutil.copyfile(os.path.join(local_dir, tarball_name), tar_path)
            append_log(f"已加载本地发行包: {os.path.join(local_dir, tarball_name)}")
        else:
            write_status("downloading", 10, f"正在下载 v{target_ver} 发行包...", version=target_ver)
            download_tarball_with_progress(
                repo, target_ver, tarball_name, tar_path, proxy_prefix, expected_size=expected_size
            )

        # 3. Verify SHA-256 & extract BEFORE stopping or modifying any live files
        write_status("extracting", 60, f"正在校验 v{target_ver} 发行包 SHA-256 完整性...", version=target_ver)
        actual_hash = sha256_file(tar_path)
        if actual_hash != expected_hash:
            raise RuntimeError(
                f"发行包 SHA-256 校验不匹配（期望 {expected_hash[:12]}...，实际 {actual_hash[:12]}...），已安全中止升级"
            )
        append_log(f"SHA-256 完整性校验通过: {actual_hash}")

        write_status("extracting", 65, f"校验通过，正在解压并核验 v{target_ver} 组件结构...", version=target_ver)
        extract_dir = os.path.join(stage_dir, "extract")
        os.makedirs(extract_dir, exist_ok=True)
        safe_extract_tar_gz(tar_path, extract_dir)
        os.unlink(tar_path)

        cand_bin = os.path.join(extract_dir, "opt/p-box/p-box")
        cand_idx = os.path.join(extract_dir, "opt/p-box/frontend-20261204/index.html")
        cand_ngx = os.path.join(extract_dir, "etc/nginx/sites-available/p-box")
        if not (os.path.isfile(cand_bin) and os.path.isfile(cand_idx) and os.path.isfile(cand_ngx)):
            raise RuntimeError("解压后的发行包组件结构不完整，已安全中止升级")
        with open(cand_bin, "rb") as fh:
            if fh.read(4) != b"\x7fELF":
                raise RuntimeError("解压后的主程序不是有效的 Linux ELF 可执行文件")

        # 4. Disk rescue + SQLite online backup + rollback snapshot
        write_status("backing_up", 72, "正在创建数据库在线热备与一键回滚快照...", version=target_ver)
        disk_rescue_and_backup(backup_dir, exclude_stage_dir=stage_dir)
        append_log(f"回滚快照已创建: {backup_dir}/RESTORE.sh")

        # 5. Pause p-box.service briefly for atomic replacement
        write_status("stopping", 79, "正在暂停 p-box 主服务以执行无损原子替换...", version=target_ver)
        services_stopped = True
        subprocess.run(["systemctl", "stop", "p-box.service"], capture_output=True)

        # 6. Atomic replacement & DB safe migration
        write_status("replacing", 85, f"正在原子安装 v{target_ver} 主程序、前端与守护配置...", version=target_ver)
        apply_extracted_release(extract_dir, target_ver, repo, branch)
        core_type = run_safe_db_migrations()
        append_log(f"v{target_ver} 文件原子安装与数据库无损迁移完成 (active core={core_type})")

        # 7. Reload systemd, nginx, gateway & p-box
        write_status("restarting", 92, "正在重载守护单元并重启网关服务...", version=target_ver)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        ngx_chk = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
        if ngx_chk.returncode != 0:
            raise RuntimeError(f"Nginx 配置校验失败: {(ngx_chk.stderr or ngx_chk.stdout).strip()[:200]}")

        subprocess.run(
            [
                "systemctl", "enable",
                "pbox-nic-tune.service",
                "pbox-version-mock.service",
                "pbox-core-gateway.service",
                "p-box.service",
                "pbox-core-update.timer",
                "pbox-auto-update.timer",
                "logrotate.timer",
            ],
            capture_output=True,
        )
        subprocess.run(["systemctl", "start", "pbox-nic-tune.service"], capture_output=True)
        if shutil.which("nft"):
            subprocess.run(["systemctl", "enable", "--now", "pbox-panel-ingress.service"], capture_output=True)
        subprocess.run(["systemctl", "restart", "pbox-core-gateway.service"], check=True)
        subprocess.run(["systemctl", "restart", "p-box.service"], check=True)
        subprocess.run(["systemctl", "reload", "nginx"], check=True)
        subprocess.run(
            ["systemctl", "start", "pbox-core-update.timer", "pbox-auto-update.timer"],
            capture_output=True,
        )
        subprocess.run(["systemctl", "restart", "logrotate.timer"], capture_output=True)
        if os.path.isfile("/etc/pbox-guard.conf") and (os.stat("/etc/pbox-guard.conf").st_mode & 0o777) == 0o600:
            subprocess.run(["systemctl", "enable", "--now", "pbox-guard.timer"], capture_output=True)

        write_status("restarting", 96, "正在验证 p-box 主服务与代理链路健康状态...", version=target_ver)
        if not wait_backend_healthy(timeout_sec=18):
            raise RuntimeError("p-box 主服务启动后健康检查超时，正在自动触发回滚")

        services_stopped = False
        done_msg = f"P-BOX v{target_ver} 更新成功，页面即将自动刷新..."
        write_status("completed", 100, done_msg, version=target_ver)
        append_log(f"P-BOX v{target_ver} 无损更新全部完成，服务健康检查通过")

        if restart_mock:
            # Delay 2.5s so active Web UI polling receives `completed` (100%) cleanly
            time.sleep(2.5)
            subprocess.run(["systemctl", "restart", "pbox-version-mock.service"], capture_output=True)

    except Exception as exc:
        err_text = str(exc)
        append_log(f"[ERROR] 升级失败: {err_text}")
        if services_stopped and os.path.isfile(os.path.join(backup_dir, "RESTORE.sh")):
            append_log("检测到文件替换阶段异常，正在执行自动无损回滚...")
            subprocess.run(["bash", os.path.join(backup_dir, "RESTORE.sh"), "--keep-db"], capture_output=True)
            err_text += "（已自动无损回滚至原运行版本）"
        write_status("failed", 0, "更新失败", version=target_ver, error=err_text)
        raise
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


def maybe_auto_update_mihomo_rulesets():
    if not os.path.isfile(DB_PATH):
        return
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = 'pbox_mihomo_ruleset_config'"
            ).fetchone()
        finally:
            conn.close()
        if not row or not row[0]:
            return
        cfg = json.loads(row[0])
        if not isinstance(cfg, dict) or not cfg.get("autoUpdate"):
            return
        req = urllib.request.Request(
            "http://127.0.0.1:8099/api/ruleset/update",
            data=json.dumps({"githubProxy": cfg.get("githubProxy", "")}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with DIRECT_OPENER.open(req, timeout=15) as resp:
            resp.read()
        append_log("[AUTO-UPDATE] 已触发后台 Mihomo Geo/规则集定时更新")
    except Exception as exc:
        append_log(f"[AUTO-UPDATE] Mihomo 规则集定时更新提示: {exc}")


def run_auto_check():
    maybe_auto_update_mihomo_rulesets()
    settings = read_db_update_settings()
    if not settings.get("autoUpdate"):
        return 0

    repo, branch = load_upstream_conf()
    installed_ver = get_installed_version()
    proxy_prefix = sanitize_proxy_prefix(settings.get("updateProxy"), settings.get("customProxy"))
    vj_urls = [
        f"https://github.com/{repo}/releases/latest/download/version.json",
        f"https://raw.githubusercontent.com/{repo}/{branch}/version.json",
        f"https://fastly.jsdelivr.net/gh/{repo}@{branch}/version.json",
    ]
    try:
        vj, src_url, channel = fetch_json_with_fallback(vj_urls, proxy_prefix, timeout=10)
    except Exception as exc:
        append_log(f"[AUTO-UPDATE] 检查上游版本失败: {exc}")
        return 1

    remote_ver = normalize_semver_str(str(vj.get("version") or vj.get("latest_version") or ""))
    rt = parse_semver(remote_ver)
    lt = parse_semver(installed_ver) or (0, 0, 0)
    if not rt or rt <= lt:
        append_log(f"[AUTO-UPDATE] 当前版本 v{installed_ver} 已是最新 (上游 v{remote_ver or '?'}) [{channel}]")
        return 0

    append_log(f"[AUTO-UPDATE] 发现新版本 v{installed_ver} -> v{remote_ver} ({src_url})，开始静默无损升级...")
    execute_upgrade(remote_ver, proxy_prefix, force_reinstall=False)
    return 0


def main():
    parser = argparse.ArgumentParser(description="P-BOX cgroup-isolated self-updater")
    parser.add_argument("--version", default="", help="Target semver (e.g. 3.2.9)")
    parser.add_argument("--proxy", default=None, help="GitHub proxy prefix or preset ID")
    parser.add_argument("--force-reinstall", action="store_true", help="Allow reinstalling current version")
    parser.add_argument("--auto-check", action="store_true", help="Run scheduled auto-update check")
    parser.add_argument("--local-dir", default="", help="Optional local directory with SHA256SUMS and tarball")
    parser.add_argument("--no-mock-restart", action="store_true", help="Skip restarting pbox-version-mock at end")
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.stderr.write("pbox-self-upgrade.py must be run as root.\n")
        return 1

    os.makedirs(os.path.dirname(LOCK_PATH), exist_ok=True)
    lock_fd = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        if args.auto_check:
            return 0
        sys.stderr.write("Another P-BOX upgrade is already running.\n")
        return 2

    try:
        os.ftruncate(lock_fd, 0)
        os.write(lock_fd, f"{os.getpid()}\n".encode("ascii"))

        if args.auto_check:
            return run_auto_check()

        settings = read_db_update_settings()
        if args.proxy is None:
            proxy_prefix = sanitize_proxy_prefix(settings.get("updateProxy"), settings.get("customProxy"))
        else:
            proxy_prefix = sanitize_proxy_prefix(args.proxy, settings.get("customProxy"))

        target_ver = normalize_semver_str(args.version) if args.version else ""
        if args.version and not target_ver:
            write_status("failed", 0, "更新失败", error=f"无效的目标版本号格式: {args.version}")
            return 1

        execute_upgrade(
            target_ver=target_ver,
            proxy_prefix=proxy_prefix,
            force_reinstall=args.force_reinstall,
            local_dir=args.local_dir,
            restart_mock=not args.no_mock_restart,
        )
        return 0
    except Exception:
        return 1
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)


if __name__ == "__main__":
    sys.exit(main())
