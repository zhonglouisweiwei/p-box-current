#!/usr/bin/env python3
"""Local P-BOX compatibility, self-update, core-update & ruleset service on 127.0.0.1:8099.

Responsibilities:
1. Web Panel Self-Update / Reinstall / Auto-Update / Proxy Engine (`/api/system/update*`,
   `/api/system/info`, `/p-box/version.json`) backed by `zhonglouisweiwei/p-box-current`
   and cgroup-isolated `systemd-run` execution (`pbox-self-upgrade.py`).
2. Safe Sing-Box & Mihomo Core Version Check, Download, Update & Reinstall
   (`/api/core/{status,versions,versions/refresh,download,reinstall}*`,
   `/singbox/version.json`, `/mihimo/version.json`, `/mihomo/version.json`):
   - Protects `/opt/p-box/data/cores/sing-box` wrapper shim (`sing-box-real` pointer +
     `pbox-cfg-translate.py` config validation) so raw binaries never overwrite the shim.
   - Connects Mihomo core check & update to official `MetaCubeX/mihomo` GitHub Releases
     (`linux-amd64-v3` / `compatible`) with SHA-256 & `mihomo -v` validation and local
     `/opt/p-box/core-downloads/` fallback.
3. Sing-Box SagerNet `.srs` rulesets (`/api/singbox-config/rulesets/*`) preserving `@`
   attributes, `SRS` magic-byte checks, proxy-first -> direct GitHub -> jsDelivr fallback.
4. Mihomo GeoIP / GeoSite / Country.mmdb / GeoLite2-ASN.mmdb & `.mrs` Rule Providers
   (`/api/ruleset/*`) replacing dead `testingcf.jsdelivr.net` / forced `ghfast.top` with
   official `MetaCubeX/meta-rules-dat` multi-channel fallback and binary validation.
"""

import base64
import concurrent.futures
import datetime
import fcntl
import glob
import gzip
import hashlib
import http.cookies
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
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CORES_DIR = "/opt/p-box/data/cores"
CORE_DOWNLOADS_DIR = "/opt/p-box/core-downloads"
SHIM_BACKUP_PATH = "/opt/p-box/scripts/sing-box-shim.sh"
MIHOMO_SHIM_BACKUP_PATH = "/opt/p-box/scripts/mihomo-shim.sh"
SINGBOX_MAIN_CFG = "/opt/p-box/data/configs/singbox-config.json"
MIHOMO_MAIN_CFG = "/opt/p-box/data/configs/config.yaml"
CFG_TRANSLATOR = "/usr/local/sbin/pbox-cfg-translate.py"
SELF_UPGRADE_BIN = "/usr/local/sbin/pbox-self-upgrade.py"
CORE_INSTALL_LOCK_PATH = "/run/pbox-core-install.lock"
SCHED_APPLY_STATE_PATH = "/run/pbox-sched-apply.json"
APPLY_DEDUP_COOLDOWN_SEC = 4.0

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

DATA_DIR = "/opt/p-box/data"
MIHOMO_RULESET_DIR = "/opt/p-box/data/ruleset"
DB_PATH = "/opt/p-box/data/db/p-box.db"
VERSION_FILE = "/opt/p-box/VERSION"
PBOX_BIN = "/opt/p-box/p-box"

RULESETS_DIR = "/opt/p-box/data/singbox/rulesets"
LEGACY_RULESET_DIR = "/opt/p-box/data/singbox/ruleset"
PANEL_BACKEND = "http://127.0.0.1:8383"
DEFAULT_PBOX_VERSION = "3.2.9"

UPSTREAM_CONF = "/etc/pbox-upstream.conf"
CORE_UPDATE_CONF = "/etc/pbox-core-update.conf"
UPGRADE_LOCK_PATH = "/run/pbox-upgrade.lock"
UPGRADE_STATUS_PATH = "/run/pbox-web-upgrade.json"
UPGRADE_LOG_PATH = "/run/pbox-web-upgrade.log"
PERSIST_UPGRADE_LOG = "/var/log/pbox-upgrade.log"
UPGRADE_AUTH_PATH = "/run/pbox-web-upgrade.auth"
LOOPBACK_AUTH_PATH = "/run/pbox-loopback-auth.json"
GUARD_CONF_PATH = "/etc/pbox-guard.conf"
GUARD_STATE_PATH = "/run/pbox-guard.state"
LOOPBACK_AUTH_LOCK = threading.Lock()
LOOPBACK_AUTH_MEM = {"authorization": "", "cookie": "", "updated_at": 0.0}

PUBLIC_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
CF_EXCLUDED_PROTOCOLS = {
    "reality", "hysteria", "hysteria2", "hy2", "tuic", "wireguard", "wg",
    "shadowtls", "direct", "block", "dns", "selector", "urltest", "failover", "loadbalance",
}
CF_L7_TRANSPORTS = {"ws", "websocket", "httpupgrade", "grpc"}
CF_SPOOF_SNI_DENYLIST = {
    "www.apple.com", "itunes.apple.com", "mensura.cdn-apple.com",
    "www.microsoft.com", "www.bing.com", "www.yahoo.com",
    "www.amazon.com", "dl.google.com", "www.google.com",
}

SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9_.!@-]{1,128}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9_.!@-]{1,128}$")
PROXY_URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(?::\d{1,5})?(?:/[A-Za-z0-9._/-]*)?$")

PRESET_PROXY_MAP = {
    "": "",
    "direct": "",
    "ghfast": "https://ghfast.top",
    "gh-proxy": "https://gh-proxy.com",
    "ghddlc": "https://gh.ddlc.top",
    "cfghproxy": "https://cf.ghproxy.cc",
}

GEO_FILES_META = [
    ("geoip.dat", "GeoIP Database", 500_000),
    ("geosite.dat", "GeoSite Domain Database", 500_000),
    ("country.mmdb", "MaxMind Country Database", 100_000),
    ("GeoLite2-ASN.mmdb", "ASN Autonomous System Database", 100_000),
]

UA = "P-BOX-Sidecar/3.2.9"
LOCAL_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
LOCAL_7890_PROXY = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"})
)

DB_LOCK = threading.Lock()
UPSTREAM_LOCK = threading.Lock()
LAUNCH_LOCK = threading.Lock()
CORE_META_LOCK = threading.Lock()
CORE_TASK_LOCK = threading.Lock()
MIHOMO_RS_LOCK = threading.Lock()
PROXY_APPLY_LOCK = threading.Lock()
PROXY_APPLY_MEM = {
    "last_ok_start": 0.0,
    "last_ok_end": 0.0,
    "last_db_marker": None,
    "last_status": 0,
    "last_body": b"{}",
    "last_ctype": "application/json",
}

UPSTREAM_CACHE = {"expires": 0.0, "payload": None, "repo": "", "proxy": ""}
CORE_META_CACHE = {
    "mihomo": {"expires": 0.0, "latest": "", "asset_name": "", "download_url": "", "sha256": "", "size": 0},
    "singbox": {"expires": 0.0, "latest": "", "asset_name": "", "download_url": "", "sha256": "", "size": 0},
}
CORE_PROGRESS = {
    "singbox": {"core": "singbox", "status": "idle", "progress": 0, "message": "", "error": ""},
    "mihomo": {"core": "mihomo", "status": "idle", "progress": 0, "message": "", "error": ""},
}
CORE_RUNNING = {"singbox": False, "mihomo": False}
MIHOMO_RS_STATE = {"updating": False, "file_status": {}}

CST = datetime.timezone(datetime.timedelta(hours=8))


# ==============================================================================
# Common Helpers & Security / Auth
# ==============================================================================

def parse_semver(ver):
    m = SEMVER_RE.fullmatch((ver or "").strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def normalize_semver_str(ver):
    t = parse_semver(ver)
    return f"{t[0]}.{t[1]}.{t[2]}" if t else ""


def load_kv_conf(path):
    cfg = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return cfg


def get_installed_pbox_version():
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
    return DEFAULT_PBOX_VERSION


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
        with socket.create_connection(("127.0.0.1", 7890), timeout=0.5):
            return True
    except OSError:
        return False


def get_openers():
    openers = [("direct", LOCAL_NO_PROXY)]
    if local_proxy_alive():
        openers.append(("local-7890", LOCAL_7890_PROXY))
    return openers


def build_candidate_urls(base_urls, proxy_prefix):
    out = []
    seen = set()
    if proxy_prefix:
        for u in base_urls:
            if "github.com/" in u or "raw.githubusercontent.com/" in u:
                pu = f"{proxy_prefix}/{u}"
                if pu not in seen:
                    seen.add(pu)
                    out.append(("proxy", pu))
    for u in base_urls:
        if u not in seen:
            seen.add(u)
            out.append(("direct", u))
    return out


def atomic_write_bytes(dest_path, payload, mode=0o644):
    parent = os.path.dirname(dest_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".pbox-tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            os.fchmod(fh.fileno(), mode)
            if os.geteuid() == 0:
                os.fchown(fh.fileno(), 0, 0)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def extract_request_token(headers):
    auth = (headers.get("Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        tok = auth[7:].strip()
        if tok:
            return tok
    raw_cookie = headers.get("Cookie") or ""
    if raw_cookie:
        try:
            jar = http.cookies.SimpleCookie()
            jar.load(raw_cookie)
            if "p-box-token" in jar and jar["p-box-token"].value:
                return jar["p-box-token"].value.strip()
        except Exception:
            for part in raw_cookie.split(";"):
                k, _, v = part.strip().partition("=")
                if k.strip() == "p-box-token" and v.strip():
                    return v.strip()
    return ""


def record_verified_auth_token(token):
    if not token:
        return
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    payload = json.dumps({"sha256": digest, "expires": time.time() + 900.0}).encode("utf-8")
    try:
        atomic_write_bytes(UPGRADE_AUTH_PATH, payload, mode=0o600)
    except OSError:
        pass


def check_cached_upgrade_auth(token):
    if not token or not os.path.isfile(UPGRADE_AUTH_PATH):
        return False
    try:
        with open(UPGRADE_AUTH_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        if time.time() > float(data.get("expires") or 0):
            return False
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return digest == data.get("sha256")
    except Exception:
        return False


def is_db_auth_disabled():
    if not os.path.isfile(DB_PATH):
        return False
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=3)
        try:
            row = conn.execute("SELECT enabled FROM auth_config WHERE id = 1").fetchone()
            return bool(row and int(row[0] or 0) == 0)
        finally:
            conn.close()
    except Exception:
        return False


def record_loopback_auth(headers):
    auth = (headers.get("Authorization") or "").strip()
    cookie = (headers.get("Cookie") or "").strip()
    if not auth and not cookie:
        return
    now = time.time()
    need_write = False
    with LOOPBACK_AUTH_LOCK:
        if (
            auth != LOOPBACK_AUTH_MEM["authorization"]
            or cookie != LOOPBACK_AUTH_MEM["cookie"]
            or (now - LOOPBACK_AUTH_MEM["updated_at"]) > 120.0
            or not os.path.isfile(LOOPBACK_AUTH_PATH)
        ):
            LOOPBACK_AUTH_MEM["authorization"] = auth
            LOOPBACK_AUTH_MEM["cookie"] = cookie
            LOOPBACK_AUTH_MEM["updated_at"] = now
            need_write = True
        snapshot = dict(LOOPBACK_AUTH_MEM)
    if need_write:
        try:
            atomic_write_bytes(LOOPBACK_AUTH_PATH, json.dumps(snapshot, ensure_ascii=False).encode("utf-8"), mode=0o600)
        except OSError:
            pass


def load_loopback_auth():
    with LOOPBACK_AUTH_LOCK:
        auth = LOOPBACK_AUTH_MEM["authorization"]
        cookie = LOOPBACK_AUTH_MEM["cookie"]
    if auth or cookie:
        return auth, cookie
    if os.path.isfile(LOOPBACK_AUTH_PATH):
        try:
            with open(LOOPBACK_AUTH_PATH, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                auth = str(data.get("authorization") or "").strip()
                cookie = str(data.get("cookie") or "").strip()
                if auth or cookie:
                    with LOOPBACK_AUTH_LOCK:
                        LOOPBACK_AUTH_MEM["authorization"] = auth
                        LOOPBACK_AUTH_MEM["cookie"] = cookie
                        LOOPBACK_AUTH_MEM["updated_at"] = float(data.get("updated_at") or time.time())
                    return auth, cookie
        except Exception:
            pass
    if os.path.isfile(GUARD_STATE_PATH):
        try:
            with open(GUARD_STATE_PATH, encoding="utf-8") as fh:
                gdata = json.load(fh)
            gtok = str((gdata or {}).get("token") or "").strip()
            if gtok:
                return f"Bearer {gtok}", ""
        except Exception:
            pass
    return "", ""


def login_via_guard_conf():
    cfg = load_kv_conf(GUARD_CONF_PATH)
    password = cfg.get("PASS", "").strip()
    if not password or password == "REPLACE_LOCALLY":
        return ""
    user = cfg.get("USER", "").strip() or "admin"
    payload = json.dumps({"username": user, "password": password}).encode("utf-8")
    req = urllib.request.Request(
        PANEL_BACKEND + "/api/auth/login",
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with LOCAL_NO_PROXY.open(req, timeout=8) as resp:
            if resp.status != 200:
                return ""
            raw = json.loads(resp.read(65536).decode("utf-8"))
        if not isinstance(raw, dict):
            return ""
        tok = str(raw.get("token") or (raw.get("data") or {}).get("token") or "").strip()
        if tok:
            record_loopback_auth({"Authorization": f"Bearer {tok}"})
            return tok
    except Exception:
        pass
    return ""


def _read_db_apply_marker():
    if not os.path.isfile(DB_PATH):
        return None
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=2)
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            node_mark = ""
            if "manual_nodes" in tables:
                row = conn.execute(
                    "SELECT COUNT(*), COALESCE(MAX(updated_at), ''), COALESCE(GROUP_CONCAT(server, ','), '') "
                    "FROM manual_nodes WHERE enabled = 1"
                ).fetchone()
                if row:
                    node_mark = f"{row[0]}:{row[1]}:{hashlib.sha1(str(row[2]).encode('utf-8')).hexdigest()[:12]}"
            sched_mark = 0
            if "scheduled_scan_logs" in tables:
                srow = conn.execute(
                    "SELECT COALESCE(MAX(id), 0) FROM scheduled_scan_logs WHERE ended_at IS NOT NULL AND COALESCE(replaced_count, 0) > 0"
                ).fetchone()
                if srow:
                    sched_mark = int(srow[0] or 0)
            return (node_mark, sched_mark)
        finally:
            conn.close()
    except Exception:
        return None


def forward_loopback_proxy_apply():
    def _post_apply(auth_hdr="", cookie_hdr=""):
        hdrs = {"Content-Type": "application/json"}
        if auth_hdr:
            hdrs["Authorization"] = auth_hdr
        if cookie_hdr:
            hdrs["Cookie"] = cookie_hdr
        req = urllib.request.Request(
            PANEL_BACKEND + "/api/proxy/apply",
            data=b"{}",
            method="POST",
            headers=hdrs,
        )
        try:
            with LOCAL_NO_PROXY.open(req, timeout=45) as resp:
                return resp.status, resp.read(), (resp.headers.get("Content-Type") or "application/json")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), (exc.headers.get("Content-Type") or "application/json")
        except Exception as exc:
            err_b = json.dumps({"code": 1, "message": str(exc)}, ensure_ascii=False).encode("utf-8")
            return 502, err_b, "application/json; charset=utf-8"

    with PROXY_APPLY_LOCK:
        now_mono = time.monotonic()
        cur_marker = _read_db_apply_marker()
        if (
            PROXY_APPLY_MEM["last_status"] == 200
            and (now_mono - PROXY_APPLY_MEM["last_ok_end"]) < APPLY_DEDUP_COOLDOWN_SEC
            and cur_marker is not None
            and cur_marker == PROXY_APPLY_MEM["last_db_marker"]
        ):
            return PROXY_APPLY_MEM["last_status"], PROXY_APPLY_MEM["last_body"], PROXY_APPLY_MEM["last_ctype"]

        t_start = time.monotonic()
        marker_before = cur_marker
        auth_hdr, cookie_hdr = load_loopback_auth()
        status, body, ctype = _post_apply(auth_hdr, cookie_hdr)
        if status == 401:
            if (auth_hdr or cookie_hdr) and is_db_auth_disabled():
                status, body, ctype = _post_apply("", "")
            if status == 401:
                tok = login_via_guard_conf()
                if tok:
                    status, body, ctype = _post_apply(f"Bearer {tok}", "")
        if status == 200:
            PROXY_APPLY_MEM["last_ok_start"] = t_start
            PROXY_APPLY_MEM["last_ok_end"] = time.monotonic()
            PROXY_APPLY_MEM["last_db_marker"] = _read_db_apply_marker() or marker_before
            PROXY_APPLY_MEM["last_status"] = status
            PROXY_APPLY_MEM["last_body"] = body
            PROXY_APPLY_MEM["last_ctype"] = ctype
        return status, body, ctype


def _clean_cf_hostname(val):
    if not isinstance(val, str):
        return ""
    h = val.strip().lower().rstrip(".")
    if not h or "/" in h or " " in h:
        return ""
    if ":" in h and not h.startswith("["):
        h = h.split(":", 1)[0]
    try:
        ipaddress.ip_address(h.strip("[]"))
        return ""
    except ValueError:
        pass
    if not PUBLIC_HOSTNAME_RE.fullmatch(h):
        return ""
    if h.endswith((".local", ".lan", ".internal", ".arpa", ".localhost")) or h in CF_SPOOF_SNI_DENYLIST:
        return ""
    return h


def _extract_node_cf_pair(ntype, server, server_port, cfg_obj, share_url=""):
    t = str(ntype or "").strip().lower()
    if t in CF_EXCLUDED_PROTOCOLS:
        return None
    cfg = cfg_obj if isinstance(cfg_obj, dict) else {}
    tls = cfg.get("tls") if isinstance(cfg.get("tls"), dict) else {}
    tr = cfg.get("transport") if isinstance(cfg.get("transport"), dict) else {}
    reality_top = cfg.get("reality") if isinstance(cfg.get("reality"), dict) else {}
    reality_tls = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
    su = str(share_url or "").strip()
    su_low = su.lower()

    if (
        reality_top.get("enabled")
        or reality_tls.get("enabled")
        or str(cfg.get("security") or "").strip().lower() == "reality"
        or cfg.get("reality_enabled")
        or cfg.get("reality_public_key")
        or "security=reality" in su_low
        or "pbk=" in su_low
    ):
        return None

    vmess_meta = {}
    if su_low.startswith("vmess://"):
        b64 = su[8:].strip()
        try:
            pad = b64 + ("=" * ((4 - len(b64) % 4) % 4))
            parsed_vm = json.loads(base64.urlsafe_b64decode(pad.encode("ascii")).decode("utf-8", "ignore"))
            if isinstance(parsed_vm, dict):
                vmess_meta = parsed_vm
        except Exception:
            pass

    qparams = {}
    if "://" in su and "?" in su:
        try:
            qparams = urllib.parse.parse_qs(urllib.parse.urlsplit(su).query)
        except Exception:
            qparams = {}

    tr_type = str(
        tr.get("type")
        or cfg.get("network")
        or cfg.get("net")
        or vmess_meta.get("net")
        or (qparams.get("type") or qparams.get("net") or [""])[0]
        or ""
    ).strip().lower()
    if tr_type not in CF_L7_TRANSPORTS:
        return None

    tls_enabled = bool(
        tls.get("enabled") is True
        or str(cfg.get("security") or "").strip().lower() == "tls"
        or str(vmess_meta.get("tls") or "").strip().lower() == "tls"
        or str((qparams.get("security") or [""])[0]).strip().lower() == "tls"
    )
    if not tls_enabled:
        return None

    hdrs = tr.get("headers") if isinstance(tr.get("headers"), dict) else {}
    raw_tr_host = tr.get("host")
    if isinstance(raw_tr_host, list):
        raw_tr_host = next((x for x in raw_tr_host if isinstance(x, str) and x.strip()), "")

    raw_host = (
        hdrs.get("Host")
        or hdrs.get("host")
        or (raw_tr_host if isinstance(raw_tr_host, str) else "")
        or cfg.get("host")
        or vmess_meta.get("host")
        or (qparams.get("host") or [""])[0]
        or ""
    )
    raw_sni = (
        tls.get("server_name")
        or cfg.get("server_name")
        or cfg.get("sni")
        or cfg.get("servername")
        or vmess_meta.get("sni")
        or (qparams.get("sni") or [""])[0]
        or ""
    )

    host = _clean_cf_hostname(raw_host)
    sni = _clean_cf_hostname(raw_sni)
    srv_host = _clean_cf_hostname(server)
    if not host and sni:
        host = sni
    if not sni and host:
        sni = host
    if not sni and not host and srv_host:
        sni = host = srv_host
    if not sni or not host:
        return None
    insecure = bool(tls.get("insecure") is True or cfg.get("insecure") is True or cfg.get("skip_cert_verify") is True)
    return (sni, host, insecure)


def extract_cf_probe_targets(limit=3):
    primary_order = {}
    sb_outbounds = []
    if os.path.isfile(SINGBOX_MAIN_CFG):
        try:
            with open(SINGBOX_MAIN_CFG, encoding="utf-8") as fh:
                sb_cfg = json.load(fh)
            if isinstance(sb_cfg, dict):
                sb_outbounds = [ob for ob in (sb_cfg.get("outbounds") or []) if isinstance(ob, dict)]
                for ob in sb_outbounds:
                    if ob.get("tag") == "proxy-main" and isinstance(ob.get("outbounds"), list):
                        for idx, tag in enumerate(ob["outbounds"]):
                            if isinstance(tag, str) and tag not in primary_order:
                                primary_order[tag] = idx
        except Exception:
            pass

    candidates = []
    if os.path.isfile(DB_PATH):
        try:
            conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=3)
            try:
                rows = conn.execute(
                    "SELECT name, type, server, server_port, COALESCE(node_group, ''), COALESCE(config, ''), COALESCE(share_url, '') "
                    "FROM manual_nodes WHERE enabled = 1"
                ).fetchall()
            finally:
                conn.close()
            scored_rows = []
            for idx, row in enumerate(rows):
                name, ntype, srv, port, ngroup, cfg_str, su = row
                is_cf_grp = 0 if str(ngroup).strip() == "CF" else 1
                p_rank = primary_order.get(name, 999)
                scored_rows.append((is_cf_grp, p_rank, idx, ntype, srv, port, cfg_str, su))
            scored_rows.sort(key=lambda x: (x[0], x[1], x[2]))
            for _, _, _, ntype, srv, port, cfg_str, su in scored_rows:
                cfg_obj = {}
                if cfg_str:
                    try:
                        cfg_obj = json.loads(cfg_str)
                    except Exception:
                        cfg_obj = {}
                pair = _extract_node_cf_pair(ntype, srv, port, cfg_obj, su)
                if pair:
                    candidates.append(pair)
        except Exception:
            pass

    for ob in sb_outbounds:
        pair = _extract_node_cf_pair(ob.get("type"), ob.get("server"), ob.get("server_port"), ob, "")
        if pair:
            candidates.append(pair)

    targets = []
    seen = set()
    for sni, host, insecure in candidates:
        if (sni, host) not in seen:
            seen.add((sni, host))
            item = {"sni": sni, "host": host}
            if insecure:
                item["insecure"] = True
            targets.append(item)
            if len(targets) >= limit:
                break
    return targets


def is_strict_loopback_request(handler):
    if handler.client_address[0] != "127.0.0.1":
        return False
    if handler.headers.get("X-Real-IP") or handler.headers.get("X-Forwarded-For"):
        return False
    return True


def verify_panel_auth(headers, allow_upgrade_grace=False, cache_token=False):
    tok = extract_request_token(headers)
    req = urllib.request.Request(PANEL_BACKEND + "/api/proxy/status", method="GET")
    for hdr in ("Authorization", "Cookie"):
        val = headers.get(hdr)
        if val:
            req.add_header(hdr, val)
    try:
        with LOCAL_NO_PROXY.open(req, timeout=4) as resp:
            if resp.status == 200:
                record_loopback_auth(headers)
                if cache_token and tok:
                    record_verified_auth_token(tok)
                return True
    except urllib.error.HTTPError as exc:
        if exc.code == 401 and allow_upgrade_grace and check_cached_upgrade_auth(tok):
            return True
        return False
    except Exception:
        if allow_upgrade_grace and (check_cached_upgrade_auth(tok) or is_db_auth_disabled()):
            return True
        return False
    return False


# ==============================================================================
# 1. System Update Settings, Version Check & Self-Upgrade Engine
# ==============================================================================

def get_db_update_settings():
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
                up = str(parsed.get("updateProxy") or "").strip() or "direct"
                return {
                    "autoUpdate": bool(parsed.get("autoUpdate", False)),
                    "updateProxy": up,
                    "customProxy": str(parsed.get("customProxy") or "").strip(),
                }
    except Exception:
        pass
    return defaults


def set_db_update_settings(payload):
    if not isinstance(payload, dict):
        raise ValueError("Invalid JSON object")
    current = get_db_update_settings()
    auto_up = bool(payload.get("autoUpdate", current["autoUpdate"]))
    up_proxy = str(payload.get("updateProxy", current["updateProxy"]) or "").strip() or "direct"
    custom_proxy = str(payload.get("customProxy", current["customProxy"]) or "").strip()
    allowed_ids = {"direct", "ghfast", "gh-proxy", "ghddlc", "cfghproxy", "custom"}
    if up_proxy not in allowed_ids:
        # If caller passed a raw domain/URL, map it cleanly
        if sanitize_proxy_prefix(up_proxy):
            custom_proxy = up_proxy
            up_proxy = "custom"
        else:
            up_proxy = "direct"
    clean = {
        "autoUpdate": auto_up,
        "updateProxy": up_proxy,
        "customProxy": custom_proxy[:256],
    }
    raw_json = json.dumps(clean, ensure_ascii=False)
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        try:
            with conn:
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES ('update_settings', ?, CURRENT_TIMESTAMP) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
                    (raw_json,),
                )
        finally:
            conn.close()
    return clean


def get_effective_update_proxy(override_proxy=None):
    settings = get_db_update_settings()
    if override_proxy is not None and str(override_proxy).strip() != "":
        return sanitize_proxy_prefix(str(override_proxy), settings.get("customProxy", ""))
    if override_proxy == "":
        return ""
    return sanitize_proxy_prefix(settings.get("updateProxy", "direct"), settings.get("customProxy", ""))


def default_pbox_payload(ver=None):
    v = ver or get_installed_pbox_version()
    return {
        "version": v,
        "latest": v,
        "latest_version": v,
        "tag_name": "v" + v,
        "tag": "v" + v,
        "download_url": "",
        "release_notes": "",
        "published_at": "",
        "file_size": 0,
        "sha256": "",
    }


def fetch_upstream_pbox_version(force=False, proxy_override=None, strict=False):
    installed_ver = get_installed_pbox_version()
    base = default_pbox_payload(installed_ver)
    cfg = load_kv_conf(UPSTREAM_CONF)
    enabled = cfg.get("CHECK_UPSTREAM", "1").lower() in ("1", "true", "yes")
    repo = cfg.get("GITHUB_REPO", "").strip() or "zhonglouisweiwei/p-box-current"
    branch = cfg.get("GITHUB_BRANCH", "main").strip() or "main"
    if not enabled or not SAFE_REPO_RE.fullmatch(repo):
        return base

    proxy_prefix = get_effective_update_proxy(proxy_override)
    now = time.time()
    with UPSTREAM_LOCK:
        if (
            not force
            and UPSTREAM_CACHE["payload"]
            and UPSTREAM_CACHE["repo"] == repo
            and UPSTREAM_CACHE["proxy"] == proxy_prefix
            and now < UPSTREAM_CACHE["expires"]
        ):
            return dict(UPSTREAM_CACHE["payload"])

    base_urls = [
        f"https://github.com/{repo}/releases/latest/download/version.json",
        f"https://raw.githubusercontent.com/{repo}/{branch}/version.json",
        f"https://fastly.jsdelivr.net/gh/{repo}@{branch}/version.json",
    ]
    candidates = build_candidate_urls(base_urls, proxy_prefix)
    openers = get_openers()
    local_tuple = parse_semver(installed_ver) or (3, 2, 9)

    fetched = None
    last_err = ""
    for _, url in candidates:
        for opener_name, opener in openers:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
                with opener.open(req, timeout=6) as resp:
                    if resp.status != 200:
                        last_err = f"HTTP {resp.status}"
                        continue
                    raw = json.loads(resp.read(131072).decode("utf-8"))
                if not isinstance(raw, dict):
                    continue
                rver = normalize_semver_str(str(raw.get("version") or raw.get("latest_version") or ""))
                rtuple = parse_semver(rver)
                if not rtuple:
                    continue
                eff_ver = rver if rtuple >= local_tuple else installed_ver
                merged = default_pbox_payload(eff_ver)
                if rtuple >= local_tuple:
                    for key in ("download_url", "sha256", "file_size", "published_at", "release_notes", "assets", "cores"):
                        if key in raw:
                            merged[key] = raw[key]
                    if not merged.get("download_url"):
                        merged["download_url"] = (
                            f"https://github.com/{repo}/releases/download/v{rver}/p-box-{rver}-linux-amd64.tar.gz"
                        )
                fetched = merged
                break
            except Exception as exc:
                last_err = f"{opener_name}: {exc}"
                continue
        if fetched:
            break

    if not fetched and strict:
        raise RuntimeError(f"无法连接上游仓库 {repo} 检查更新 ({last_err or '网络超时'})")

    result = fetched or base
    ttl = 1800.0 if fetched else 300.0
    with UPSTREAM_LOCK:
        UPSTREAM_CACHE["repo"] = repo
        UPSTREAM_CACHE["proxy"] = proxy_prefix
        UPSTREAM_CACHE["payload"] = dict(result)
        UPSTREAM_CACHE["expires"] = time.time() + ttl
    return dict(result)


def is_upgrade_lock_held():
    if not os.path.exists(UPGRADE_LOCK_PATH):
        return False
    fd = os.open(UPGRADE_LOCK_PATH, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def read_upgrade_status():
    default_state = {
        "status": "idle",
        "progress": 0,
        "message": "当前无正在执行的更新任务",
        "error": "",
        "version": "",
        "speed": "",
        "eta": "",
    }
    if not os.path.isfile(UPGRADE_STATUS_PATH):
        return default_state
    try:
        with open(UPGRADE_STATUS_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            return default_state
        status = str(data.get("status") or "idle")
        updated_at = float(data.get("updated_at") or 0.0)
        # If status says in-progress, verify worker lock is still held (after 6s startup grace)
        if status not in ("idle", "completed", "failed") and (time.time() - updated_at > 6.0):
            if not is_upgrade_lock_held():
                failed_state = {
                    "status": "failed",
                    "progress": int(data.get("progress") or 0),
                    "message": "更新失败",
                    "error": "升级守护单元意外退出，当前运行态服务未受破坏，请查看更新日志或重试",
                    "version": str(data.get("version") or ""),
                    "speed": "",
                    "eta": "",
                    "updated_at": time.time(),
                }
                atomic_write_bytes(
                    UPGRADE_STATUS_PATH, json.dumps(failed_state, ensure_ascii=False).encode("utf-8"), 0o644
                )
                data = failed_state
        return {
            "status": str(data.get("status") or "idle"),
            "progress": int(data.get("progress") or 0),
            "message": str(data.get("message") or ""),
            "error": str(data.get("error") or ""),
            "version": str(data.get("version") or ""),
            "speed": str(data.get("speed") or ""),
            "eta": str(data.get("eta") or ""),
        }
    except Exception:
        return default_state


def read_upgrade_logs():
    for path in (UPGRADE_LOG_PATH, PERSIST_UPGRADE_LOG):
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    return fh.read()[-65536:]
            except OSError:
                pass
    return ""


def trigger_web_self_upgrade(req_body, headers):
    with LAUNCH_LOCK:
        if is_upgrade_lock_held():
            return 200, {"code": 1, "message": "系统更新任务正在进行中，请勿重复点击"}
        cur_state = read_upgrade_status()
        if cur_state["status"] not in ("idle", "completed", "failed") and is_upgrade_lock_held():
            return 200, {"code": 1, "message": "系统更新任务正在进行中，请稍候"}

        raw_ver = str((req_body or {}).get("version") or "").strip()
        force_reinstall = bool((req_body or {}).get("force_reinstall", False))
        raw_proxy = (req_body or {}).get("proxy")
        proxy_prefix = get_effective_update_proxy(raw_proxy)

        installed_ver = get_installed_pbox_version()
        if raw_ver:
            target_ver = normalize_semver_str(raw_ver)
            if not target_ver:
                return 200, {"code": 1, "message": f"无效的版本号格式: {raw_ver}"}
        else:
            meta = fetch_upstream_pbox_version(force=True, proxy_override=raw_proxy, strict=True)
            target_ver = normalize_semver_str(meta.get("version") or "")
            if not target_ver:
                return 200, {"code": 1, "message": "无法解析上游最新版本号"}

        if not force_reinstall and (parse_semver(target_ver) <= (parse_semver(installed_ver) or (0, 0, 0))):
            return 200, {
                "code": 1,
                "message": f"当前已是最新版本 (v{installed_ver})，如需覆盖修复请点击「重装」",
            }

        tok = extract_request_token(headers)
        if tok:
            record_verified_auth_token(tok)

        init_state = {
            "status": "downloading",
            "progress": 2,
            "message": f"正在启动独立升级单元并准备获取 v{target_ver}...",
            "error": "",
            "version": target_ver,
            "speed": "",
            "eta": "",
            "updated_at": time.time(),
        }
        atomic_write_bytes(UPGRADE_STATUS_PATH, json.dumps(init_state, ensure_ascii=False).encode("utf-8"), 0o644)

        unit_name = f"pbox-web-upgrade-{int(time.time())}-{os.getpid()}"
        cmd = [
            "/usr/bin/systemd-run",
            f"--unit={unit_name}",
            "--collect",
            "--no-block",
            "--property=Type=exec",
            "--property=KillMode=control-group",
            "--property=TimeoutStartSec=1800",
            "/usr/bin/python3",
            SELF_UPGRADE_BIN,
            "--version",
            target_ver,
            "--proxy",
            proxy_prefix,
        ]
        if force_reinstall:
            cmd.append("--force-reinstall")

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or "systemd-run failed").strip()
            fail_state = dict(init_state, status="failed", progress=0, message="启动升级失败", error=err_msg)
            atomic_write_bytes(UPGRADE_STATUS_PATH, json.dumps(fail_state, ensure_ascii=False).encode("utf-8"), 0o644)
            return 200, {"code": 1, "message": f"启动独立升级服务失败: {err_msg}"}

        return 200, {
            "code": 0,
            "message": "Update started",
            "data": {"status": "downloading", "version": target_ver, "unit": unit_name},
        }


# ==============================================================================
# 2. Sing-Box & Mihomo Core Version Check, Safe Download, Update & Reinstall
# ==============================================================================

def singbox_version():
    try:
        out = subprocess.run([CORES_DIR + "/sing-box", "version"], capture_output=True, text=True, timeout=15)
        m = re.search(r"sing-box version (\S+)", out.stdout + out.stderr)
        return m.group(1).lstrip("v") if m else "0.0.0"
    except Exception:
        return "0.0.0"


def mihomo_version():
    try:
        out = subprocess.run([CORES_DIR + "/mihomo", "-v"], capture_output=True, text=True, timeout=15)
        m = re.search(r"Mihomo Meta v?(\S+)", out.stdout + out.stderr)
        return m.group(1).lstrip("v") if m else "0.0.0"
    except Exception:
        return "0.0.0"


def cpu_supports_avx2():
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="ignore") as fh:
            text = fh.read().lower()
        return "avx2" in text and "bmi2" in text
    except OSError:
        return True


def local_pinned_core_info(core_id):
    if core_id == "singbox":
        cands = sorted(glob.glob(os.path.join(CORE_DOWNLOADS_DIR, "sing-box-pbox-*-linux-amd64.gz")))
        if cands:
            path = cands[-1]
            name = os.path.basename(path)
            m = re.search(r"sing-box-pbox-([\d.]+)-linux-amd64\.gz", name)
            ver = m.group(1) if m else (singbox_version() or "1.12.19")
            return {"version": ver, "asset_name": name, "local_path": path, "size": os.path.getsize(path)}
        cur = singbox_version()
        ver = cur if cur != "0.0.0" else "1.12.19"
        return {"version": ver, "asset_name": f"sing-box-pbox-{ver}-linux-amd64.gz", "local_path": "", "size": 0}
    else:
        cands = sorted(glob.glob(os.path.join(CORE_DOWNLOADS_DIR, "mihomo-linux-amd64-*.gz")))
        if cands:
            path = cands[-1]
            name = os.path.basename(path)
            m = re.search(r"-v?(\d+\.\d+\.\d+)\.gz$", name)
            ver = m.group(1) if m else (mihomo_version() or "1.19.34")
            return {"version": ver, "asset_name": name, "local_path": path, "size": os.path.getsize(path)}
        cur = mihomo_version()
        ver = cur if cur != "0.0.0" else "1.19.34"
        flavor = "v3" if cpu_supports_avx2() else "compatible"
        return {"version": ver, "asset_name": f"mihomo-linux-amd64-{flavor}-v{ver}.gz", "local_path": "", "size": 0}


def resolve_latest_mihomo(force=False):
    now = time.time()
    with CORE_META_LOCK:
        cached = CORE_META_CACHE["mihomo"]
        if not force and cached["latest"] and now < cached["expires"]:
            return dict(cached)

    local_info = local_pinned_core_info("mihomo")
    cur_ver = mihomo_version()
    fallback_ver = cur_ver if cur_ver != "0.0.0" else local_info["version"]
    flavor = "v3" if cpu_supports_avx2() else "compatible"
    asset_re = re.compile(rf"^mihomo-linux-amd64-{flavor}-v?(\d+\.\d+\.\d+)\.gz$")
    compat_re = re.compile(r"^mihomo-linux-amd64-compatible-v?(\d+\.\d+\.\d+)\.gz$")

    result = {
        "latest": fallback_ver,
        "asset_name": local_info["asset_name"],
        "download_url": "",
        "sha256": "",
        "size": local_info["size"],
        "expires": now + 600.0,
    }

    api_url = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
    for _, opener in get_openers():
        try:
            req = urllib.request.Request(
                api_url,
                headers={"User-Agent": UA, "Accept": "application/vnd.github+json"},
            )
            with opener.open(req, timeout=8) as resp:
                if resp.status != 200:
                    continue
                rel = json.loads(resp.read(524288).decode("utf-8"))
            tag_ver = normalize_semver_str(str(rel.get("tag_name") or ""))
            if not tag_ver:
                continue
            chosen = None
            for a in rel.get("assets") or []:
                aname = str(a.get("name") or "")
                if asset_re.fullmatch(aname):
                    chosen = a
                    break
            if not chosen:
                for a in rel.get("assets") or []:
                    aname = str(a.get("name") or "")
                    if compat_re.fullmatch(aname):
                        chosen = a
                        break
            if chosen:
                digest = str(chosen.get("digest") or "")
                sha = digest.split("sha256:", 1)[1].lower() if digest.startswith("sha256:") else ""
                result = {
                    "latest": tag_ver,
                    "asset_name": chosen["name"],
                    "download_url": str(chosen.get("browser_download_url") or ""),
                    "sha256": sha if re.fullmatch(r"[0-9a-f]{64}", sha) else "",
                    "size": int(chosen.get("size") or 0),
                    "expires": time.time() + 1800.0,
                }
                break
        except Exception:
            continue

    with CORE_META_LOCK:
        CORE_META_CACHE["mihomo"] = dict(result)
    return dict(result)


def resolve_latest_singbox(force=False):
    now = time.time()
    with CORE_META_LOCK:
        cached = CORE_META_CACHE["singbox"]
        if not force and cached["latest"] and now < cached["expires"]:
            return dict(cached)

    local_info = local_pinned_core_info("singbox")
    cur_ver = singbox_version()
    fallback_ver = cur_ver if cur_ver != "0.0.0" else local_info["version"]
    result = {
        "latest": fallback_ver,
        "asset_name": local_info["asset_name"] or f"sing-box-pbox-{fallback_ver}-linux-amd64.gz",
        "download_url": "",
        "sha256": "",
        "size": local_info["size"],
        "expires": now + 1800.0,
    }

    # 1. Check if community upstream version.json publishes a newer P-BOX compatible sing-box build
    pbox_meta = fetch_upstream_pbox_version(force=force)
    cores_meta = pbox_meta.get("cores")
    if isinstance(cores_meta, dict) and isinstance(cores_meta.get("singbox"), dict):
        sb_meta = cores_meta["singbox"]
        cver = normalize_semver_str(str(sb_meta.get("version") or ""))
        if cver and (parse_semver(cver) >= (parse_semver(fallback_ver) or (0, 0, 0))):
            result = {
                "latest": cver,
                "asset_name": str(sb_meta.get("name") or f"sing-box-pbox-{cver}-linux-amd64.gz"),
                "download_url": str(sb_meta.get("download_url") or ""),
                "sha256": str(sb_meta.get("sha256") or "").lower(),
                "size": int(sb_meta.get("size") or 0),
                "expires": time.time() + 1800.0,
            }

    # 2. Optional opt-in upstream SagerNet/sing-box mode if explicitly configured in /etc/pbox-core-update.conf
    core_cfg = load_kv_conf(CORE_UPDATE_CONF)
    if core_cfg.get("SINGBOX_SOURCE", "").strip().lower() == "sagernet":
        api_url = "https://api.github.com/repos/SagerNet/sing-box/releases/latest"
        for _, opener in get_openers():
            try:
                req = urllib.request.Request(
                    api_url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"}
                )
                with opener.open(req, timeout=8) as resp:
                    if resp.status != 200:
                        continue
                    rel = json.loads(resp.read(524288).decode("utf-8"))
                tver = normalize_semver_str(str(rel.get("tag_name") or ""))
                if not tver:
                    continue
                target_name = f"sing-box-{tver}-linux-amd64.tar.gz"
                for a in rel.get("assets") or []:
                    if a.get("name") == target_name:
                        digest = str(a.get("digest") or "")
                        sha = digest.split("sha256:", 1)[1].lower() if digest.startswith("sha256:") else ""
                        result = {
                            "latest": tver,
                            "asset_name": target_name,
                            "download_url": str(a.get("browser_download_url") or ""),
                            "sha256": sha if re.fullmatch(r"[0-9a-f]{64}", sha) else "",
                            "size": int(a.get("size") or 0),
                            "expires": time.time() + 1800.0,
                        }
                        break
                break
            except Exception:
                continue

    with CORE_META_LOCK:
        CORE_META_CACHE["singbox"] = dict(result)
    return dict(result)


def get_active_core_type():
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)
        try:
            row = conn.execute("SELECT core_type FROM proxy_profile WHERE id = 1").fetchone()
            if row and row[0]:
                c = row[0].strip().lower()
                if c in ("singbox", "mihomo"):
                    return c
        finally:
            conn.close()
    except Exception:
        pass
    return "singbox"


def build_core_status_payload(force_refresh=False):
    sb_ver = singbox_version()
    mh_ver = mihomo_version()
    sb_installed = sb_ver != "0.0.0" and os.path.isfile(os.path.join(CORES_DIR, "sing-box"))
    mh_installed = mh_ver != "0.0.0" and os.path.isfile(os.path.join(CORES_DIR, "mihomo"))

    sb_meta = resolve_latest_singbox(force=force_refresh)
    mh_meta = resolve_latest_mihomo(force=force_refresh)

    return {
        "currentCore": get_active_core_type(),
        "cores": {
            "mihomo": {
                "name": "Mihomo",
                "version": mh_ver if mh_installed else "",
                "latestVersion": mh_meta["latest"],
                "installed": mh_installed,
                "path": "/opt/p-box/data/cores/mihomo",
                "recommendedAsset": mh_meta["asset_name"],
            },
            "singbox": {
                "name": "sing-box",
                "version": sb_ver if sb_installed else "",
                "latestVersion": sb_meta["latest"],
                "installed": sb_installed,
                "path": "/opt/p-box/data/cores/sing-box",
                "recommendedAsset": sb_meta["asset_name"],
            },
        },
    }


def set_core_progress(core_id, status, progress, message="", error=""):
    with CORE_TASK_LOCK:
        CORE_PROGRESS[core_id] = {
            "core": core_id,
            "status": status,
            "progress": max(0, min(100, int(progress))),
            "message": message,
            "error": error,
        }


def download_stream_with_fallback(url, dest_path, proxy_prefix, core_id, expected_size=0):
    candidates = build_candidate_urls([url], proxy_prefix)
    openers = get_openers()
    errors = []
    for channel, cand_url in candidates:
        for opener_name, opener in openers:
            part = dest_path + ".part"
            try:
                req = urllib.request.Request(cand_url, headers={"User-Agent": UA})
                with opener.open(req, timeout=45) as resp:
                    if resp.status != 200:
                        errors.append(f"{channel}/{opener_name}: HTTP {resp.status}")
                        continue
                    ctype = (resp.headers.get("Content-Type") or "").lower()
                    if "text/html" in ctype:
                        errors.append(f"{channel}/{opener_name}: HTML response")
                        continue
                    total = int(resp.headers.get("Content-Length") or expected_size or 0)
                    got = 0
                    first = True
                    with open(part, "wb") as wf:
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            if first:
                                first = False
                                if len(chunk) >= 2 and chunk[:2] != b"\x1f\x8b":
                                    raise RuntimeError("Invalid gzip header")
                            wf.write(chunk)
                            got += len(chunk)
                            if total > 0:
                                pct = 10 + int(min(1.0, got / total) * 55)
                                set_core_progress(
                                    core_id,
                                    "downloading",
                                    pct,
                                    f"正在下载 {core_id} 核心 ({got / 1048576:.1f} / {total / 1048576:.1f} MB)...",
                                )
                        wf.flush()
                        os.fsync(wf.fileno())
                if got < 1048576:
                    raise RuntimeError(f"核心压缩包体积异常 ({got} bytes)")
                os.replace(part, dest_path)
                return
            except Exception as exc:
                errors.append(f"{channel}/{opener_name}: {exc}")
                if os.path.exists(part):
                    try:
                        os.unlink(part)
                    except OSError:
                        pass
    raise RuntimeError("; ".join(errors[:3]) or "核心下载失败")


def is_elf_x86_64(path):
    if not os.path.isfile(path):
        return False
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(20)
        return len(hdr) >= 20 and hdr[:4] == b"\x7fELF" and hdr[4] == 2 and int.from_bytes(hdr[18:20], "little") == 0x3E
    except OSError:
        return False


def load_mihomo_shim_bytes():
    for cand in (os.path.join(CORES_DIR, "mihomo"), MIHOMO_SHIM_BACKUP_PATH):
        if os.path.isfile(cand):
            try:
                with open(cand, "rb") as fh:
                    raw = fh.read()
                if raw[:2] == b"#!" and b"mihomo-real" in raw:
                    return raw
            except OSError:
                pass
    return MIHOMO_SHIM_BYTES


def acquire_core_install_lock():
    os.makedirs(os.path.dirname(CORE_INSTALL_LOCK_PATH), exist_ok=True)
    fd = os.open(CORE_INSTALL_LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except Exception:
        os.close(fd)
        raise


def release_core_install_lock(fd):
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _panel_request_with_auth(path, method="GET", body_bytes=None, auth_headers=None, timeout=10):
    def _do(hdr_auth="", hdr_cookie=""):
        req = urllib.request.Request(PANEL_BACKEND + path, data=body_bytes, method=method)
        if body_bytes is not None:
            req.add_header("Content-Type", "application/json")
        if hdr_auth:
            req.add_header("Authorization", hdr_auth)
        if hdr_cookie:
            req.add_header("Cookie", hdr_cookie)
        with LOCAL_NO_PROXY.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    ah = (auth_headers or {}).get("Authorization") or ""
    ck = (auth_headers or {}).get("Cookie") or ""
    if not ah and not ck:
        ah, ck = load_loopback_auth()
    try:
        return _do(ah, ck)
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            if (ah or ck) and is_db_auth_disabled():
                return _do("", "")
            tok = login_via_guard_conf()
            if tok:
                return _do(f"Bearer {tok}", "")
        raise


def query_proxy_runtime_status(auth_headers):
    _, payload = _panel_request_with_auth("/api/proxy/status", method="GET", auth_headers=auth_headers, timeout=6)
    data = (payload or {}).get("data")
    if not isinstance(data, dict) or not isinstance(data.get("running"), bool):
        raise RuntimeError("无法获取代理运行状态 (/api/proxy/status)")
    return data


def verify_running_core_after_restart(core_id, expected_ver, auth_headers):
    set_core_progress(core_id, "restarting", 92, f"正在平滑重启并验证 {core_id} 代理核心...")
    _, rbody = _panel_request_with_auth(
        "/api/proxy/restart", method="POST", body_bytes=b"{}", auth_headers=auth_headers, timeout=90
    )
    if isinstance(rbody, dict) and rbody.get("code") not in (None, 0) and rbody.get("success") is False:
        raise RuntimeError(f"重启 {core_id} 返回错误: {rbody.get('message') or rbody.get('error') or rbody}")

    deadline = time.monotonic() + 24.0
    running_ok = False
    while time.monotonic() < deadline:
        time.sleep(1.5)
        st = query_proxy_runtime_status(auth_headers)
        if st.get("running") and str(st.get("coreType") or "").lower() == core_id:
            running_ok = True
            break
    if not running_ok:
        raise RuntimeError(f"{core_id} 重启后未进入运行状态")

    ver_ok = False
    for _ in range(6):
        try:
            req = urllib.request.Request("http://127.0.0.1:9090/version", method="GET")
            with LOCAL_NO_PROXY.open(req, timeout=4) as resp:
                vdata = json.loads(resp.read(16384).decode("utf-8"))
            reported = str((vdata or {}).get("version") or "").split()[-1].lstrip("v")
            if reported == expected_ver:
                ver_ok = True
                break
        except Exception:
            pass
        time.sleep(1.0)
    if expected_ver and not ver_ok:
        raise RuntimeError(f"{core_id} 运行版本校验未通过 (期望 {expected_ver})")

    if local_proxy_alive():
        probe_ok = False
        for _ in range(3):
            try:
                req = urllib.request.Request(
                    "https://www.cloudflare.com/cdn-cgi/trace",
                    headers={"User-Agent": UA},
                )
                with LOCAL_7890_PROXY.open(req, timeout=12) as resp:
                    if resp.status == 200:
                        probe_ok = True
                        break
            except Exception:
                time.sleep(2.0)
        if not probe_ok:
            raise RuntimeError(f"{core_id} 重启后代理连通性自检未通过")


def perform_core_install_worker(core_id, auth_headers, force_reinstall=False):
    workdir = tempfile.mkdtemp(prefix=f"pbox-core-{core_id}-")
    lock_fd = None
    try:
        proxy_prefix = get_effective_update_proxy()
        set_core_progress(core_id, "downloading", 5, f"正在获取 {core_id} 核心版本与下载源...")

        if core_id == "mihomo":
            meta = resolve_latest_mihomo(force=True)
            local_info = local_pinned_core_info("mihomo")
            archive_path = os.path.join(workdir, meta["asset_name"] or "mihomo.gz")

            downloaded_remote = False
            if meta.get("download_url"):
                try:
                    download_stream_with_fallback(
                        meta["download_url"], archive_path, proxy_prefix, "mihomo", expected_size=meta.get("size", 0)
                    )
                    if meta.get("sha256"):
                        h = hashlib.sha256()
                        with open(archive_path, "rb") as rf:
                            while chunk := rf.read(1048576):
                                h.update(chunk)
                        if h.hexdigest().lower() != meta["sha256"]:
                            raise RuntimeError("Mihomo 核心包 SHA-256 校验失败")
                    downloaded_remote = True
                except Exception as dl_exc:
                    if force_reinstall and local_info.get("local_path") and os.path.isfile(local_info["local_path"]):
                        shutil.copyfile(local_info["local_path"], archive_path)
                    else:
                        raise RuntimeError(f"下载 Mihomo 核心失败: {dl_exc}") from dl_exc
            elif local_info.get("local_path") and os.path.isfile(local_info["local_path"]):
                shutil.copyfile(local_info["local_path"], archive_path)
            else:
                raise RuntimeError("未找到可用的 Mihomo 核心下载源")

            set_core_progress("mihomo", "extracting", 72, "正在解压并校验 Mihomo 可执行文件...")
            bin_candidate = os.path.join(workdir, "mihomo-cand")
            with gzip.open(archive_path, "rb") as gz_in, open(bin_candidate, "wb") as bin_out:
                shutil.copyfileobj(gz_in, bin_out)
            os.chmod(bin_candidate, 0o755)
            if not is_elf_x86_64(bin_candidate):
                raise RuntimeError("解压后的 Mihomo 不是有效的 Linux x86_64 ELF 二进制")

            probe = subprocess.run([bin_candidate, "-v"], capture_output=True, text=True, timeout=15)
            m = re.search(r"Mihomo Meta v?(\S+)", probe.stdout + probe.stderr)
            got_ver = m.group(1).lstrip("v") if m else ""
            if probe.returncode != 0 or not got_ver:
                raise RuntimeError("Mihomo 核心运行自检 (-v) 未通过")
            if downloaded_remote and meta.get("latest") and got_ver != meta["latest"]:
                raise RuntimeError(f"Mihomo 版本校验不一致 (期望 {meta['latest']}，实际 {got_ver})")

            if os.path.isfile(MIHOMO_MAIN_CFG) and os.path.getsize(MIHOMO_MAIN_CFG) > 0:
                chk = subprocess.run(
                    [bin_candidate, "-d", DATA_DIR, "-f", MIHOMO_MAIN_CFG, "-t"],
                    capture_output=True,
                    text=True,
                    timeout=45,
                )
                if chk.returncode != 0:
                    raise RuntimeError(f"Mihomo 配置兼容性检查 (-t) 未通过: {(chk.stderr or chk.stdout).strip()[:180]}")

            lock_fd = acquire_core_install_lock()
            st = query_proxy_runtime_status(auth_headers)
            is_active_mihomo = bool(st.get("running") and str(st.get("coreType") or "").lower() == "mihomo")

            set_core_progress("mihomo", "verifying", 85, f"正在原子安装 Mihomo v{got_ver} (保护透明包装层)...")
            shim_path = os.path.join(CORES_DIR, "mihomo")
            real_path = os.path.join(CORES_DIR, "mihomo-real")
            shim_bytes = load_mihomo_shim_bytes()

            if os.path.isfile(shim_path) and not os.path.islink(shim_path) and is_elf_x86_64(shim_path):
                os.chmod(shim_path, 0o755)
                if os.geteuid() == 0:
                    os.chown(shim_path, 0, 0)
                os.replace(shim_path, real_path)

            prev_real_backup = os.path.join(workdir, "mihomo-real.prev")
            has_prev_real = False
            if os.path.isfile(real_path) and is_elf_x86_64(real_path):
                shutil.copy2(real_path, prev_real_backup)
                has_prev_real = True

            try:
                with open(bin_candidate, "rb") as rf:
                    atomic_write_bytes(real_path, rf.read(), mode=0o755)
                atomic_write_bytes(shim_path, shim_bytes, mode=0o755)
                atomic_write_bytes(MIHOMO_SHIM_BACKUP_PATH, shim_bytes, mode=0o755)

                if is_active_mihomo:
                    verify_running_core_after_restart("mihomo", got_ver, auth_headers)
            except Exception as apply_exc:
                if has_prev_real and os.path.isfile(prev_real_backup):
                    with open(prev_real_backup, "rb") as rf:
                        atomic_write_bytes(real_path, rf.read(), mode=0o755)
                    atomic_write_bytes(shim_path, shim_bytes, mode=0o755)
                    if is_active_mihomo:
                        try:
                            _panel_request_with_auth(
                                "/api/proxy/restart",
                                method="POST",
                                body_bytes=b"{}",
                                auth_headers=auth_headers,
                                timeout=60,
                            )
                        except Exception:
                            pass
                raise RuntimeError(f"Mihomo 核心切换失败并已回滚至原核心: {apply_exc}") from apply_exc

            if downloaded_remote and meta.get("asset_name"):
                with open(archive_path, "rb") as rf:
                    atomic_write_bytes(os.path.join(CORE_DOWNLOADS_DIR, meta["asset_name"]), rf.read(), mode=0o644)

            resolve_latest_mihomo(force=True)
            set_core_progress("mihomo", "completed", 100, f"Mihomo v{got_ver} 安装校验完成 (透明包装层完好)")
            return

        # core_id == "singbox" — STRICT SHIM PROTECTION!
        meta = resolve_latest_singbox(force=True)
        local_info = local_pinned_core_info("singbox")
        asset_name = meta.get("asset_name") or local_info["asset_name"] or "sing-box.gz"
        archive_path = os.path.join(workdir, asset_name)

        downloaded_remote = False
        if meta.get("download_url"):
            try:
                download_stream_with_fallback(
                    meta["download_url"], archive_path, proxy_prefix, "singbox", expected_size=meta.get("size", 0)
                )
                if meta.get("sha256"):
                    h = hashlib.sha256()
                    with open(archive_path, "rb") as rf:
                        while chunk := rf.read(1048576):
                            h.update(chunk)
                    if h.hexdigest().lower() != meta["sha256"]:
                        raise RuntimeError("Sing-Box 核心包 SHA-256 校验失败")
                downloaded_remote = True
            except Exception as dl_exc:
                if local_info.get("local_path") and os.path.isfile(local_info["local_path"]):
                    shutil.copyfile(local_info["local_path"], archive_path)
                else:
                    raise RuntimeError(f"下载 Sing-Box 核心失败: {dl_exc}") from dl_exc
        elif local_info.get("local_path") and os.path.isfile(local_info["local_path"]):
            set_core_progress("singbox", "downloading", 40, f"正在加载内置 P-BOX 兼容核心包 ({local_info['asset_name']})...")
            shutil.copyfile(local_info["local_path"], archive_path)
        else:
            raise RuntimeError("未找到可用的 Sing-Box P-BOX 兼容核心包")

        set_core_progress("singbox", "extracting", 70, "正在解压并验证 Sing-Box 核心与网关配置兼容性...")
        bin_candidate = os.path.join(workdir, "sing-box-bin")
        if archive_path.endswith(".tar.gz"):
            with tarfile.open(archive_path, "r:gz") as tf:
                found = False
                for member in tf.getmembers():
                    if member.isfile() and os.path.basename(member.name) == "sing-box":
                        src = tf.extractfile(member)
                        with open(bin_candidate, "wb") as wf:
                            shutil.copyfileobj(src, wf)
                        found = True
                        break
                if not found:
                    raise RuntimeError("Sing-Box 归档中未找到 sing-box 可执行文件")
        else:
            with gzip.open(archive_path, "rb") as gz_in, open(bin_candidate, "wb") as bin_out:
                shutil.copyfileobj(gz_in, bin_out)
        os.chmod(bin_candidate, 0o755)
        if not is_elf_x86_64(bin_candidate):
            raise RuntimeError("解压后的 Sing-Box 不是有效的 Linux x86_64 ELF 二进制")

        probe = subprocess.run([bin_candidate, "version"], capture_output=True, text=True, timeout=15)
        m = re.search(r"sing-box version (\S+)", probe.stdout + probe.stderr)
        got_ver = m.group(1).lstrip("v") if m else ""
        if probe.returncode != 0 or not got_ver:
            raise RuntimeError("Sing-Box 核心运行自检 (version) 未通过")

        # Validate against live singbox-config.json via pbox-cfg-translate.py before committing!
        if os.path.isfile(SINGBOX_MAIN_CFG) and os.path.isfile(CFG_TRANSLATOR):
            translated_cfg = os.path.join(workdir, "translated.json")
            tr_cmd = ["/usr/bin/python3", CFG_TRANSLATOR, SINGBOX_MAIN_CFG, translated_cfg]
            if got_ver == "1.12.19":
                tr_cmd.append("--legacy")
            tr = subprocess.run(tr_cmd, capture_output=True, text=True, timeout=30)
            if tr.returncode != 0:
                raise RuntimeError(f"Sing-Box 配置转换校验失败: {(tr.stderr or tr.stdout).strip()[:160]}")
            chk = subprocess.run(
                [bin_candidate, "check", "-D", "/opt/p-box/data", "-c", translated_cfg],
                capture_output=True,
                text=True,
                timeout=45,
            )
            if chk.returncode != 0:
                raise RuntimeError(f"Sing-Box 配置兼容性检查未通过: {(chk.stderr or chk.stdout).strip()[:180]}")

        lock_fd = acquire_core_install_lock()
        st = query_proxy_runtime_status(auth_headers)
        is_active_sb = bool(st.get("running") and str(st.get("coreType") or "").lower() == "singbox")

        set_core_progress("singbox", "verifying", 86, f"正在安全更新 Sing-Box v{got_ver} (保留透明包装层)...")
        shim_path = os.path.join(CORES_DIR, "sing-box")
        # Ensure we NEVER lose the bash wrapper shim!
        shim_bytes = None
        if os.path.isfile(shim_path):
            with open(shim_path, "rb") as fh:
                cur_bytes = fh.read()
            if cur_bytes[:2] == b"#!":
                shim_bytes = cur_bytes
        if shim_bytes is None and os.path.isfile(SHIM_BACKUP_PATH):
            with open(SHIM_BACKUP_PATH, "rb") as fh:
                cur_bytes = fh.read()
            if cur_bytes[:2] == b"#!":
                shim_bytes = cur_bytes
        if shim_bytes is None:
            raise RuntimeError("未找到 Sing-Box 透明包装脚本 (sing-box-shim.sh)，为保护网关统计已拒绝直接覆盖")

        ptr_path = os.path.join(CORES_DIR, "sing-box-real")
        ver_path = os.path.join(CORES_DIR, "sing-box.version")
        prev_ptr = open(ptr_path, "rb").read() if os.path.isfile(ptr_path) else None
        prev_ver = open(ver_path, "rb").read() if os.path.isfile(ver_path) else None

        real_name = f"sing-box-{got_ver}"
        real_target = os.path.join(CORES_DIR, real_name)
        try:
            with open(bin_candidate, "rb") as rf:
                atomic_write_bytes(real_target, rf.read(), mode=0o755)
            atomic_write_bytes(ptr_path, (real_name + "\n").encode("ascii"), mode=0o644)
            atomic_write_bytes(ver_path, (got_ver + "\n").encode("ascii"), mode=0o644)
            atomic_write_bytes(shim_path, shim_bytes, mode=0o755)
            for checker in glob.glob(os.path.join(CORES_DIR, "sing-box-checker-*")):
                try:
                    os.unlink(checker)
                except OSError:
                    pass
            if is_active_sb:
                verify_running_core_after_restart("singbox", got_ver, auth_headers)
        except Exception as sb_exc:
            if prev_ptr is not None:
                atomic_write_bytes(ptr_path, prev_ptr, mode=0o644)
            if prev_ver is not None:
                atomic_write_bytes(ver_path, prev_ver, mode=0o644)
            atomic_write_bytes(shim_path, shim_bytes, mode=0o755)
            if is_active_sb and prev_ptr is not None:
                try:
                    _panel_request_with_auth(
                        "/api/proxy/restart", method="POST", body_bytes=b"{}", auth_headers=auth_headers, timeout=60
                    )
                except Exception:
                    pass
            raise RuntimeError(f"Sing-Box 核心切换失败并已回滚至原核心: {sb_exc}") from sb_exc

        if downloaded_remote and asset_name.endswith(".gz"):
            with open(archive_path, "rb") as rf:
                atomic_write_bytes(os.path.join(CORE_DOWNLOADS_DIR, asset_name), rf.read(), mode=0o644)

        resolve_latest_singbox(force=True)
        set_core_progress("singbox", "completed", 100, f"Sing-Box v{got_ver} 安全安装完成 (透明包装层完好)")
    except Exception as exc:
        set_core_progress(core_id, "failed", 0, "核心安装失败", error=str(exc))
    finally:
        release_core_install_lock(lock_fd)
        with CORE_TASK_LOCK:
            CORE_RUNNING[core_id] = False
        shutil.rmtree(workdir, ignore_errors=True)


def start_core_install(core_id, headers, force_reinstall=False, sync_mode=False):
    if core_id not in ("singbox", "mihomo"):
        return 400, {"code": 1, "message": f"不支持的核心类型: {core_id}"}
    with CORE_TASK_LOCK:
        if CORE_RUNNING[core_id]:
            return 200, {"code": 0, "message": "Core task already running", "data": dict(CORE_PROGRESS[core_id])}
        CORE_RUNNING[core_id] = True
        CORE_PROGRESS[core_id] = {
            "core": core_id,
            "status": "downloading",
            "progress": 2,
            "message": f"正在准备 {core_id} 核心安装任务...",
            "error": "",
        }
    auth_copy = {k: headers.get(k) for k in ("Authorization", "Cookie") if headers.get(k)}
    if sync_mode:
        perform_core_install_worker(core_id, auth_copy, force_reinstall=force_reinstall)
        with CORE_TASK_LOCK:
            st = dict(CORE_PROGRESS[core_id])
        code = 0 if st["status"] == "completed" else 1
        return 200, {"code": code, "message": st.get("error") or st.get("message") or "done", "data": st}

    t = threading.Thread(
        target=perform_core_install_worker,
        args=(core_id, auth_copy, force_reinstall),
        daemon=True,
    )
    t.start()
    with CORE_TASK_LOCK:
        st = dict(CORE_PROGRESS[core_id])
    return 200, {"code": 0, "message": "Download started", "data": st}


# ==============================================================================
# 3. Sing-Box SagerNet Ruleset Updater
# ==============================================================================

def get_singbox_ruleset_proxy_prefix():
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)
        try:
            row = conn.execute(
                "SELECT proxy_url, custom_proxy_url FROM singbox_ruleset_settings WHERE id = 1"
            ).fetchone()
        finally:
            conn.close()
        if not row:
            return ""
        proxy_url, custom_url = (row[0] or "").strip(), (row[1] or "").strip()
        chosen = custom_url if proxy_url == "custom" else proxy_url
        return sanitize_proxy_prefix(chosen)
    except Exception:
        return ""


def candidate_urls_for_tag(tag, proxy_prefix=""):
    """Official Scheme A sources with proxy-first -> direct GitHub -> jsDelivr fallback."""
    out = []
    if tag in ("geosite-bt", "geosite-private"):
        gh_raw = f"https://raw.githubusercontent.com/star8618/srs-rules/main/compiled/{tag}.srs"
        jsd = f"https://fastly.jsdelivr.net/gh/star8618/srs-rules@main/compiled/{tag}.srs"
        if proxy_prefix:
            out.append(("star8618-proxy", f"{proxy_prefix}/{gh_raw}"))
        out.append(("star8618-jsdelivr", jsd))
        out.append(("star8618-github", gh_raw))
        return out
    if tag.startswith("geosite-"):
        gh_raw = f"https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs"
        jsd = f"https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/{tag}.srs"
        if proxy_prefix:
            out.append(("SagerNet-proxy", f"{proxy_prefix}/{gh_raw}"))
        out.append(("SagerNet-github", gh_raw))
        out.append(("SagerNet-jsdelivr", jsd))
        return out
    if tag.startswith("geoip-"):
        gh_raw = f"https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs"
        jsd = f"https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/{tag}.srs"
        if proxy_prefix:
            out.append(("SagerNet-proxy", f"{proxy_prefix}/{gh_raw}"))
        out.append(("SagerNet-github", gh_raw))
        out.append(("SagerNet-jsdelivr", jsd))
        return out
    raise ValueError(f"Unsupported ruleset tag: {tag}")


def update_last_update_timestamp(ts_iso):
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        try:
            with conn:
                conn.execute("UPDATE singbox_ruleset_settings SET last_update = ? WHERE id = 1", (ts_iso,))
        finally:
            conn.close()


def download_single_tag(tag, proxy_prefix=None, touch_db=True):
    if not SAFE_TAG_RE.fullmatch(tag) or ".." in tag:
        raise ValueError(f"Invalid ruleset tag: {tag}")
    if proxy_prefix is None:
        proxy_prefix = get_singbox_ruleset_proxy_prefix()
    candidates = candidate_urls_for_tag(tag, proxy_prefix)
    openers = get_openers()
    errors = []
    for source_name, url in candidates:
        for opener_name, opener in openers:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with opener.open(req, timeout=25) as resp:
                    if resp.status != 200:
                        errors.append(f"{source_name}/{opener_name}: HTTP {resp.status}")
                        continue
                    payload = resp.read()
                if len(payload) < 12 or payload[:3] != b"SRS":
                    errors.append(f"{source_name}/{opener_name}: invalid SRS header (len={len(payload)})")
                    continue
                target = os.path.join(RULESETS_DIR, f"{tag}.srs")
                atomic_write_bytes(target, payload)
                if os.path.isdir(LEGACY_RULESET_DIR):
                    atomic_write_bytes(os.path.join(LEGACY_RULESET_DIR, f"{tag}.srs"), payload)
                now_iso = datetime.datetime.now(CST).isoformat(timespec="seconds")
                if touch_db:
                    update_last_update_timestamp(now_iso)
                return {
                    "tag": tag,
                    "size": len(payload),
                    "source": f"{source_name}/{opener_name}",
                    "url": url,
                    "updatedAt": now_iso,
                }
            except Exception as exc:
                errors.append(f"{source_name}/{opener_name}: {exc}")
    raise RuntimeError("; ".join(errors[:4]))


def list_configured_srs_tags():
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)
    try:
        rows = conn.execute(
            "SELECT rule_sets FROM singbox_traffic_split_groups ORDER BY sort_order ASC"
        ).fetchall()
    finally:
        conn.close()
    seen = []
    seen_set = set()
    for (rs_json,) in rows:
        if not rs_json:
            continue
        try:
            items = json.loads(rs_json)
        except Exception:
            continue
        if not isinstance(items, list):
            continue
        for tag in items:
            if isinstance(tag, str) and (tag.startswith("geosite-") or tag.startswith("geoip-")) and tag not in seen_set:
                seen_set.add(tag)
                seen.append(tag)
    return seen


def enrich_presets(headers):
    req = urllib.request.Request(PANEL_BACKEND + "/api/singbox-config/rulesets/presets", method="GET")
    for hdr in ("Authorization", "Cookie"):
        val = headers.get(hdr)
        if val:
            req.add_header(hdr, val)
    with LOCAL_NO_PROXY.open(req, timeout=15) as resp:
        status = resp.status
        body = json.loads(resp.read().decode("utf-8"))
    proxy_prefix = get_singbox_ruleset_proxy_prefix()
    data = body.get("data")
    if isinstance(data, list):
        for item in data:
            tag = item.get("tag") or ""
            if not tag:
                continue
            try:
                cands = candidate_urls_for_tag(tag, proxy_prefix)
                item["url"] = cands[0][1]
            except ValueError:
                pass
            fpath = os.path.join(RULESETS_DIR, f"{tag}.srs")
            if os.path.isfile(fpath):
                st = os.stat(fpath)
                item["downloaded"] = st.st_size >= 12
                item["size"] = st.st_size
                item["updatedAt"] = datetime.datetime.fromtimestamp(st.st_mtime, CST).isoformat(timespec="seconds")
                item["path"] = fpath
            else:
                item["downloaded"] = False
                item["size"] = 0
                item["updatedAt"] = ""
                item["path"] = fpath
    return status, body


# ==============================================================================
# 4. Mihomo GeoIP / GeoSite / MMDB & Rule Providers Updater (/api/ruleset/*)
# ==============================================================================

DEFAULT_MIHOMO_PROXIES = ["https://gh-proxy.com", "https://ghproxy.link", "https://ghps.cc"]


def get_mihomo_ruleset_config():
    cfg = {
        "autoUpdate": False,
        "updateInterval": 1,
        "lastUpdate": "",
        "githubProxy": "",
        "githubProxies": list(DEFAULT_MIHOMO_PROXIES),
        "customProxies": [],
    }
    if not os.path.isfile(DB_PATH):
        return cfg
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "ruleset_config" in tables:
                row = conn.execute(
                    "SELECT auto_update, update_interval, last_update, github_proxy FROM ruleset_config WHERE id = 1"
                ).fetchone()
                if row:
                    cfg["autoUpdate"] = bool(row[0])
                    cfg["updateInterval"] = int(row[1] or 1)
                    cfg["lastUpdate"] = str(row[2] or "")
                    gp = str(row[3] or "").strip()
                    cfg["githubProxy"] = "" if "ghfast.top" in gp else gp
            if "settings" in tables:
                srow = conn.execute(
                    "SELECT value FROM settings WHERE key = 'pbox_mihomo_ruleset_config'"
                ).fetchone()
                if srow and srow[0]:
                    saved = json.loads(srow[0])
                    if isinstance(saved, dict):
                        for k in ("autoUpdate", "updateInterval", "githubProxy", "customProxies"):
                            if k in saved:
                                cfg[k] = saved[k]
                        if isinstance(saved.get("githubProxies"), list) and saved["githubProxies"]:
                            cfg["githubProxies"] = saved["githubProxies"]
        finally:
            conn.close()
    except Exception:
        pass
    return cfg


def save_mihomo_ruleset_config(body):
    cur = get_mihomo_ruleset_config()
    if isinstance(body, dict):
        if "autoUpdate" in body:
            cur["autoUpdate"] = bool(body["autoUpdate"])
        if "updateInterval" in body:
            cur["updateInterval"] = max(1, int(body.get("updateInterval") or 1))
        if "githubProxy" in body:
            cur["githubProxy"] = sanitize_proxy_prefix(str(body.get("githubProxy") or ""))
        if isinstance(body.get("customProxies"), list):
            cur["customProxies"] = [str(x).strip() for x in body["customProxies"] if str(x).strip()][:10]
    raw_json = json.dumps(cur, ensure_ascii=False)
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        try:
            with conn:
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES ('pbox_mihomo_ruleset_config', ?, CURRENT_TIMESTAMP) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP",
                    (raw_json,),
                )
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if "ruleset_config" in tables:
                    # Keep Go's broken internal autoUpdateLoop off (0); sidecar/timer handles updates
                    conn.execute(
                        "UPDATE ruleset_config SET auto_update = 0, update_interval = ?, github_proxy = ? WHERE id = 1",
                        (cur["updateInterval"], cur["githubProxy"]),
                    )
        finally:
            conn.close()
    return cur


def touch_mihomo_ruleset_last_update():
    ts = datetime.datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S")
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        try:
            with conn:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if "ruleset_config" in tables:
                    conn.execute("UPDATE ruleset_config SET last_update = ? WHERE id = 1", (ts,))
        finally:
            conn.close()
    return ts


def list_mihomo_geo_files():
    items = []
    with MIHOMO_RS_LOCK:
        fstat = dict(MIHOMO_RS_STATE["file_status"])
    for fname, desc, min_sz in GEO_FILES_META:
        fpath = os.path.join(DATA_DIR, fname)
        url = f"https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/{fname}"
        if os.path.isfile(fpath):
            st = os.stat(fpath)
            mtime = datetime.datetime.fromtimestamp(st.st_mtime, CST).strftime("%Y-%m-%d %H:%M:%S")
            status = fstat.get(fname) or ("completed" if st.st_size >= min_sz else "pending")
            size = st.st_size
        else:
            mtime = ""
            status = fstat.get(fname) or "pending"
            size = 0
        items.append({
            "name": fname,
            "url": url,
            "path": fpath,
            "description": desc,
            "size": size,
            "updatedAt": mtime,
            "status": status,
        })
    return items


def list_mihomo_provider_files(headers):
    req = urllib.request.Request(PANEL_BACKEND + "/api/ruleset/providers", method="GET")
    for hdr in ("Authorization", "Cookie"):
        if headers.get(hdr):
            req.add_header(hdr, headers[hdr])
    items = []
    try:
        with LOCAL_NO_PROXY.open(req, timeout=10) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        if isinstance(raw.get("data"), list):
            items = raw["data"]
    except Exception:
        # Fallback: enumerate existing /opt/p-box/data/ruleset/*
        if os.path.isdir(MIHOMO_RULESET_DIR):
            for fname in sorted(os.listdir(MIHOMO_RULESET_DIR)):
                fpath = os.path.join(MIHOMO_RULESET_DIR, fname)
                if os.path.isfile(fpath):
                    st = os.stat(fpath)
                    items.append({
                        "name": fname,
                        "url": "",
                        "path": fpath,
                        "description": fname,
                        "size": st.st_size,
                        "updatedAt": datetime.datetime.fromtimestamp(st.st_mtime, CST).strftime("%Y-%m-%d %H:%M:%S"),
                        "status": "completed",
                    })
    with MIHOMO_RS_LOCK:
        fstat = dict(MIHOMO_RS_STATE["file_status"])
    for it in items:
        u = str(it.get("url") or "").replace("testingcf.jsdelivr.net", "fastly.jsdelivr.net")
        if u.startswith("https://ghfast.top/"):
            u = u[len("https://ghfast.top/"):]
        it["url"] = u
        fname = str(it.get("name") or "")
        fpath = str(it.get("path") or os.path.join(MIHOMO_RULESET_DIR, fname))
        if os.path.isfile(fpath):
            st = os.stat(fpath)
            it["size"] = st.st_size
            it["updatedAt"] = datetime.datetime.fromtimestamp(st.st_mtime, CST).strftime("%Y-%m-%d %H:%M:%S")
            it["status"] = fstat.get(fname) or ("completed" if st.st_size > 0 else "pending")
        elif fname in fstat:
            it["status"] = fstat[fname]
    return items


def candidate_urls_for_mihomo_item(name, orig_url, proxy_prefix):
    geo_map = {m[0]: m[2] for m in GEO_FILES_META}
    if name in geo_map:
        base_urls = [
            f"https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/{name}",
            f"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/{name}",
            f"https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/{name}",
        ]
        return build_candidate_urls(base_urls, proxy_prefix), geo_map[name]

    clean_u = (orig_url or "").replace("testingcf.jsdelivr.net", "fastly.jsdelivr.net")
    if clean_u.startswith("https://ghfast.top/"):
        clean_u = clean_u[len("https://ghfast.top/"):]
    base_urls = []
    # Derive raw.githubusercontent.com from jsdelivr URL so proxy & direct GitHub both work!
    m = re.match(r"^https?://[^/]*jsdelivr\.net/gh/([^/]+)/([^/@]+)@([^/]+)/(.+)$", clean_u)
    if m:
        owner, repo, ref, rel = m.groups()
        gh_raw = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{rel}"
        jsd = f"https://fastly.jsdelivr.net/gh/{owner}/{repo}@{ref}/{rel}"
        base_urls = [gh_raw, jsd]
    elif clean_u:
        base_urls = [clean_u]
    return build_candidate_urls(base_urls, proxy_prefix), 16


def validate_mihomo_payload(name, payload, min_size):
    if len(payload) < min_size:
        return False, f"file too small ({len(payload)} < {min_size})"
    head_lower = payload[:256].lstrip().lower()
    if head_lower.startswith((b"<!doctype", b"<html", b"<head", b"error code:")):
        return False, "unexpected HTML/error body"
    if name.endswith(".mrs") and payload[:4] != b"(\xb5/\xfd":
        return False, "invalid .mrs zstd magic header"
    if name.endswith(".mmdb") and b"MaxMind.com" not in payload[-131072:]:
        return False, "invalid MaxMind MMDB metadata marker"
    if name.endswith(".dat") and payload[0:1] != b"\n":
        return False, "invalid GeoIP/GeoSite protobuf header"
    return True, ""


def download_mihomo_item(item, proxy_prefix):
    name = str(item.get("name") or "")
    if not SAFE_FILENAME_RE.fullmatch(name) or ".." in name:
        raise ValueError(f"Invalid ruleset filename: {name}")
    dest_path = item.get("path") or os.path.join(MIHOMO_RULESET_DIR, name)
    # Enforce safe destination prefix
    real_dest_dir = os.path.realpath(os.path.dirname(dest_path))
    if real_dest_dir not in (os.path.realpath(DATA_DIR), os.path.realpath(MIHOMO_RULESET_DIR)):
        raise ValueError(f"Forbidden destination directory for {name}")

    candidates, min_size = candidate_urls_for_mihomo_item(name, item.get("url", ""), proxy_prefix)
    if not candidates:
        raise RuntimeError(f"No download URL configured for {name}")

    with MIHOMO_RS_LOCK:
        MIHOMO_RS_STATE["file_status"][name] = "downloading"

    openers = get_openers()
    errors = []
    try:
        for channel, url in candidates:
            for opener_name, opener in openers:
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": UA})
                    with opener.open(req, timeout=60) as resp:
                        if resp.status != 200:
                            errors.append(f"{channel}/{opener_name}: HTTP {resp.status}")
                            continue
                        payload = resp.read(64 * 1048576)
                    ok, reason = validate_mihomo_payload(name, payload, min_size)
                    if not ok:
                        errors.append(f"{channel}/{opener_name}: {reason}")
                        continue
                    atomic_write_bytes(dest_path, payload, mode=0o644)
                    with MIHOMO_RS_LOCK:
                        MIHOMO_RS_STATE["file_status"][name] = "completed"
                    return {"name": name, "size": len(payload), "source": f"{channel}/{opener_name}"}
                except Exception as exc:
                    errors.append(f"{channel}/{opener_name}: {exc}")
        with MIHOMO_RS_LOCK:
            MIHOMO_RS_STATE["file_status"][name] = "failed"
        raise RuntimeError("; ".join(errors[:3]) or f"Failed to update {name}")
    except Exception:
        with MIHOMO_RS_LOCK:
            MIHOMO_RS_STATE["file_status"][name] = "failed"
        raise


def run_mihomo_update_all_worker(items, proxy_prefix):
    try:
        ok_cnt = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            futs = [pool.submit(download_mihomo_item, it, proxy_prefix) for it in items]
            for f in concurrent.futures.as_completed(futs):
                try:
                    f.result()
                    ok_cnt += 1
                except Exception:
                    pass
        if ok_cnt > 0:
            touch_mihomo_ruleset_last_update()
    finally:
        with MIHOMO_RS_LOCK:
            MIHOMO_RS_STATE["updating"] = False


# ==============================================================================
# HTTP Handler
# ==============================================================================

BENIGN_DISCONNECT_ERRORS = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


class QuietHTTPRequestHandler(BaseHTTPRequestHandler):
    def finish(self):
        try:
            super().finish()
        except BENIGN_DISCONNECT_ERRORS:
            pass

    def handle(self):
        try:
            super().handle()
        except BENIGN_DISCONNECT_ERRORS:
            pass


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, BENIGN_DISCONNECT_ERRORS):
            return
        super().handle_error(request, client_address)


class Handler(QuietHTTPRequestHandler):
    def send_json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except BENIGN_DISCONNECT_ERRORS:
            pass

    def read_json_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 131072))
        if not raw:
            return {}
        try:
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def is_external_nginx_request(self):
        return bool(self.headers.get("X-Real-IP"))

    def require_auth(self, allow_upgrade_grace=False, cache_token=False):
        if not self.is_external_nginx_request() and self.client_address[0] == "127.0.0.1":
            return True
        if verify_panel_auth(self.headers, allow_upgrade_grace=allow_upgrade_grace, cache_token=cache_token):
            return True
        self.send_json(401, {"error": "Unauthorized, please login first"})
        return False

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        # 0. Internal loopback endpoints
        if path == "/internal/cf-probe-targets":
            if not is_strict_loopback_request(self):
                self.send_json(403, {"error": "Loopback access only"})
                return
            self.send_json(200, {"targets": extract_cf_probe_targets()})
            return

        if path == "/internal/auth-sync":
            if verify_panel_auth(self.headers, cache_token=True):
                self.send_json(200, {"ok": True})
            else:
                self.send_json(401, {"error": "Unauthorized"})
            return

        # 1. Internal Go loopback version endpoints
        if path.startswith("/singbox/"):
            meta = resolve_latest_singbox(force=("refresh=1" in parsed.query))
            v = meta["latest"]
            self.send_json(200, {"version": v, "latest": v, "latest_version": v, "tag_name": "v" + v, "tag": "v" + v})
            return
        if path.startswith("/mihimo/") or path.startswith("/mihomo/"):
            meta = resolve_latest_mihomo(force=("refresh=1" in parsed.query))
            v = meta["latest"]
            self.send_json(200, {"version": v, "latest": v, "latest_version": v, "tag_name": "v" + v, "tag": "v" + v})
            return
        if path.startswith("/p-box/"):
            force = "refresh=1" in parsed.query
            self.send_json(200, fetch_upstream_pbox_version(force=force))
            return

        # 2. Panel /api/system/info (sync installed version accurately)
        if path == "/api/system/info":
            req = urllib.request.Request(PANEL_BACKEND + "/api/system/info", method="GET")
            for hdr in ("Authorization", "Cookie"):
                if self.headers.get(hdr):
                    req.add_header(hdr, self.headers[hdr])
            try:
                with LOCAL_NO_PROXY.open(req, timeout=8) as resp:
                    status = resp.status
                    body = json.loads(resp.read().decode("utf-8"))
                if status == 200 and (self.headers.get("Authorization") or self.headers.get("Cookie")):
                    verify_panel_auth(self.headers)
                if isinstance(body, dict) and isinstance(body.get("data"), dict):
                    body["data"]["version"] = get_installed_pbox_version()
                self.send_json(status, body)
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                self.send_response(exc.code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except Exception as exc:
                self.send_json(502, {"code": 1, "message": str(exc)})
            return

        # 3. Panel /api/system/update/*
        if path == "/api/system/update/check":
            if not self.require_auth(cache_token=True):
                return
            proxy_arg = qs.get("proxy", [None])[0]
            try:
                meta = fetch_upstream_pbox_version(force=True, proxy_override=proxy_arg, strict=True)
                self.send_json(200, {
                    "code": 0,
                    "message": "success",
                    "data": {
                        "version": meta["version"],
                        "download_url": meta.get("download_url") or "",
                        "release_notes": meta.get("release_notes") or "",
                        "published_at": meta.get("published_at") or "",
                        "file_size": int(meta.get("file_size") or 0),
                        "sha256": meta.get("sha256") or "",
                    },
                })
            except Exception as exc:
                self.send_json(200, {"code": 1, "message": str(exc)})
            return

        if path == "/api/system/update/settings":
            if not self.require_auth(cache_token=True):
                return
            self.send_json(200, {"code": 0, "message": "success", "data": get_db_update_settings()})
            return

        if path == "/api/system/update/status":
            if not self.require_auth(allow_upgrade_grace=True):
                return
            self.send_json(200, {"code": 0, "data": read_upgrade_status()})
            return

        if path == "/api/system/update/logs":
            if not self.require_auth(allow_upgrade_grace=True):
                return
            self.send_json(200, {"code": 0, "data": {"logs": read_upgrade_logs()}})
            return

        # 4. Core Management GET endpoints (/api/core/*)
        if path == "/api/core/status":
            if not self.require_auth():
                return
            self.send_json(200, {"code": 0, "message": "success", "data": build_core_status_payload(force_refresh=False)})
            return

        if path == "/api/core/versions":
            if not self.require_auth():
                return
            sb = resolve_latest_singbox(force=False)["latest"]
            mh = resolve_latest_mihomo(force=False)["latest"]
            self.send_json(200, {"code": 0, "message": "success", "data": {"mihomo": mh, "singbox": sb}})
            return

        m_prog = re.fullmatch(r"/api/core/download/(singbox|mihomo)/progress", path)
        if m_prog:
            if not self.require_auth():
                return
            cid = m_prog.group(1)
            with CORE_TASK_LOCK:
                st = dict(CORE_PROGRESS[cid])
            self.send_json(200, {"code": 0, "message": "success", "data": st})
            return

        # 5. Sing-Box ruleset presets
        if path == "/api/singbox-config/rulesets/presets":
            try:
                status, payload = enrich_presets(self.headers)
                self.send_json(status, payload)
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                self.send_response(exc.code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except Exception as exc:
                self.send_json(500, {"success": False, "error": str(exc)})
            return

        # 6. Mihomo Geo / Ruleset GET endpoints (/api/ruleset/*)
        if path == "/api/ruleset/config":
            if not self.require_auth():
                return
            self.send_json(200, {"code": 0, "message": "success", "data": get_mihomo_ruleset_config()})
            return

        if path == "/api/ruleset/geo":
            if not self.require_auth():
                return
            self.send_json(200, {"code": 0, "message": "success", "data": list_mihomo_geo_files()})
            return

        if path == "/api/ruleset/providers":
            if not self.require_auth():
                return
            self.send_json(200, {"code": 0, "message": "success", "data": list_mihomo_provider_files(self.headers)})
            return

        if path == "/api/ruleset/status":
            if not self.require_auth():
                return
            cfg = get_mihomo_ruleset_config()
            with MIHOMO_RS_LOCK:
                updating = MIHOMO_RS_STATE["updating"]
            self.send_json(200, {
                "code": 0,
                "message": "success",
                "data": {"updating": updating, "lastUpdate": cfg.get("lastUpdate") or ""},
            })
            return

        self.send_json(404, {"code": 404, "error": "Not found"})

    def do_PUT(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path).rstrip("/")
        body = self.read_json_body()

        if path == "/api/system/update/settings":
            if not self.require_auth(cache_token=True):
                return
            try:
                saved = set_db_update_settings(body)
                self.send_json(200, {"code": 0, "message": "success", "data": saved})
            except Exception as exc:
                self.send_json(400, {"code": 1, "message": str(exc)})
            return

        if path == "/api/ruleset/config":
            if not self.require_auth():
                return
            try:
                saved = save_mihomo_ruleset_config(body)
                self.send_json(200, {"code": 0, "message": "success", "data": saved})
            except Exception as exc:
                self.send_json(400, {"code": 1, "message": str(exc)})
            return

        self.send_json(404, {"code": 404, "error": "Not found"})

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path).rstrip("/")
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        body = self.read_json_body()

        # 1. Panel Self-Update / Reinstall
        if path == "/api/system/update":
            if not self.require_auth(cache_token=True):
                return
            try:
                code, resp = trigger_web_self_upgrade(body, self.headers)
                self.send_json(code, resp)
            except Exception as exc:
                self.send_json(200, {"code": 1, "message": str(exc)})
            return

        # 2. Core Management POST endpoints (/api/core/*)
        if path == "/api/core/versions/refresh":
            if not self.require_auth():
                return
            sb = resolve_latest_singbox(force=True)["latest"]
            mh = resolve_latest_mihomo(force=True)["latest"]
            self.send_json(200, {
                "code": 0,
                "message": "Version info refreshed and saved",
                "data": {"mihomo": mh, "singbox": sb},
            })
            return

        m_dl = re.fullmatch(r"/api/core/(download|reinstall)/(singbox|mihomo)", path)
        if m_dl:
            if not self.require_auth():
                return
            action, cid = m_dl.group(1), m_dl.group(2)
            sync_mode = qs.get("sync", ["0"])[0] == "1"
            code, resp = start_core_install(
                cid, self.headers, force_reinstall=(action == "reinstall"), sync_mode=sync_mode
            )
            self.send_json(code, resp)
            return

        # 3. Sing-Box SagerNet Ruleset Updates
        if path in ("/api/singbox-config/rulesets/update", "/api/singbox-config/rulesets/update-all"):
            tags = list_configured_srs_tags()
            proxy_prefix = get_singbox_ruleset_proxy_prefix()
            results = []
            ok_count = 0
            fail_count = 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                future_map = {
                    pool.submit(download_single_tag, tag, proxy_prefix, False): tag
                    for tag in tags
                }
                for fut in concurrent.futures.as_completed(future_map):
                    tag = future_map[fut]
                    try:
                        res = fut.result()
                        results.append(res)
                        ok_count += 1
                    except Exception as exc:
                        results.append({"tag": tag, "error": str(exc)})
                        fail_count += 1
            if ok_count > 0:
                now_iso = datetime.datetime.now(CST).isoformat(timespec="seconds")
                update_last_update_timestamp(now_iso)
            code = 200 if fail_count == 0 else 500
            self.send_json(code, {
                "success": fail_count == 0,
                "message": f"Updated {ok_count}/{len(tags)} rulesets",
                "data": {"updated": ok_count, "failed": fail_count, "total": len(tags), "results": results},
            })
            return

        prefix = "/api/singbox-config/rulesets/update/"
        if path.startswith(prefix):
            tag = path[len(prefix):]
            try:
                info = download_single_tag(tag)
                self.send_json(200, {
                    "success": True,
                    "message": f"{tag} updated ({info['size']} bytes from {info['source']})",
                    "data": info,
                })
            except ValueError as exc:
                self.send_json(400, {"success": False, "error": str(exc)})
            except Exception as exc:
                self.send_json(500, {"success": False, "error": str(exc)})
            return

        # 4. Mihomo Geo / Ruleset Updates (/api/ruleset/update*)
        if path == "/api/ruleset/update":
            if not self.require_auth():
                return
            cfg = get_mihomo_ruleset_config()
            raw_proxy = body.get("githubProxy", cfg.get("githubProxy", ""))
            proxy_prefix = sanitize_proxy_prefix(str(raw_proxy or ""))
            all_items = list_mihomo_geo_files() + list_mihomo_provider_files(self.headers)
            with MIHOMO_RS_LOCK:
                if MIHOMO_RS_STATE["updating"]:
                    self.send_json(200, {"code": 0, "message": "Ruleset update already running"})
                    return
                MIHOMO_RS_STATE["updating"] = True
            t = threading.Thread(
                target=run_mihomo_update_all_worker,
                args=(all_items, proxy_prefix),
                daemon=True,
            )
            t.start()
            self.send_json(200, {"code": 0, "message": "Ruleset update started"})
            return

        rs_prefix = "/api/ruleset/update/"
        if path.startswith(rs_prefix):
            if not self.require_auth():
                return
            name = path[len(rs_prefix):]
            cfg = get_mihomo_ruleset_config()
            raw_proxy = body.get("githubProxy", cfg.get("githubProxy", ""))
            proxy_prefix = sanitize_proxy_prefix(str(raw_proxy or ""))
            candidates = list_mihomo_geo_files() + list_mihomo_provider_files(self.headers)
            target_item = next((it for it in candidates if it.get("name") == name), None)
            if not target_item:
                self.send_json(404, {"code": 1, "message": f"未找到规则文件: {name}"})
                return
            try:
                info = download_mihomo_item(target_item, proxy_prefix)
                touch_mihomo_ruleset_last_update()
                self.send_json(200, {"code": 0, "message": f"{name} updated", "data": info})
            except Exception as exc:
                self.send_json(200, {"code": 1, "message": str(exc)})
            return

        self.send_json(404, {"code": 404, "error": "Not found"})

    def log_message(self, fmt, *args):
        pass


class LoopbackBridgeHandler(QuietHTTPRequestHandler):
    def send_json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except BENIGN_DISCONNECT_ERRORS:
            pass

    def do_GET(self):
        if not is_strict_loopback_request(self):
            self.send_json(403, {"error": "Loopback access only"})
            return
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        if path == "/internal/cf-probe-targets":
            self.send_json(200, {"targets": extract_cf_probe_targets()})
            return
        self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        if not is_strict_loopback_request(self):
            self.send_json(403, {"error": "Loopback access only"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(min(length, 65536))
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path).rstrip("/")
        if path == "/api/proxy/apply":
            status, raw, ctype = forward_loopback_proxy_apply()
            try:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except BENIGN_DISCONNECT_ERRORS:
                pass
            return
        self.send_json(404, {"error": "Not found"})

    def log_message(self, fmt, *args):
        pass


def _load_sched_apply_cursor():
    if not os.path.isfile(SCHED_APPLY_STATE_PATH):
        return None
    try:
        with open(SCHED_APPLY_STATE_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or "last_log_id" not in data:
            return None
        last_id = max(0, int(data.get("last_log_id") or 0))
        applied = sorted({int(x) for x in (data.get("applied_ids") or []) if int(x) > last_id})
        return {"last_log_id": last_id, "applied_ids": applied}
    except Exception:
        return None


def _save_sched_apply_cursor(last_log_id, applied_ids):
    clean_applied = sorted({int(x) for x in applied_ids if int(x) > last_log_id})[-128:]
    payload = {
        "last_log_id": int(last_log_id),
        "applied_ids": clean_applied,
        "updated_at": time.time(),
    }
    try:
        atomic_write_bytes(
            SCHED_APPLY_STATE_PATH,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            mode=0o600,
        )
    except OSError:
        pass
    return {"last_log_id": int(last_log_id), "applied_ids": clean_applied}


def _advance_contiguous_cursor(last_log_id, applied_set, min_inflight, candidate_ids):
    ceiling = (min_inflight - 1) if min_inflight is not None else None
    new_last = last_log_id
    for cid in sorted(candidate_ids):
        if cid <= new_last:
            continue
        if ceiling is not None and cid > ceiling:
            break
        if cid in applied_set:
            new_last = cid
    pruned = {x for x in applied_set if x > new_last}
    return new_last, pruned


def _is_apply_response_ok(status, raw_body):
    if status != 200:
        return False
    if not raw_body:
        return True
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
        if isinstance(parsed, dict):
            if parsed.get("success") is False:
                return False
            if "code" in parsed and parsed["code"] not in (0, 200, None):
                return False
    except Exception:
        pass
    return True


def scheduled_scan_apply_watcher():
    """Auto-apply sing-box config after MultiTaskScheduler updates manual_nodes."""
    state = _load_sched_apply_cursor()
    sleep_sec = 10.0
    while True:
        time.sleep(sleep_sec)
        if not os.path.isfile(DB_PATH):
            sleep_sec = 10.0
            continue
        try:
            conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=3)
            try:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                enabled_tasks = 0
                if "scheduled_scan_tasks" in tables:
                    trow = conn.execute(
                        "SELECT COUNT(*) FROM scheduled_scan_tasks WHERE COALESCE(enabled, 0) != 0"
                    ).fetchone()
                    enabled_tasks = int(trow[0] or 0) if trow else 0

                if "scheduled_scan_logs" not in tables:
                    sleep_sec = 60.0 if enabled_tasks == 0 else 10.0
                    continue

                if_row = conn.execute(
                    "SELECT MIN(id), COUNT(*) FROM scheduled_scan_logs WHERE ended_at IS NULL"
                ).fetchone()
                min_inflight = int(if_row[0]) if (if_row and if_row[0] is not None) else None
                inflight_cnt = int(if_row[1] or 0) if if_row else 0

                if state is None:
                    done_row = conn.execute(
                        "SELECT COALESCE(MAX(id), 0) FROM scheduled_scan_logs WHERE ended_at IS NOT NULL"
                    ).fetchone()
                    max_done = int(done_row[0] or 0) if done_row else 0
                    if min_inflight is not None:
                        base_id = max(0, min_inflight - 1)
                        pre_done = [
                            int(r[0])
                            for r in conn.execute(
                                "SELECT id FROM scheduled_scan_logs WHERE id > ? AND ended_at IS NOT NULL ORDER BY id ASC",
                                (base_id,),
                            ).fetchall()
                        ]
                        state = _save_sched_apply_cursor(base_id, pre_done)
                    else:
                        state = _save_sched_apply_cursor(max_done, [])
                    sleep_sec = 60.0 if (enabled_tasks == 0 and inflight_cnt == 0) else 10.0
                    continue

                rows = conn.execute(
                    "SELECT id, COALESCE(replaced_count, 0) FROM scheduled_scan_logs "
                    "WHERE id > ? AND ended_at IS NOT NULL ORDER BY id ASC",
                    (state["last_log_id"],),
                ).fetchall()
            finally:
                conn.close()

            applied_set = set(state["applied_ids"])
            all_done_ids = [int(r[0]) for r in rows]
            unprocessed = [(int(r[0]), int(r[1] or 0)) for r in rows if int(r[0]) not in applied_set]
            pending_replacements = [rid for rid, rep in unprocessed if rep > 0]

            if pending_replacements:
                status, raw_body, _ = forward_loopback_proxy_apply()
                if _is_apply_response_ok(status, raw_body):
                    for rid, _ in unprocessed:
                        applied_set.add(rid)
                    new_last, applied_set = _advance_contiguous_cursor(
                        state["last_log_id"], applied_set, min_inflight, all_done_ids
                    )
                    state = _save_sched_apply_cursor(new_last, applied_set)
                    pending_replacements = []
                else:
                    # Keep cursor unadvanced so pending replacement retries on next 10s wakeup
                    sleep_sec = 10.0
                    continue
            elif unprocessed:
                for rid, _ in unprocessed:
                    applied_set.add(rid)
                new_last, applied_set = _advance_contiguous_cursor(
                    state["last_log_id"], applied_set, min_inflight, all_done_ids
                )
                state = _save_sched_apply_cursor(new_last, applied_set)
            elif applied_set and (min_inflight is None or min(applied_set) < min_inflight):
                new_last, applied_set = _advance_contiguous_cursor(
                    state["last_log_id"], applied_set, min_inflight, all_done_ids or sorted(applied_set)
                )
                if new_last != state["last_log_id"]:
                    state = _save_sched_apply_cursor(new_last, applied_set)

            if enabled_tasks == 0 and inflight_cnt == 0 and not pending_replacements:
                sleep_sec = 60.0
            else:
                sleep_sec = 10.0
        except Exception:
            sleep_sec = 10.0


if __name__ == "__main__":
    bridge_srv = QuietThreadingHTTPServer(("127.0.0.1", 8666), LoopbackBridgeHandler)
    threading.Thread(target=bridge_srv.serve_forever, daemon=True).start()
    threading.Thread(target=scheduled_scan_apply_watcher, daemon=True).start()
    QuietThreadingHTTPServer(("127.0.0.1", 8099), Handler).serve_forever()
