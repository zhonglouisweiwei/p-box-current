#!/usr/bin/env python3
"""Local P-BOX compatibility helper on 127.0.0.1:8099.

1. Serves installed versions for /singbox/version.json, /mihimo/version.json,
   and /p-box/version.json (preventing 404 warnings and dead R2 3.2.5 update traps).
2. Fixes native Sing-Box SagerNet ruleset bugs (Scheme A - Official SagerNet + star8618):
   - Preserves '@' attributes in SagerNet filenames (e.g. geosite-apple@cn.srs,
     fixing Go RuleSetHandler's bug that truncated '@cn' to geosite-apple.srs).
   - Validates SRS binary magic bytes (b"SRS") and writes atomically to
     /opt/p-box/data/singbox/rulesets/<tag>.srs (and syncs /ruleset/<tag>.srs).
   - Serves loopback POST /api/singbox-config/rulesets/update for P-BOX's 03:00
     internal scheduler (which lacks an Authorization header and previously hit 401).
   - Enriches GET /api/singbox-config/rulesets/presets with accurate disk status
     (downloaded, size, updatedAt) and corrected '@' URLs.
"""

import concurrent.futures
import datetime
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CORES = "/opt/p-box/data/cores"
DB_PATH = "/opt/p-box/data/db/p-box.db"
RULESETS_DIR = "/opt/p-box/data/singbox/rulesets"
LEGACY_RULESET_DIR = "/opt/p-box/data/singbox/ruleset"
PANEL_BACKEND = "http://127.0.0.1:8383"
PBOX_VERSION = "3.2.5"
UPSTREAM_CONF = "/etc/pbox-upstream.conf"
SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
UPSTREAM_LOCK = threading.Lock()
UPSTREAM_CACHE = {"expires": 0.0, "payload": None, "repo": ""}
SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9_.!@-]{1,128}$")

def parse_semver(ver):
    m = SEMVER_RE.fullmatch((ver or "").strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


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
    return cfg


def default_pbox_payload(ver=PBOX_VERSION):
    return {
        "version": ver,
        "latest": ver,
        "latest_version": ver,
        "tag_name": "v" + ver,
        "tag": "v" + ver,
    }


def fetch_upstream_pbox_version(force=False):
    base = default_pbox_payload(PBOX_VERSION)
    cfg = load_upstream_conf()
    enabled = cfg.get("CHECK_UPSTREAM", "1").lower() in ("1", "true", "yes")
    repo = cfg.get("GITHUB_REPO", "").strip() or "zhonglouisweiwei/p-box-current"
    branch = cfg.get("GITHUB_BRANCH", "main").strip() or "main"
    if not enabled or not SAFE_REPO_RE.fullmatch(repo):
        return base

    now = time.time()
    with UPSTREAM_LOCK:
        if not force and UPSTREAM_CACHE["payload"] and UPSTREAM_CACHE["repo"] == repo and now < UPSTREAM_CACHE["expires"]:
            return dict(UPSTREAM_CACHE["payload"])

    urls = [
        f"https://raw.githubusercontent.com/{repo}/{branch}/version.json",
        f"https://github.com/{repo}/releases/latest/download/version.json",
        f"https://fastly.jsdelivr.net/gh/{repo}@{branch}/version.json",
        f"https://gh-proxy.com/https://github.com/{repo}/releases/latest/download/version.json",
    ]
    local_tuple = parse_semver(PBOX_VERSION) or (3, 2, 5)
    openers = [
        LOCAL_NO_PROXY,
        urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"})),
    ]
    fetched = None
    for url in urls:
        for opener in openers:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
                with opener.open(req, timeout=4) as resp:
                    if resp.status != 200:
                        continue
                    raw = json.loads(resp.read(65536).decode("utf-8"))
                if not isinstance(raw, dict):
                    continue
                rver_raw = str(raw.get("version") or raw.get("latest_version") or "").lstrip("v").strip()
                rtuple = parse_semver(rver_raw)
                if not rtuple or rtuple < local_tuple:
                    continue
                merged = default_pbox_payload(rver_raw)
                for key in ("download_url", "sha256", "file_size", "published_at", "release_notes", "assets"):
                    if key in raw:
                        merged[key] = raw[key]
                fetched = merged
                break
            except Exception:
                continue
        if fetched:
            break

    result = fetched or base
    ttl = 1800.0 if fetched else 900.0
    with UPSTREAM_LOCK:
        UPSTREAM_CACHE["repo"] = repo
        UPSTREAM_CACHE["payload"] = dict(result)
        UPSTREAM_CACHE["expires"] = time.time() + ttl
    return result

UA = "p-box-ruleset-updater/1.0"
LOCAL_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
DB_LOCK = threading.Lock()
CST = datetime.timezone(datetime.timedelta(hours=8))


def singbox_version():
    try:
        out = subprocess.run([CORES + "/sing-box", "version"], capture_output=True, text=True, timeout=15)
        m = re.search(r"sing-box version (\S+)", out.stdout + out.stderr)
        return m.group(1) if m else "0.0.0"
    except Exception:
        return "0.0.0"


def mihomo_version():
    try:
        out = subprocess.run([CORES + "/mihomo", "-v"], capture_output=True, text=True, timeout=15)
        m = re.search(r"Mihomo Meta v?(\S+)", out.stdout + out.stderr)
        return m.group(1) if m else "0.0.0"
    except Exception:
        return "0.0.0"


def get_proxy_prefix():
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
        chosen = chosen.strip().rstrip("/")
        if not chosen:
            return ""
        if not chosen.startswith(("http://", "https://")):
            chosen = "https://" + chosen
        return chosen
    except Exception:
        return ""


def wrap_github_proxy(raw_url, proxy_prefix):
    if proxy_prefix and "raw.githubusercontent.com" in raw_url:
        return f"{proxy_prefix}/{raw_url}"
    return raw_url


def candidate_urls_for_tag(tag, proxy_prefix=""):
    """Official Scheme A sources: SagerNet (rule-set) + star8618 (bt/private)."""
    if tag in ("geosite-bt", "geosite-private"):
        return [
            ("star8618-jsdelivr", f"https://fastly.jsdelivr.net/gh/star8618/srs-rules@main/compiled/{tag}.srs"),
            ("star8618-github", wrap_github_proxy(
                f"https://raw.githubusercontent.com/star8618/srs-rules/main/compiled/{tag}.srs", proxy_prefix)),
        ]
    if tag.startswith("geosite-"):
        return [
            ("SagerNet-github", wrap_github_proxy(
                f"https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/{tag}.srs", proxy_prefix)),
            ("SagerNet-jsdelivr", f"https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/{tag}.srs"),
        ]
    if tag.startswith("geoip-"):
        return [
            ("SagerNet-github", wrap_github_proxy(
                f"https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/{tag}.srs", proxy_prefix)),
            ("SagerNet-jsdelivr", f"https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/{tag}.srs"),
        ]
    raise ValueError(f"Unsupported ruleset tag: {tag}")


def atomic_write_bytes(dest_path, payload):
    parent = os.path.dirname(dest_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".srs-tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            os.fchmod(fh.fileno(), 0o644)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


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
        proxy_prefix = get_proxy_prefix()
    candidates = candidate_urls_for_tag(tag, proxy_prefix)
    errors = []
    for source_name, url in candidates:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=30) as resp:
                if resp.status != 200:
                    errors.append(f"{source_name}: HTTP {resp.status}")
                    continue
                payload = resp.read()
            if len(payload) < 12 or payload[:3] != b"SRS":
                errors.append(f"{source_name}: invalid SRS header (len={len(payload)})")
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
                "source": source_name,
                "url": url,
                "updatedAt": now_iso,
            }
        except Exception as exc:
            errors.append(f"{source_name}: {exc}")
    raise RuntimeError("; ".join(errors))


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
    proxy_prefix = get_proxy_prefix()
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


class Handler(BaseHTTPRequestHandler):
    def send_json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.unquote(self.path.split("?", 1)[0])
        if path.startswith("/singbox/"):
            ver = singbox_version()
        elif path.startswith("/mihimo/"):
            ver = mihomo_version()
        elif path.startswith("/p-box/"):
            force = "refresh=1" in self.path
            self.send_json(200, fetch_upstream_pbox_version(force=force))
            return
        elif path == "/api/singbox-config/rulesets/presets":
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
        else:
            self.send_response(404)
            self.end_headers()
            return

        self.send_json(200, {
            "version": ver,
            "latest": ver,
            "latest_version": ver,
            "tag_name": "v" + ver,
            "tag": "v" + ver,
        })

    def do_POST(self):
        # Drain any small request body cleanly
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(min(length, 65536))
        path = urllib.parse.unquote(self.path.split("?", 1)[0]).rstrip("/")

        if path in ("/api/singbox-config/rulesets/update", "/api/singbox-config/rulesets/update-all"):
            tags = list_configured_srs_tags()
            proxy_prefix = get_proxy_prefix()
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

        self.send_json(404, {"success": False, "error": "Not found"})

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8099), Handler).serve_forever()
