#!/usr/bin/env python3
"""P-BOX core updater.

The panel's own core update source (github.com/p-box2025/singboxs and
github.com/p-box2025/mihomos) returns 404, so the "core management" page can no
longer detect or fetch new cores.  This script talks to the upstream projects
directly, validates the candidate against the live sing-box/mihomo config,
installs the underlying real ELF binary while preserving wrapper shims, restarts
the proxy through the panel API when active, and rolls back automatically if the
proxy fails to come up.
"""

import fcntl
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

PANEL = "http://127.0.0.1"
CONF = "/etc/pbox-guard.conf"
CONF_CORE = "/etc/pbox-core-update.conf"
CF_PROBE = "https://www.cloudflare.com/cdn-cgi/trace"
UA = {"User-Agent": "pbox-core-update/1.0", "Accept": "application/vnd.github+json"}
STATE = "/run/pbox-core-update.state"
CORE_INSTALL_LOCK = "/run/pbox-core-install.lock"
MIHOMO_SHIM_BACKUP = "/opt/p-box/scripts/mihomo-shim.sh"
MIHOMO_MAIN_CFG = "/opt/p-box/data/configs/config.yaml"
MIHOMO_DATA_DIR = "/opt/p-box/data"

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

CORES = {
    "sing-box": {
        "repo": "SagerNet/sing-box",
        "path": "/opt/p-box/data/cores/sing-box",
        "asset": re.compile(r"^sing-box-(?P<ver>[\d.]+)-linux-amd64\.tar\.gz$"),
        "version_args": ["version"],
        "version_re": re.compile(r"sing-box version (\S+)"),
        "panel_name": "singbox",
    },
    "mihomo": {
        "repo": "MetaCubeX/mihomo",
        "path": "/opt/p-box/data/cores/mihomo",
        "real_path": "/opt/p-box/data/cores/mihomo-real",
        "asset": re.compile(r"^mihomo-linux-amd64-v3-v?(?P<ver>[\d.]+)\.gz$"),
        "version_args": ["-v"],
        "version_re": re.compile(r"Mihomo Meta (\S+)"),
        "panel_name": "mihomo",
    },
}


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def load_kv(path):
    data = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    data[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    return data


def http_json(url, method="GET", body=None, token=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=dict(UA))
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def gh_latest(repo):
    rel = http_json("https://api.github.com/repos/%s/releases/latest" % repo, timeout=40)
    return rel["tag_name"].lstrip("v"), rel["assets"]


def is_elf_x86_64(path):
    if not os.path.isfile(path):
        return False
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(20)
        return len(hdr) >= 20 and hdr[:4] == b"\x7fELF" and hdr[4] == 2 and int.from_bytes(hdr[18:20], "little") == 0x3E
    except OSError:
        return False


def installed_version(core):
    probe_path = core["path"]
    if core.get("real_path") and os.path.isfile(core["real_path"]) and not os.path.exists(probe_path):
        probe_path = core["real_path"]
    if not os.path.exists(probe_path):
        return None
    try:
        out = subprocess.run([probe_path] + core["version_args"], capture_output=True, text=True, timeout=20)
        text = out.stdout + out.stderr
        m = core["version_re"].search(text)
        return m.group(1).lstrip("v") if m else None
    except Exception as exc:
        log("  version probe failed: %s" % exc)
        return None


def vtuple(v):
    parts = []
    for p in re.split(r"[.\-+]", v):
        parts.append(int(p) if p.isdigit() else 0)
    return tuple(parts + [0, 0, 0])[:3]


def download(url, dest, timeout=900):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as fh:
        shutil.copyfileobj(resp, fh)
    return os.path.getsize(dest)


def extract_binary(name, archive, workdir):
    if archive.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile() and os.path.basename(member.name) == name:
                    src = tf.extractfile(member)
                    dst = os.path.join(workdir, name)
                    with open(dst, "wb") as fh:
                        shutil.copyfileobj(src, fh)
                    return dst
        raise RuntimeError("binary not found in archive")
    if archive.endswith(".gz"):
        dst = os.path.join(workdir, name)
        with gzip.open(archive, "rb") as src, open(dst, "wb") as fh:
            shutil.copyfileobj(src, fh)
        return dst
    raise RuntimeError("unsupported archive: %s" % archive)


def panel_token():
    conf = load_kv(CONF)
    res = http_json(PANEL + "/api/auth/login", "POST",
                    {"username": conf.get("USER", "admin"), "password": conf.get("PASS", "")})
    return res.get("token")


def proxy_status(token):
    try:
        return http_json(PANEL + "/api/proxy/status", token=token).get("data") or {}
    except Exception:
        return {}


def restart_proxy(token):
    try:
        http_json(PANEL + "/api/proxy/restart", "POST", {}, token=token, timeout=120)
        return True
    except Exception as exc:
        log("  restart failed: %s" % exc)
        return False


def cf_ok():
    try:
        out = subprocess.run(
            ["/usr/bin/curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "-x", "http://127.0.0.1:7890", "-m", "20", CF_PROBE],
            capture_output=True, text=True, timeout=40)
        return out.stdout.strip() == "200"
    except Exception:
        return False


def core_version_running(expected):
    try:
        out = subprocess.run(
            ["/usr/bin/curl", "-s", "-m", "10", "http://127.0.0.1:9090/version"],
            capture_output=True, text=True, timeout=20)
        return (out.returncode == 0 and
                json.loads(out.stdout).get("version", "").split()[-1].lstrip("v") == expected)
    except Exception:
        return False


def restart_and_verify(token, core_name, expect_version=None):
    if not restart_proxy(token):
        return False
    for _ in range(12):
        time.sleep(2)
        st = proxy_status(token)
        if st.get("running") and st.get("coreType") == core_name:
            break
    else:
        log("  proxy did not report running with %s" % core_name)
        return False
    if expect_version and not core_version_running(expect_version):
        log("  running core does not report version %s" % expect_version)
        return False
    for _ in range(3):
        if cf_ok():
            return True
        time.sleep(5)
    log("  proxy is running but Cloudflare probe failed")
    return False


def atomic_write(path, writer, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".pbox-core-")
    try:
        with os.fdopen(fd, "wb") as output:
            writer(output)
            os.fchmod(output.fileno(), mode)
            if os.geteuid() == 0:
                os.fchown(output.fileno(), 0, 0)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def atomic_copy(source, destination):
    with open(source, "rb") as original:
        atomic_write(destination, lambda output: shutil.copyfileobj(original, output), 0o755)


def set_pointer(path, data):
    atomic_write(path, lambda output: output.write(data), 0o644)


def load_mihomo_shim_bytes():
    for candidate in (CORES["mihomo"]["path"], MIHOMO_SHIM_BACKUP):
        if os.path.isfile(candidate):
            try:
                with open(candidate, "rb") as fh:
                    raw = fh.read()
                if raw[:2] == b"#!" and b"mihomo-real" in raw:
                    return raw
            except OSError:
                pass
    return MIHOMO_SHIM_BYTES


def acquire_core_lock():
    os.makedirs(os.path.dirname(CORE_INSTALL_LOCK), exist_ok=True)
    fd = os.open(CORE_INSTALL_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd
    except Exception:
        os.close(fd)
        raise


def release_core_lock(fd):
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def update_core(name, core, token, mode, allow_minor, validate_only=False):
    log("== %s" % name)
    current = installed_version(core)
    if not current:
        log("  not installed, skipping")
        return False
    try:
        latest, assets = gh_latest(core["repo"])
    except Exception as exc:
        log("  release lookup failed: %s" % exc)
        return False

    if vtuple(latest) <= vtuple(current):
        log("  up to date (%s, latest %s)" % (current, latest))
        return False

    minor_change = vtuple(latest)[:2] != vtuple(current)[:2]
    log("  update available: %s -> %s%s" % (current, latest, " (minor)" if minor_change else ""))
    if minor_change and not allow_minor and not validate_only:
        log("  minor upgrades disabled by config, skipping")
        return False
    if mode != "auto" and not validate_only:
        log("  mode is %s, not installing" % mode)
        return False

    asset = None
    for a in assets:
        if (match := core["asset"].fullmatch(a["name"])) and match["ver"] == latest:
            asset = a
            break
    if not asset:
        log("  no matching linux-amd64 asset in release")
        return False

    workdir = tempfile.mkdtemp(prefix="pbox-core-")
    archive = os.path.join(workdir, asset["name"])
    lock_fd = None
    backup_real = None
    try:
        digest = asset.get("digest") or ""
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            raise RuntimeError("release asset has no usable SHA-256 digest")
        size = download(asset["browser_download_url"], archive)
        with open(archive, "rb") as downloaded:
            actual = hashlib.file_digest(downloaded, "sha256").hexdigest()
        if size != asset["size"] or actual != digest.partition(":")[2]:
            raise RuntimeError("release asset size or SHA-256 does not match metadata")
        log("  downloaded %s (%d bytes)" % (asset["name"], size))
        newbin = extract_binary(name, archive, workdir)
        os.chmod(newbin, 0o755)
        if not is_elf_x86_64(newbin):
            raise RuntimeError("extracted %s binary is not a valid Linux x86_64 ELF" % name)

        probe = subprocess.run([newbin] + core["version_args"], capture_output=True, text=True, timeout=30)
        m = core["version_re"].search(probe.stdout + probe.stderr)
        got = m.group(1).lstrip("v") if m else None
        if probe.returncode != 0 or got != latest:
            log("  downloaded binary reports %s, expected %s — aborting" % (got, latest))
            return False

        if name == "sing-box":
            translated = os.path.join(workdir, "translated.json")
            tr = subprocess.run(["/usr/bin/python3", "/usr/local/sbin/pbox-cfg-translate.py",
                                 "/opt/p-box/data/configs/singbox-config.json", translated],
                                capture_output=True, text=True, timeout=60)
            if tr.returncode != 0:
                log("  config translation failed: %s" % (tr.stderr or "").strip()[:400])
                return False
            check = subprocess.run([newbin, "check", "-D", "/opt/p-box/data", "-c", translated],
                                   capture_output=True, text=True, timeout=90)
            if check.returncode != 0:
                log("  config check failed with new core, keeping current version:")
                log((check.stderr or check.stdout).strip()[:800])
                return False
            log("  config check passed")
        elif name == "mihomo" and os.path.isfile(MIHOMO_MAIN_CFG) and os.path.getsize(MIHOMO_MAIN_CFG) > 0:
            check = subprocess.run(
                [newbin, "-d", MIHOMO_DATA_DIR, "-f", MIHOMO_MAIN_CFG, "-t"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if check.returncode != 0:
                log("  mihomo config test (-t) failed with new core, keeping current version:")
                log((check.stderr or check.stdout).strip()[:800])
                return False
            log("  mihomo config test (-t) passed")

        if validate_only:
            log("  validate-only: candidate is usable, not installing")
            return False

        lock_fd = acquire_core_lock()

        st = proxy_status(token)
        if not isinstance(st.get("running"), bool) or (st["running"] and not st.get("coreType")):
            raise RuntimeError("cannot determine the active core")
        active = st["running"] and st.get("coreType") == core["panel_name"]
        if active and not cf_ok():
            raise RuntimeError("baseline proxy probe failed; keeping current core")

        path = core["path"]
        if name == "mihomo":
            real_path = core["real_path"]
            shim_bytes = load_mihomo_shim_bytes()
            if os.path.isfile(path) and not os.path.islink(path) and is_elf_x86_64(path):
                os.chmod(path, 0o755)
                if os.geteuid() == 0:
                    os.chown(path, 0, 0)
                os.replace(path, real_path)
            if os.path.isfile(real_path) and is_elf_x86_64(real_path):
                backup_real = os.path.join(workdir, "mihomo-real.prev")
                shutil.copy2(real_path, backup_real)
            atomic_copy(newbin, real_path)
            atomic_write(path, lambda output: output.write(shim_bytes), 0o755)
        else:
            with open(path, "rb") as executable:
                shim = name == "sing-box" and executable.read(2) == b"#!"
            if not shim:
                raise RuntimeError("sing-box wrapper shim missing; refusing to overwrite %s directly" % path)
            pointer = os.path.join(os.path.dirname(path), "sing-box-real")
            with open(pointer, "rb") as original:
                previous = original.read()
            target = path + "-" + latest
            atomic_copy(newbin, target)
            set_pointer(pointer, os.path.basename(target).encode() + b"\n")
            set_pointer(os.path.join(os.path.dirname(path), "sing-box.version"), latest.encode() + b"\n")

        if active:
            try:
                if restart_and_verify(token, core["panel_name"], latest):
                    log("  upgraded and verified: %s %s" % (name, latest))
                    return True
            except Exception as exc:
                log("  new core verification error: %s" % type(exc).__name__)
            if name == "mihomo":
                if backup_real and os.path.isfile(backup_real):
                    atomic_copy(backup_real, core["real_path"])
                atomic_write(path, lambda output: output.write(load_mihomo_shim_bytes()), 0o755)
            else:
                set_pointer(pointer, previous)
                prev_ver = previous.decode("ascii", "ignore").strip().removeprefix("sing-box-")
                if prev_ver:
                    set_pointer(os.path.join(os.path.dirname(path), "sing-box.version"), prev_ver.encode() + b"\n")
            if not restart_and_verify(token, core["panel_name"], current):
                raise RuntimeError("previous core restored on disk but restart verification failed")
            log("  previous core restored and verified: %s %s" % (name, current))
            return False

        log("  %s is not the active core; installed without restart" % name)
        return True
    except Exception as exc:
        if name == "mihomo" and backup_real and os.path.isfile(backup_real):
            try:
                if not is_elf_x86_64(core["real_path"]):
                    atomic_copy(backup_real, core["real_path"])
                atomic_write(core["path"], lambda output: output.write(load_mihomo_shim_bytes()), 0o755)
            except Exception:
                pass
        log("  error: %s" % exc)
        return False
    finally:
        release_core_lock(lock_fd)
        shutil.rmtree(workdir, ignore_errors=True)


def main():
    conf = load_kv(CONF_CORE)
    mode = conf.get("MODE", "check")
    allow_minor = conf.get("ALLOW_MINOR", "1") not in ("0", "false", "no")
    validate_only = "--validate-only" in sys.argv
    token = panel_token() if mode == "auto" and not validate_only else None
    changed = []
    for name, core in CORES.items():
        try:
            if update_core(name, core, token, mode, allow_minor, validate_only):
                changed.append(name)
        except Exception as exc:
            log("%s: unhandled error: %s" % (name, exc))
    log("done, updated: %s" % (", ".join(changed) if changed else "none"))


if __name__ == "__main__":
    main()
