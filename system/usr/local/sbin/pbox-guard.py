#!/usr/bin/env python3
"""Check the live proxy and retry enabled subscription refreshes."""

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime

PANEL = "http://127.0.0.1"
PROXY = "http://127.0.0.1:7890"
STATE_FILE = "/run/pbox-guard.state"
CONF = "/etc/pbox-guard.conf"
REFRESH_INTERVAL = 6 * 3600
FAILURE_BACKOFF = 30 * 60
STALE_SECONDS = 26 * 3600
PROBES = (
    ("https://www.cloudflare.com/cdn-cgi/trace", "200"),
    ("https://www.gstatic.com/generate_204", "204"),
)
LOCAL_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def log(message):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), message, flush=True)


class AuthNotConfigured(Exception):
    pass


def load_config():
    result = {}
    try:
        with open(CONF, encoding="utf-8") as config:
            for line in config:
                key, sep, value = line.strip().partition("=")
                if key and sep and not key.startswith("#"):
                    result[key.strip()] = value.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    return result


class Panel:
    def __init__(self, token=None):
        self.token = token

    def request(self, path, method="GET", body=None, authenticate=True, retry=True):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if authenticate and self.token:
            headers["Authorization"] = "Bearer " + self.token
        request = urllib.request.Request(PANEL + path, data=data, headers=headers, method=method)
        try:
            with LOCAL_HTTP.open(request, timeout=45) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code != 401 or not authenticate or not retry:
                raise
        config = load_config()
        password = config.get("PASS", "")
        if not password or password == "REPLACE_LOCALLY":
            raise AuthNotConfigured("PASS not set in /etc/pbox-guard.conf")
        result = self.request("/api/auth/login", "POST",
                              {"username": config.get("USER", "admin"), "password": password},
                              authenticate=False)
        self.token = result.get("token")
        if not self.token:
            raise RuntimeError("panel login failed")
        return self.request(path, method, body, retry=False)


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as state:
            value = json.load(state)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir="/run",
                                     prefix=".pbox-guard.", delete=False) as temporary:
        try:
            json.dump(state, temporary, ensure_ascii=False)
            temporary.close()
            os.replace(temporary.name, STATE_FILE)
        finally:
            if os.path.exists(temporary.name):
                os.unlink(temporary.name)


def proxy_is_reachable():
    for url, expected in PROBES:
        try:
            result = subprocess.run(
                ["/usr/bin/curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                 "--noproxy", "", "-x", PROXY, "--max-time", "10", url],
                capture_output=True, text=True, timeout=12,
            )
            if result.returncode == 0 and result.stdout == expected:
                return True
        except subprocess.TimeoutExpired:
            continue
    return False


def subscription_is_due(subscription, schedule, now, legacy_refresh):
    retry_at = schedule.get("retry_at", 0)
    if retry_at:
        return now >= retry_at
    refreshed = schedule.get("last_success", legacy_refresh)
    if now - refreshed >= REFRESH_INTERVAL:
        return True
    try:
        updated = datetime.fromisoformat(
            (subscription.get("updatedAt") or "").replace("Z", "+00:00")
        ).timestamp()
    except ValueError:
        return False
    return now - updated > STALE_SECONDS and now - refreshed >= FAILURE_BACKOFF


def refresh(panel, subscription):
    for attempt, delay in enumerate((0, 3, 10), start=1):
        if delay:
            time.sleep(delay)
        try:
            result = panel.request("/api/subscriptions/%s/update" % subscription["id"], "POST", {})
            if result.get("code") == 0 or result.get("success") is True:
                return True
            log("subscription %s attempt %d failed (code %s)" %
                (subscription["id"], attempt, result.get("code", "unknown")))
        except (OSError, ValueError) as exc:
            log("subscription %s attempt %d failed (%s)" %
                (subscription["id"], attempt, type(exc).__name__))
    return False


def main():
    state = load_state()
    if not proxy_is_reachable():
        log("live proxy failed both reachability probes; URLTest remains responsible for node selection")
    if "--dry-run" in sys.argv:
        return
    panel = Panel(state.get("token"))
    try:
        result = panel.request("/api/subscriptions")
        subscriptions = result.get("data")
        if not isinstance(subscriptions, list):
            raise RuntimeError("panel returned no subscription list")
        schedules = state.setdefault("subscriptions", {})
        known = set()
        for subscription in subscriptions:
            if not subscription.get("enabled", True):
                continue
            key = str(subscription["id"])
            known.add(key)
            schedule = schedules.setdefault(key, {})
            if not subscription_is_due(subscription, schedule, time.time(), state.get("last_refresh", 0)):
                continue
            if refresh(panel, subscription):
                schedule.clear()
                schedule["last_success"] = time.time()
                log("subscription %s refreshed" % key)
            else:
                schedule["retry_at"] = time.time() + FAILURE_BACKOFF
        state["subscriptions"] = {key: schedules[key] for key in known}
    finally:
        state["token"] = panel.token
        save_state(state)


if __name__ == "__main__":
    try:
        main()
    except AuthNotConfigured:
        log("panel auth is enabled and PASS is empty in /etc/pbox-guard.conf; skipping background subscription refresh")
    except (OSError, RuntimeError, ValueError) as error:
        log("guard failed (%s)" % type(error).__name__)
        sys.exit(1)
