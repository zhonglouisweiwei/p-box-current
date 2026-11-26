#!/usr/bin/env python3
"""Serve the installed core versions in the shape P-BOX expects.

P-BOX queries https://up.pbox.indevs.in/{singbox,mihimo}/version.json for the
latest core version. That endpoint returns 404 since the project was deleted,
so the panel falls back to a deleted GitHub repo and logs two warnings every
time it checks. The binary is patched to point at this local service instead.
"""
import json
import re
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

CORES = "/opt/p-box/data/cores"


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


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path.startswith("/singbox/"):
            ver = singbox_version()
        elif path.startswith("/mihimo/"):
            ver = mihomo_version()
        else:
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps({
            "version": ver,
            "latest": ver,
            "latest_version": ver,
            "tag_name": "v" + ver,
            "tag": "v" + ver,
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8099), Handler).serve_forever()
