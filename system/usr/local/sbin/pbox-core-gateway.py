#!/usr/bin/env python3
"""Proxy the pinned P-BOX sing-box fork's Clash API.

Preserve native traffic byte and DNS counters. Rule hits and the panel's
domain ranking use the existing connection sampler.
"""

import http.client
import json
import os
import re
import select
import socket
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

LISTEN = ("127.0.0.1", 9090)
UPSTREAM = ("127.0.0.1", 9091)
STATE_DIR = "/var/lib/pbox-gateway"
STATE_FILE = os.path.join(STATE_DIR, "stats.json")
CUSTOM_PATHS = {"/stats/rules", "/dns/enhanced-stats",
                "/dns/cache", "/dns/cache/entries", "/dns/cache/hit-history"}
DNS_LOG = "/var/log/pbox-core.log"
DNS_ENTRY = re.compile(
    r"dns: (exchanged|cached) (\w+) (\S+?)\.? (\d+) IN \w+ (.*)$")
SAMPLE_INTERVAL = 3
SAVE_INTERVAL = 30
RANKING_LIMIT = 1000
PANEL_RANKING_PATH = "/panel/domain-stats"
PANEL_REALTIME_PATH = "/api/proxy/realtime-stats"
RECOVERY_FILE = "/etc/pbox-traffic-recovery.json"
DIRECT_OUTBOUNDS = {"direct", "cn-direct", "bt-direct", "microsoft-proxy",
                    "apple-proxy", "remote-desktop", "block", "reject"}

lock = threading.Lock()
state_write_lock = threading.Lock()
seen = set()
connection_counters = None
stats = {
    "totalHits": 0,
    "directHits": 0,
    "proxyHits": 0,
    "unmatchedHits": 0,
    "matchedHits": 0,
    "lastUpdated": 0,
    "ruleHits": {},
    "ruleOutbound": {},
    "hostHits": {},
    "domainTraffic": {},
    "appTraffic": {},
    "realtimeRecoveryRetired": False,
    "dns": {"total": 0, "success": 0, "cached": 0, "failed": 0},
    "dnsEntries": [],
    "dnsHistory": [],
    "dnsOffset": 0,
}
dns_offset = 0


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        stats.update({k: v for k, v in data.items() if k in stats})
        stats["hostHits"] = dict(list(stats.get("hostHits", {}).items())[-500:])
    except Exception:
        pass


def save_state():
    try:
        with state_write_lock:
            os.makedirs(STATE_DIR, exist_ok=True)
            with lock:
                snapshot = json.dumps(stats, ensure_ascii=False)
            tmp = STATE_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                os.fchmod(fh.fileno(), 0o600)
                fh.write(snapshot)
            os.replace(tmp, STATE_FILE)
    except Exception as exc:
        print("save failed:", exc, flush=True)


def classify(conn):
    rule = conn.get("rule") or ""
    meta = conn.get("metadata") or {}
    chains = conn.get("chains") or []
    outbound = ""
    if "route(" in rule:
        outbound = rule.split("route(", 1)[1].rstrip(")")
    if not outbound and chains:
        outbound = chains[0]
    rule_tag = rule.split(" => ", 1)[0] if " => " in rule else rule
    unmatched = (not rule) or rule_tag.lower() in ("match", "final") or rule.lower().startswith("match")
    host = meta.get("host") or meta.get("destinationIP") or ""
    return outbound, rule_tag, unmatched, host, meta.get("destinationIP") or ""


def update_rankings(connections):
    global connection_counters
    current = {}
    for connection in connections:
        ident = connection.get("id")
        if not ident or ident in current:
            continue
        metadata = connection.get("metadata") or {}
        upload = max(0, int(connection.get("upload") or 0))
        download = max(0, int(connection.get("download") or 0))
        current[ident] = (upload, download)
        if connection_counters is None:
            continue
        previous = connection_counters.get(ident)
        old_upload, old_download = previous or (0, 0)
        sent = max(0, upload - old_upload)
        received = max(0, download - old_download)
        if not sent and not received:
            continue
        domain = (metadata.get("host") or "").rstrip(".").lower()
        process = metadata.get("process") or metadata.get("processPath") or ""
        app = process.replace(chr(92), "/").rsplit("/", 1)[-1]
        for ranking, label in (("domainTraffic", domain), ("appTraffic", app)):
            if not label:
                continue
            item = stats[ranking].setdefault(
                label, {"upload": 0, "download": 0, "total": 0, "connections": 0})
            item["upload"] += sent
            item["download"] += received
            item["total"] += sent + received
            if previous is None:
                item["connections"] += 1
    connection_counters = current
    for ranking in ("domainTraffic", "appTraffic"):
        table = stats[ranking]
        if len(table) > RANKING_LIMIT:
            top = sorted(table, key=lambda name: table[name]["total"], reverse=True)
            stats[ranking] = {name: table[name] for name in top[:RANKING_LIMIT]}


def rankings_snapshot():
    with lock:
        domains = sorted(stats["domainTraffic"].items(), key=lambda pair: pair[1]["total"], reverse=True)
        apps = sorted(stats["appTraffic"].items(), key=lambda pair: pair[1]["total"], reverse=True)
        return {
            "domains": [dict(item, domain=name) for name, item in domains[:20]],
            "apps": [dict(item, app=name, appName=name, name=name) for name, item in apps[:20]],
        }


def write_json(sock, payload):
    body = json.dumps(payload, ensure_ascii=False).encode()
    sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                 b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                 b"Connection: close\r\n\r\n" + body)


def forward_panel_realtime(reply, method, request_headers):
    headers = {}
    for line in request_headers.split(b"\r\n")[1:]:
        if not line:
            break
        name, _, value = line.partition(b":")
        if name.lower() in (b"authorization", b"cookie"):
            headers[name.decode("ascii")] = value.strip().decode("latin-1")
    conn = http.client.HTTPConnection("127.0.0.1", 8383, timeout=5)
    try:
        conn.request(method, PANEL_REALTIME_PATH, headers=headers)
        upstream = conn.getresponse()
        status, content = upstream.status, upstream.read()
        content_type = upstream.getheader("Content-Type", "application/json")
    finally:
        conn.close()
    if status == 200:
        try:
            response = json.loads(content)
            if response.get("code") == 0:
                if method == "DELETE":
                    with lock:
                        stats["realtimeRecoveryRetired"] = True
                    save_state()
                elif not stats["realtimeRecoveryRetired"]:
                    with open(RECOVERY_FILE, encoding="utf-8") as recovery_file:
                        counters = json.load(recovery_file)
                    data = response["data"]
                    if all(data.get(key, 0) >= entry["minimum"] for key, entry in counters.items()):
                        for key, entry in counters.items():
                            data[key] -= entry["offset"]
                        content = json.dumps(response, ensure_ascii=False).encode()
        except (OSError, KeyError, TypeError, ValueError):
            pass
    head = (f"HTTP/1.1 {status} {http.client.responses.get(status, '')}\r\n"
            f"Content-Type: {content_type}\r\nContent-Length: {len(content)}\r\n"
            "Connection: close\r\n\r\n")
    reply.sendall(head.encode("latin-1") + content)


def sample():
    try:
        with urllib.request.urlopen("http://%s:%d/connections" % UPSTREAM, timeout=5) as resp:
            data = json.loads(resp.read().decode())
    except Exception:
        return
    conns = data.get("connections") or []
    now = int(time.time())
    with lock:
        update_rankings(conns)
        active_ids = set()
        for c in conns:
            cid = c.get("id")
            if not cid or cid in active_ids:
                continue
            active_ids.add(cid)
            if cid in seen:
                continue
            outbound, rule_tag, unmatched, host, ip = classify(c)
            routed = "direct" if outbound in DIRECT_OUTBOUNDS else "proxy"
            stats["totalHits"] += 1
            if not unmatched:
                stats["matchedHits"] += 1
            if routed == "direct":
                stats["directHits"] += 1
            else:
                stats["proxyHits"] += 1
            if unmatched:
                stats["unmatchedHits"] += 1
            if rule_tag:
                stats["ruleHits"][rule_tag] = stats["ruleHits"].get(rule_tag, 0) + 1
                if outbound:
                    stats["ruleOutbound"][rule_tag] = outbound
            if unmatched and host:
                h = stats["hostHits"].setdefault(host, {
                    "count": 0, "firstSeen": now, "lastSeen": now, "ip": ip, "routedTo": routed})
                h["count"] += 1
                h["lastSeen"] = now
                h["ip"] = ip or h.get("ip", "")
                h["routedTo"] = routed
        stats["lastUpdated"] = now
        seen.clear()
        seen.update(active_ids)


def snapshot():
    with lock:
        total = stats["totalHits"] or 1
        top_rules = sorted(stats["ruleHits"].items(), key=lambda kv: kv[1], reverse=True)[:10]
        recent = sorted(stats["hostHits"].items(), key=lambda kv: kv[1]["count"], reverse=True)[:20]
        return {
            "totalHits": stats["totalHits"],
            "directHits": stats["directHits"],
            "proxyHits": stats["proxyHits"],
            "unmatchedHits": stats["unmatchedHits"],
            "matchedHits": stats["totalHits"] - stats["unmatchedHits"],
            "directPercent": stats["directHits"] * 100.0 / total,
            "proxyPercent": stats["proxyHits"] * 100.0 / total,
            "lastUpdated": stats["lastUpdated"] or int(time.time()),
            "ruleHits": dict(stats["ruleHits"]),
            "topRules": [
                {"hitCount": hits, "outbound": stats["ruleOutbound"].get(tag, ""), "ruleTag": tag}
                for tag, hits in top_rules
            ],
            "recentUnmatched": [
                {"count": v["count"], "firstSeen": v["firstSeen"], "lastSeen": v["lastSeen"],
                 "host": host, "ip": v["ip"], "routedTo": v["routedTo"]}
                for host, v in recent
            ],
        }


def dns_snapshot():
    with lock:
        d = stats["dns"]
        total = d["total"] or 1
        sr = d["success"] * 100.0 / total
        hr = d["cached"] * 100.0 / total
        return {
            "total": d["total"], "success": d["success"], "cached": d["cached"],
            "failed": d["failed"], "success_rate": sr, "cache_hit_rate": hr,
            "totalQueries": d["total"], "cachedCount": d["cached"],
            "successRate": sr, "hitRate": hr,
        }


def flush_dns_cache(headers):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for method, path in (("POST", "/cache/dns/flush"), ("DELETE", "/dns/cache")):
        request = urllib.request.Request("http://%s:%d" % UPSTREAM + path,
                                         headers=headers, method=method)
        try:
            with opener.open(request, timeout=5) as response:
                if response.status != 204:
                    raise OSError("unexpected DNS flush response")
                return
        except urllib.error.HTTPError as error:
            if method != "POST" or error.code not in (404, 405):
                raise
            error.close()


def dns_entries():
    now = int(time.time())
    with lock:
        entries = list(stats["dnsEntries"])
    result = {}
    for entry in reversed(entries):
        timestamp = entry["time"]
        expiry = timestamp + entry["ttl"]
        if expiry <= now:
            continue
        key = (entry["domain"], entry["type"], entry["value"])
        if key not in result:
            result[key] = dict(entry, answers=[entry["value"]], typeName=entry["type"],
                               timestamp=timestamp, expireAt=expiry)
    return list(result.values())


def dns_hit_history():
    with lock:
        history = [dict(entry, timestamp=entry["time"]) for entry in reversed(stats["dnsHistory"])
                   if entry["cached"]]
    return history[:100]


def dns_tailer():
    global dns_offset
    while True:
        try:
            if not os.path.exists(DNS_LOG):
                time.sleep(2)
                continue
            size = os.path.getsize(DNS_LOG)
            if size < dns_offset:
                dns_offset = 0
            with open(DNS_LOG, "rb") as fh:
                fh.seek(dns_offset)
                while True:
                    line = fh.readline()
                    if not line:
                        dns_offset = fh.tell()
                        break
                    dns_offset = fh.tell()
                    text = line.decode("utf-8", "replace")
                    if "dns: " not in text or " OPT " in text:
                        continue
                    with lock:
                        d = stats["dns"]
                        if "dns: exchanged " in text:
                            d["total"] += 1
                            d["success"] += 1
                        elif "dns: cached " in text:
                            d["total"] += 1
                            d["success"] += 1
                            d["cached"] += 1
                        elif "dns: exchange failed" in text or "dns: lookup failed" in text:
                            d["total"] += 1
                            d["failed"] += 1
                        stats["dnsOffset"] = dns_offset
                    m = DNS_ENTRY.search(text)
                    if m:
                        kind, rtype, name, ttl, value = m.groups()
                        now = int(time.time())
                        with lock:
                            entries = stats["dnsEntries"]
                            entries.append({"domain": name, "type": rtype, "value": value,
                                            "ttl": int(ttl), "time": now,
                                            "cached": kind == "cached"})
                            del entries[:-200]
                            hist = stats["dnsHistory"]
                            hist.append({"time": now, "domain": name, "type": rtype,
                                         "result": value, "cached": kind == "cached"})
                            del hist[:-200]
        except Exception as exc:
            print("dns tailer error:", exc, flush=True)
        time.sleep(1)


def sampler():
    last_save = 0
    while True:
        try:
            sample()
            if time.time() - last_save > SAVE_INTERVAL:
                save_state()
                last_save = time.time()
        except Exception as exc:
            print("sampler error:", exc, flush=True)
        time.sleep(SAMPLE_INTERVAL)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        try:
            sock.settimeout(30)
            head = b""
            while b"\r\n\r\n" not in head and len(head) < 65536:
                chunk = sock.recv(4096)
                if not chunk:
                    return
                head += chunk
                if b"\r\n" in head and not head.split(b"\r\n", 1)[0].count(b" "):
                    break
            try:
                request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
                parts = request_line.split(" ")
                method = parts[0] if parts else "GET"
                path = parts[1] if len(parts) > 1 else ""
                if os.environ.get("PBOX_GATEWAY_LOG_REQ") == "1":
                    print("REQ", request_line, flush=True)
            except Exception:
                method, path = "GET", ""

            if path.split("?")[0] == PANEL_REALTIME_PATH and method in ("GET", "DELETE"):
                forward_panel_realtime(sock, method, head)
                return

            if path.split("?")[0] == PANEL_RANKING_PATH:
                if method == "GET":
                    write_json(sock, {"code": 0, "data": rankings_snapshot()})
                elif method == "DELETE":
                    with lock:
                        stats["domainTraffic"] = {}
                        stats["appTraffic"] = {}
                    save_state()
                    write_json(sock, {"code": 0, "message": "reset"})
                else:
                    sock.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, DELETE\r\n"
                                 b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                return

            if method == "DELETE" and path.split("?")[0] in CUSTOM_PATHS:
                target = path.split("?")[0]
                if target == "/dns/cache":
                    headers = {}
                    for line in head.split(b"\r\n")[1:]:
                        if not line:
                            break
                        key, _, value = line.partition(b":")
                        if key.lower() == b"authorization":
                            headers["Authorization"] = value.strip().decode("latin-1")
                            break
                    try:
                        flush_dns_cache(headers)
                    except OSError:
                        sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                                     b"Connection: close\r\n\r\n")
                        return
                with lock:
                    if target == "/dns/cache":
                        stats["dnsEntries"] = []
                    elif target.startswith("/dns"):
                        stats["dns"] = {"total": 0, "success": 0, "cached": 0, "failed": 0}
                        stats["dnsEntries"] = []
                        stats["dnsHistory"] = []
                    else:
                        for k in ("totalHits", "directHits", "proxyHits", "unmatchedHits", "matchedHits"):
                            stats[k] = 0
                        stats["ruleHits"] = {}
                        stats["ruleOutbound"] = {}
                        stats["hostHits"] = {}
                body = json.dumps({"code": 0, "message": "reset"}, ensure_ascii=False).encode()
                sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                             b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                             b"Connection: close\r\n\r\n" + body)
                return

            if path.split("?")[0] in CUSTOM_PATHS:
                target = path.split("?")[0]
                if target == "/stats/rules":
                    payload = {"code": 0, "data": snapshot(), "message": "success"}
                elif target == "/dns/cache/entries":
                    payload = {"entries": dns_entries()}
                elif target == "/dns/cache/hit-history":
                    payload = {"history": dns_hit_history()}
                elif target == "/dns/cache":
                    payload = {"size": len(dns_entries())}
                else:
                    payload = dns_snapshot()
                body = json.dumps(payload, ensure_ascii=False).encode()
                sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                             b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                             b"Connection: close\r\n\r\n" + body)
                return

            try:
                upstream = socket.create_connection(UPSTREAM, timeout=3)
            except OSError:
                sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
                             b"Connection: close\r\n\r\n")
                return
            # The raw tunnel cannot inspect later HTTP requests on a reused connection.
            # Close ordinary HTTP after one response, preserving WebSocket upgrades.
            headers, separator, buffered = head.partition(b"\r\n\r\n")
            if separator:
                request_line, *fields = headers.split(b"\r\n")
                connections = set()
                upgrade = False
                forwarded = []
                for field in fields:
                    key, _, value = field.partition(b":")
                    name = key.lower()
                    if name == b"connection":
                        connections.update(item.strip().lower() for item in value.split(b","))
                    else:
                        forwarded.append(field)
                        if name == b"upgrade" and value.strip():
                            upgrade = True
                if not (upgrade and b"upgrade" in connections):
                    forwarded.append(b"Connection: close")
                    head = b"\r\n".join([request_line, *forwarded]) + separator + buffered
            with upstream:
                upstream.sendall(head)
                sock.settimeout(10)
                upstream.settimeout(10)
                peers = {sock: upstream, upstream: sock}
                readable = [sock, upstream]
                while readable:
                    ready, _, _ = select.select(readable, [], [], 300)
                    if not ready:
                        return
                    for source in ready:
                        data = source.recv(65536)
                        destination = peers[source]
                        if data:
                            destination.sendall(data)
                        else:
                            readable.remove(source)
                            destination.shutdown(socket.SHUT_WR)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        except Exception:
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64
    slots = threading.BoundedSemaphore(64)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n"
                                b"Connection: close\r\n\r\n")
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)


if __name__ == "__main__":
    load_state()
    dns_offset = int(stats.get("dnsOffset") or 0)
    threading.Thread(target=sampler, daemon=True).start()
    threading.Thread(target=dns_tailer, daemon=True).start()
    print("gateway listening on %s:%d -> %s:%d" % (LISTEN + UPSTREAM), flush=True)
    Server(LISTEN, Handler).serve_forever()
