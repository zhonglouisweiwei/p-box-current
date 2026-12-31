#!/usr/bin/env python3
"""Rewrite a P-BOX generated sing-box config so sing-box 1.12/1.13+ accepts it.

Changes, all idempotent:
  * drop DNS options removed in 1.13/1.14 (concurrent*, fallback_*)
  * failover outbound -> urltest with an active health check
  * drop shadowsocks outbounds that still carry ws transport/tls (removed in 1.13)
  * when a custom steam-cdn-direct route is configured, inject domestic DNS rules
    using the host physical default IPv4 gateway from /proc/net/route (fallback 223.5.5.5)
"""
import json
import os
import socket
import struct
import sys

HEALTH_URL = "https://www.cloudflare.com/cdn-cgi/trace"

STEAM_API_DOMAINS = [
    "api.steampowered.com",
]

STEAM_CDN_DIRECT_DOMAINS = [
    "xz.pphimalayanrt.com",
    "dl.steam.clngaa.com",
    "st.dl.bscstorage.net",
    "st.dl.pinyuncloud.com",
    "dl.steam.ksyna.com",
    "client-update.queniuqe.com",
    "lv.queniujq.cn",
    "gstore.val.manlaxy.com",
    "steampowered.com.8686c.com",
    "steamstatic.com.8686c.com",
    "wmsjsteam.com",
    "csgo.wmsj.cn",
    "dota2.wmsj.cn",
    "alibaba.cdn.steampipe.steamcontent.com",
    "lancache.steamcontent.com",
]

STEAM_CDN_DIRECT_SUFFIXES = [
    "steamcontent.com",
    "steamchina.com",
    "st.dl.eccdnx.com",
    "st.dl.bscstorage.net",
    "st.dl.pinyuncloud.com",
    "dl.steam.clngaa.com",
    "cm.steampowered.com",
    "steamserver.net",
]


def detect_physical_gateway_dns():
    try:
        with open("/proc/net/route", encoding="utf-8") as fh:
            for idx, line in enumerate(fh):
                if idx == 0:
                    continue
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                iface, dest, gw_hex, flags_hex = parts[0], parts[1], parts[2], parts[3]
                if iface.startswith(("p-box", "tun", "utun", "wg", "lo", "docker", "virbr")):
                    continue
                if dest == "00000000" and gw_hex != "00000000" and (int(flags_hex, 16) & 0x2):
                    ip_str = socket.inet_ntoa(struct.pack("<I", int(gw_hex, 16)))
                    if ip_str and not ip_str.startswith("127."):
                        return ip_str
    except Exception:
        pass
    return "223.5.5.5"


def has_steam_cdn_direct_rule(cfg):
    rules = (cfg.get("route") or {}).get("rules")
    if isinstance(rules, list):
        for r in rules:
            if isinstance(r, dict) and r.get("outbound") == "steam-cdn-direct":
                return True
    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("tag") == "steam-cdn-direct":
            return True
    return False


def inject_steam_dns(cfg):
    if not has_steam_cdn_direct_rule(cfg):
        return
    dns = cfg.get("dns")
    if not isinstance(dns, dict):
        return
    servers = dns.get("servers")
    if not isinstance(servers, list):
        return

    gw_dns = detect_physical_gateway_dns()
    server_tags = {s.get("tag") for s in servers if isinstance(s, dict)}
    if "dns-steam-api" not in server_tags:
        servers.append({
            "type": "udp",
            "tag": "dns-steam-api",
            "detour": "direct",
            "server": "180.76.76.76",
        })
    if "dns-steam-cn" not in server_tags:
        servers.append({
            "type": "udp",
            "tag": "dns-steam-cn",
            "detour": "direct",
            "server": gw_dns,
        })

    rules = dns.get("rules")
    if not isinstance(rules, list):
        rules = []
        dns["rules"] = rules

    filtered = [
        r for r in rules
        if not (isinstance(r, dict) and r.get("server") in ("dns-steam-api", "dns-steam-cn"))
    ]
    steam_rules = [
        {
            "domain": STEAM_API_DOMAINS,
            "server": "dns-steam-api",
        },
        {
            "domain": STEAM_CDN_DIRECT_DOMAINS,
            "domain_suffix": STEAM_CDN_DIRECT_SUFFIXES,
            "server": "dns-steam-cn",
        },
    ]

    insert_idx = 0
    for i, r in enumerate(filtered):
        if isinstance(r, dict) and r.get("server") == "dns-local":
            insert_idx = i + 1
    filtered[insert_idx:insert_idx] = steam_rules
    dns["rules"] = filtered


def main(src, dst):
    with open(src, encoding="utf-8") as fh:
        cfg = json.load(fh)

    dns = cfg.get("dns")
    if isinstance(dns, dict):
        for key in ("concurrent", "concurrent_count", "fallback_servers",
                    "fallback_filter", "fallback_threshold"):
            dns.pop(key, None)

    inject_steam_dns(cfg)

    dropped = set()
    outbounds = []
    for ob in cfg.get("outbounds", []):
        if ob.get("type") == "shadowsocks" and ("transport" in ob or "tls" in ob):
            dropped.add(ob.get("tag"))
            print("P-BOX translation: omitted unsupported Shadowsocks outbound %r" % ob.get("tag"), file=sys.stderr)
            continue
        outbounds.append(ob)

    for ob in outbounds:
        kind = ob.get("type")
        if kind == "failover":
            ob["type"] = "urltest"
            for key in ("max_failures", "recovery_interval", "connect_timeout",
                        "node_switch_webhook", "all_nodes_failed_webhook"):
                ob.pop(key, None)
            ob["url"] = HEALTH_URL
            ob["interval"] = "1m"
            ob["tolerance"] = 100
            ob["idle_timeout"] = "30m"
        if kind in ("failover", "selector", "loadbalance", "urltest"):
            configured = ob.get("outbounds", [])
            members = [tag for tag in configured if tag not in dropped]
            if configured and not members:
                raise ValueError("all outbounds in group %r are incompatible" % ob.get("tag"))
            if "outbounds" in ob:
                ob["outbounds"] = members

    cfg["outbounds"] = outbounds

    # P-BOX expects the core API on 127.0.0.1:9090; that port is served by the
    # compatibility gateway, which forwards to the core on 9091.
    exp = cfg.get("experimental")
    if os.path.realpath(src) == "/opt/p-box/data/configs/singbox-config.json" and isinstance(exp, dict):
        ca = exp.get("clash_api")
        if isinstance(ca, dict):
            ca["external_controller"] = "127.0.0.1:9091"

    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False)


def legacy(src, dst):
    with open(src, encoding="utf-8") as source:
        cfg = json.load(source)
    if os.path.realpath(src) == "/opt/p-box/data/configs/singbox-config.json":
        for inbound in cfg.get("inbounds", []):
            if inbound.get("tag") in ("tun-in", "mixed-in"):
                inbound["sniff"] = True
                inbound["sniff_override_destination"] = True
        clash_api = cfg.get("experimental", {}).get("clash_api")
        if isinstance(clash_api, dict):
            clash_api["external_controller"] = "127.0.0.1:9091"
    inject_steam_dns(cfg)
    with open(dst, "w", encoding="utf-8") as output:
        json.dump(cfg, output, ensure_ascii=False)


if __name__ == "__main__":
    action = legacy if sys.argv[3:] == ["--legacy"] else main
    action(sys.argv[1], sys.argv[2])
