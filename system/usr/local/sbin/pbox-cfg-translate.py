#!/usr/bin/env python3
"""Rewrite a P-BOX generated sing-box config so sing-box 1.13+ accepts it.

Changes, all idempotent:
  * drop DNS options removed in 1.13/1.14 (concurrent*, fallback_*)
  * failover outbound -> urltest with an active health check
  * drop shadowsocks outbounds that still carry ws transport/tls (removed in 1.13)
"""
import json
import os
import sys

HEALTH_URL = "https://www.cloudflare.com/cdn-cgi/trace"


def main(src, dst):
    with open(src, encoding="utf-8") as fh:
        cfg = json.load(fh)

    dns = cfg.get("dns")
    if isinstance(dns, dict):
        for key in ("concurrent", "concurrent_count", "fallback_servers",
                    "fallback_filter", "fallback_threshold"):
            dns.pop(key, None)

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
    with open(dst, "w", encoding="utf-8") as output:
        json.dump(cfg, output, ensure_ascii=False)


if __name__ == "__main__":
    action = legacy if sys.argv[3:] == ["--legacy"] else main
    action(sys.argv[1], sys.argv[2])
