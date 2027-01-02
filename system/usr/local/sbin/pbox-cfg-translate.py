#!/usr/bin/env python3
"""Rewrite a P-BOX generated sing-box config so sing-box 1.12/1.13+ accepts it.

All transformations are 100% idempotent across repeated passes:
  * A2: set tls.alpn=["http/1.1"] on WS+TLS outbounds lacking explicit ALPN;
        set default="proxy-main" on selector "proxy" when present and unset;
        in 1.13+ mode rebuild failover -> urltest strictly from upstream whitelist
  * B1: insert surgical UDP:443 QUIC reject for googlevideo.com and AI domains
        before AI/Google/YouTube proxy rules to avoid XTLS-Vision UDP:443 errors
  * B2: route.rules sniff timeout 300ms (port-53 hijack-dns -> sniff, with unported
        protocol=dns hijack removed so non-53 UDP flows never hit DNS wire unpack);
        route api.cloudflare.com via CLOUDFLARE_API_OUTBOUND + matching DNS rule;
        preserve legacy 1.12 inbound sniff/sniff_override_destination (300ms) for CF Worker
        compatibility while binding steam-cdn-direct to dns-steam-cn, and strip deprecated
        inbound sniff fields in 1.13+ mode
  * B3: sanitize auto-generated dns-local & direct bootstrap domain lists
  * B4: prepend RFC 9462 resolver.arpa NOERROR + private PTR/local NXDOMAIN rules,
        fix misconfigured dns-cn-3, align domestic direct rulesets to dns-cn,
        raise dns.cache_capacity to >= 4096, optional ai-proxy DNS detour flag
  * B5: align tun-in mtu=1500 and dns-in network=["tcp", "udp"]
  * Steam CN CDN domestic gateway DNS rules when steam-cdn-direct is configured
"""
import ipaddress
import json
import os
import socket
import struct
import sys

MAIN_CONFIG_PATH = "/opt/p-box/data/configs/singbox-config.json"
HEALTH_URL = "https://www.cloudflare.com/cdn-cgi/trace"

# Feature flags exposed for sandbox verification & release tuning
REMOVE_INBOUND_SNIFF_OVERRIDE = False
STEER_DNS_PROXY_TO_AI_GROUP = os.environ.get("PBOX_STEER_DNS_PROXY_TO_AI", "").strip().lower() in ("1", "true", "yes")
CLOUDFLARE_API_OUTBOUND = "direct"
CLOUDFLARE_API_DOMAINS = ("api.cloudflare.com",)
SET_LOG_DISABLE_COLOR = False
TUN_IN_MTU = 1500
DNS_IN_NETWORK = ("tcp", "udp")
MIN_DNS_CACHE_CAPACITY = 4096
DNS_CN_3_REPLACEMENT = {
    "type": "udp",
    "tag": "dns-cn-3",
    "detour": "direct",
    "server": "119.29.29.29",
}

URLTEST_WHITELIST_KEYS = (
    "type",
    "tag",
    "outbounds",
    "url",
    "interval",
    "tolerance",
    "idle_timeout",
    "interrupt_exist_connections",
)

SURGICAL_QUIC_REJECT_SUFFIXES = (
    "googlevideo.com",
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "claude.ai",
    "anthropic.com",
    "gemini.google.com",
    "generativelanguage.googleapis.com",
)

SURGICAL_QUIC_REJECT_RULE = {
    "inbound": ["tun-in", "mixed-in"],
    "network": "udp",
    "port": 443,
    "protocol": "quic",
    "domain_suffix": list(SURGICAL_QUIC_REJECT_SUFFIXES),
    "action": "reject",
}

QUIC_REJECT_TARGET_OUTBOUNDS = frozenset({
    "ai-proxy",
    "gemini-proxy",
    "google-proxy",
    "media-proxy",
    "proxy",
    "proxy-main",
    "overseas-proxy",
})

QUIC_REJECT_TARGET_RULESETS = (
    "geosite-openai",
    "geosite-anthropic",
    "geosite-google-gemini",
    "geosite-category-ai-!cn",
    "geosite-category-ai-chat-!cn",
    "geosite-google",
    "geosite-youtube",
    "geosite-geolocation-!cn",
)

POLLUTED_AUTO_DOMAINS = frozenset({
    "www.gstatic.com",
    "gstatic.com",
    "connectivitycheck.gstatic.com",
    "www.bing.com",
    "store.ubi.com",
    "spring.io",
    "mfa.gov.ua",
})

BASE_PRIVATE_NXDOMAIN_SUFFIXES = (
    "168.192.in-addr.arpa",
    "10.in-addr.arpa",
    "19.172.in-addr.arpa",
    "ip6.arpa",
    "local",
    "lan",
    "home.arpa",
    "internal",
)

DOMESTIC_DNS_CANDIDATE_RULESETS = (
    "geosite-apple@cn",
    "geosite-bilibili",
    "geosite-iqiyi",
    "geosite-alibaba",
)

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


def detect_physical_gateway_ip():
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
    return ""


def detect_physical_gateway_dns():
    return detect_physical_gateway_ip() or "223.5.5.5"


def build_private_nxdomain_suffixes():
    suffixes = []
    gw_ip = detect_physical_gateway_ip()
    if gw_ip:
        try:
            addr = ipaddress.ip_address(gw_ip)
            if addr.version == 4 and addr.is_private:
                octets = gw_ip.split(".")
                lan_ptr = f"{octets[2]}.{octets[1]}.{octets[0]}.in-addr.arpa"
                if lan_ptr not in BASE_PRIVATE_NXDOMAIN_SUFFIXES:
                    suffixes.append(lan_ptr)
        except ValueError:
            pass
    suffixes.extend(BASE_PRIVATE_NXDOMAIN_SUFFIXES)
    return suffixes


def is_main_appliance_config(src, cfg):
    if not isinstance(cfg, dict):
        return False
    try:
        if os.path.realpath(src) == MAIN_CONFIG_PATH:
            return True
    except OSError:
        pass
    for ib in cfg.get("inbounds") or []:
        if isinstance(ib, dict) and ib.get("tag") in ("tun-in", "dns-in"):
            return True
    exp = cfg.get("experimental")
    if isinstance(exp, dict) and isinstance(exp.get("clash_api"), dict):
        return True
    return False


def clean_auto_domain_list(domains):
    cleaned = []
    seen = set()
    for raw in domains:
        if not isinstance(raw, str):
            continue
        s = raw.strip()
        if not s or s.startswith("["):
            continue
        norm = s.rstrip(".").lower()
        if not norm or norm in POLLUTED_AUTO_DOMAINS or norm in seen:
            continue
        seen.add(norm)
        cleaned.append(norm)
    return cleaned


def apply_outbound_ws_alpn_and_proxy_default(outbounds):
    if not isinstance(outbounds, list):
        return
    for ob in outbounds:
        if not isinstance(ob, dict):
            continue
        ob_type = str(ob.get("type") or "").strip().lower()
        if ob_type not in ("hysteria", "hysteria2", "tuic", "quic"):
            tr = ob.get("transport")
            tls = ob.get("tls")
            if (
                isinstance(tr, dict)
                and tr.get("type") == "ws"
                and isinstance(tls, dict)
                and tls.get("enabled") is True
                and not tls.get("alpn")
            ):
                tls["alpn"] = ["http/1.1"]
        if ob.get("tag") == "proxy" and ob.get("type") == "selector":
            members = ob.get("outbounds")
            if isinstance(members, list) and "proxy-main" in members and not ob.get("default"):
                ob["default"] = "proxy-main"


def rebuild_urltest_from_whitelist(ob):
    rebuilt = {
        "type": "urltest",
        "tag": ob.get("tag", ""),
        "outbounds": list(ob.get("outbounds") or []),
        "url": ob.get("url") if isinstance(ob.get("url"), str) and ob.get("url") else HEALTH_URL,
        "interval": ob.get("interval") if isinstance(ob.get("interval"), str) and ob.get("interval") else "1m",
        "tolerance": ob.get("tolerance") if isinstance(ob.get("tolerance"), int) else 100,
        "idle_timeout": ob.get("idle_timeout") if isinstance(ob.get("idle_timeout"), str) and ob.get("idle_timeout") else "30m",
    }
    if isinstance(ob.get("interrupt_exist_connections"), bool):
        rebuilt["interrupt_exist_connections"] = ob["interrupt_exist_connections"]
    elif isinstance(ob.get("interrupt_exist_connection"), bool):
        rebuilt["interrupt_exist_connections"] = ob["interrupt_exist_connection"]
    return {k: rebuilt[k] for k in URLTEST_WHITELIST_KEYS if k in rebuilt}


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

    for ob in cfg.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("tag") == "steam-cdn-direct" and ob.get("type") == "direct":
            ob["domain_resolver"] = {
                "server": "dns-steam-cn",
                "strategy": "ipv4_only",
            }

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
            "domain": list(STEAM_API_DOMAINS),
            "server": "dns-steam-api",
        },
        {
            "domain": list(STEAM_CDN_DIRECT_DOMAINS),
            "domain_suffix": list(STEAM_CDN_DIRECT_SUFFIXES),
            "server": "dns-steam-cn",
        },
    ]

    insert_idx = 0
    for i, r in enumerate(filtered):
        if isinstance(r, dict) and r.get("server") == "dns-local":
            insert_idx = i + 1
    filtered[insert_idx:insert_idx] = steam_rules
    dns["rules"] = filtered


def _rule_has_ruleset(rule, target_tag):
    rs = rule.get("rule_set")
    if isinstance(rs, str):
        return rs == target_tag
    if isinstance(rs, list):
        return target_tag in rs
    return False


def _is_predefined_resolver_noerror(rule):
    return (
        isinstance(rule, dict)
        and rule.get("action") == "predefined"
        and rule.get("rcode") == "NOERROR"
        and rule.get("domain_suffix") == ["resolver.arpa"]
    )


def _is_predefined_private_nxdomain(rule):
    if not (isinstance(rule, dict) and rule.get("action") == "predefined" and rule.get("rcode") == "NXDOMAIN"):
        return False
    ds = rule.get("domain_suffix")
    return isinstance(ds, list) and all(sfx in ds for sfx in BASE_PRIVATE_NXDOMAIN_SUFFIXES)


def _collect_safe_remote_desktop_rulesets(cfg):
    rs_defs = {
        rs.get("tag"): rs
        for rs in ((cfg.get("route") or {}).get("rule_set") or [])
        if isinstance(rs, dict) and rs.get("tag")
    }
    allowed_domain_keys = {"domain", "domain_suffix", "domain_keyword", "domain_regex", "invert"}
    found = []
    for r in ((cfg.get("route") or {}).get("rules") or []):
        if not isinstance(r, dict) or r.get("outbound") != "remote-desktop":
            continue
        raw_rs = r.get("rule_set")
        tags = [raw_rs] if isinstance(raw_rs, str) else (raw_rs if isinstance(raw_rs, list) else [])
        for tag in tags:
            rs = rs_defs.get(tag)
            if not isinstance(rs, dict) or rs.get("type") != "local" or rs.get("format") != "source":
                continue
            path = rs.get("path")
            if not isinstance(path, str) or not os.path.isfile(path):
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    rs_doc = json.load(fh)
                subrules = rs_doc.get("rules")
                if not isinstance(subrules, list) or not subrules:
                    continue
                if all(isinstance(sr, dict) and bool(sr) and set(sr.keys()) <= allowed_domain_keys for sr in subrules):
                    if tag not in found:
                        found.append(tag)
            except Exception:
                continue
    return found


def _has_outbound_tag(cfg, tag):
    return bool(tag) and any(
        isinstance(ob, dict) and ob.get("tag") == tag
        for ob in (cfg.get("outbounds") or [])
    )


def apply_log_settings(cfg):
    if not SET_LOG_DISABLE_COLOR or not isinstance(cfg, dict):
        return
    log_cfg = cfg.get("log")
    if not isinstance(log_cfg, dict):
        cfg["log"] = {"disable_color": True}
    else:
        log_cfg["disable_color"] = True


def _is_cloudflare_api_dns_rule(rule):
    return (
        isinstance(rule, dict)
        and rule.get("domain") == list(CLOUDFLARE_API_DOMAINS)
        and rule.get("server") in ("dns-cn", "dns-proxy")
        and not (set(rule.keys()) - {"domain", "server", "action"})
    )


def _is_gstatic_dns_proxy_rule(rule):
    return (
        isinstance(rule, dict)
        and rule.get("server") == "dns-proxy"
        and rule.get("domain_suffix") == ["gstatic.com"]
        and not (set(rule.keys()) - {"domain_suffix", "server", "action"})
    )


def _is_domestic_dns_align_rule(rule, allowed_rulesets=None):
    if not (isinstance(rule, dict) and rule.get("server") == "dns-cn"):
        return False
    if set(rule.keys()) - {"rule_set", "server", "action"}:
        return False
    rs = rule.get("rule_set")
    allowed = set(DOMESTIC_DNS_CANDIDATE_RULESETS)
    if allowed_rulesets:
        allowed |= set(allowed_rulesets)
    return isinstance(rs, list) and bool(rs) and set(rs) <= allowed


def _can_safely_steer_dns_to_ai_group(cfg, dns_rules):
    outbounds = [ob for ob in (cfg.get("outbounds") or []) if isinstance(ob, dict)]
    by_tag = {ob.get("tag"): ob for ob in outbounds if ob.get("tag")}
    ai_ob = by_tag.get("ai-proxy")
    if not ai_ob:
        return False

    local_domains = set()
    for r in dns_rules:
        if isinstance(r, dict) and r.get("server") == "dns-local":
            for d in r.get("domain") or []:
                if isinstance(d, str):
                    local_domains.add(d.strip().rstrip(".").lower())

    visited = set()
    stack = ["ai-proxy"]
    leaf_count = 0
    while stack:
        tag = stack.pop()
        if tag in visited:
            continue
        visited.add(tag)
        ob = by_tag.get(tag)
        if not ob:
            continue
        members = ob.get("outbounds")
        if isinstance(members, list):
            stack.extend(m for m in members if isinstance(m, str))
            continue
        srv = str(ob.get("server") or "").strip()
        if not srv:
            continue
        leaf_count += 1
        try:
            ipaddress.ip_address(srv.strip("[]"))
        except ValueError:
            if srv.rstrip(".").lower() not in local_domains:
                return False
    return leaf_count > 0


def apply_dns_optimizations(cfg):
    dns = cfg.get("dns")
    if not isinstance(dns, dict):
        return

    # B4: raise dns.cache_capacity from <= 2048 to 4096
    cur_cap = dns.get("cache_capacity")
    if cur_cap is None or (isinstance(cur_cap, int) and cur_cap <= 2048):
        dns["cache_capacity"] = MIN_DNS_CACHE_CAPACITY

    # B4: fix misconfigured dns-cn-3 (180.76.76.76 over https/doh.dns.sb)
    servers = dns.get("servers")
    if isinstance(servers, list):
        for idx, srv in enumerate(servers):
            if not isinstance(srv, dict) or srv.get("tag") != "dns-cn-3":
                continue
            tls_sni = (srv.get("tls") or {}).get("server_name") if isinstance(srv.get("tls"), dict) else ""
            if srv.get("server") == "180.76.76.76" and (srv.get("type") == "https" or tls_sni == "doh.dns.sb"):
                servers[idx] = dict(DNS_CN_3_REPLACEMENT)

    rules = dns.get("rules")
    if not isinstance(rules, list):
        rules = []
        dns["rules"] = rules

    # B3: sanitize ONLY auto-generated dns-local domain list (> 10 domains)
    for r in rules:
        if (
            isinstance(r, dict)
            and r.get("server") == "dns-local"
            and isinstance(r.get("domain"), list)
            and len(r["domain"]) > 10
            and set(r.keys()) <= {"domain", "server", "action"}
        ):
            cleaned = clean_auto_domain_list(r["domain"])
            if cleaned:
                r["domain"] = cleaned

    # Inject Steam CN CDN DNS rules right after dns-local rules
    inject_steam_dns(cfg)
    rules = dns.get("rules") or []

    extra_rd_rs = _collect_safe_remote_desktop_rulesets(cfg)

    # Strip previous copies of managed B4 rules for 100% idempotency
    rules = [
        r for r in rules
        if not (
            _is_predefined_resolver_noerror(r)
            or _is_predefined_private_nxdomain(r)
            or _is_cloudflare_api_dns_rule(r)
            or _is_gstatic_dns_proxy_rule(r)
            or _is_domestic_dns_align_rule(r, extra_rd_rs)
        )
    ]

    # B3/B4: ensure gstatic.com resolves clean overseas IPs via dns-proxy before geosite-cn's stale google@cn entries
    defined_rulesets = {
        rs.get("tag")
        for rs in ((cfg.get("route") or {}).get("rule_set") or [])
        if isinstance(rs, dict) and rs.get("tag")
    }
    server_tags = {s.get("tag") for s in (dns.get("servers") or []) if isinstance(s, dict) and s.get("tag")}

    # Route api.cloudflare.com DNS consistently with CLOUDFLARE_API_OUTBOUND before general ruleset/fakeip rules
    cf_api_ob = (CLOUDFLARE_API_OUTBOUND or "").strip()
    if _has_outbound_tag(cfg, cf_api_ob):
        cf_dns_srv = "dns-cn" if cf_api_ob == "direct" else "dns-proxy"
        if cf_dns_srv in server_tags:
            cf_dns_pos = 0
            for idx, r in enumerate(rules):
                if not isinstance(r, dict):
                    continue
                if (
                    r.get("server") in ("dns-local", "dns-steam-api", "dns-steam-cn")
                    or "clash_mode" in r
                    or "outbound" in r
                ):
                    cf_dns_pos = idx + 1
            rules.insert(cf_dns_pos, {
                "domain": list(CLOUDFLARE_API_DOMAINS),
                "server": cf_dns_srv,
            })
    if "dns-proxy" in server_tags and "geosite-google" in defined_rulesets:
        gstatic_rule = {"domain_suffix": ["gstatic.com"], "server": "dns-proxy"}
        cn_pos = None
        for idx, r in enumerate(rules):
            if isinstance(r, dict) and _rule_has_ruleset(r, "geosite-cn"):
                cn_pos = idx
                break
        if cn_pos is not None:
            rules.insert(cn_pos, gstatic_rule)
        else:
            rules.insert(0, gstatic_rule)

    # B4: insert domestic DNS alignment rule before geosite-geolocation-!cn (only existing rule_sets)
    active_cn_rs = [t for t in DOMESTIC_DNS_CANDIDATE_RULESETS if t in defined_rulesets]
    for rd_tag in extra_rd_rs:
        if rd_tag in defined_rulesets and rd_tag not in active_cn_rs:
            active_cn_rs.append(rd_tag)
    if "dns-cn" in server_tags and active_cn_rs:
        cn_align_rule = {"rule_set": active_cn_rs, "server": "dns-cn"}
        insert_pos = None
        for idx, r in enumerate(rules):
            if isinstance(r, dict) and _rule_has_ruleset(r, "geosite-geolocation-!cn"):
                insert_pos = idx
                break
        if insert_pos is None:
            for idx, r in enumerate(rules):
                if isinstance(r, dict) and _rule_has_ruleset(r, "geosite-cn"):
                    insert_pos = idx + 1
                    break
        if insert_pos is not None:
            rules.insert(insert_pos, cn_align_rule)
        else:
            rules.append(cn_align_rule)

    # B4: prepend RFC 9462 resolver.arpa NOERROR and private reverse/local NXDOMAIN at top of dns.rules
    predefined_head = [
        {
            "domain_suffix": ["resolver.arpa"],
            "action": "predefined",
            "rcode": "NOERROR",
        },
        {
            "domain_suffix": build_private_nxdomain_suffixes(),
            "action": "predefined",
            "rcode": "NXDOMAIN",
        },
    ]
    dns["rules"] = predefined_head + rules

    # B4: optional configurable steering of dns-proxy / dns-proxy-2 detour to ai-proxy
    if STEER_DNS_PROXY_TO_AI_GROUP and isinstance(servers, list):
        if _can_safely_steer_dns_to_ai_group(cfg, dns["rules"]):
            for srv in servers:
                if isinstance(srv, dict) and srv.get("tag") in ("dns-proxy", "dns-proxy-2"):
                    srv["detour"] = "ai-proxy"


def _is_dns_hijack_action(rule):
    return isinstance(rule, dict) and (rule.get("action") == "hijack-dns" or rule.get("outbound") == "dns-out")


def _is_port53_hijack_dns(rule):
    return (
        _is_dns_hijack_action(rule)
        and rule.get("port") in (53, [53])
        and not (set(rule.keys()) - {"port", "protocol", "action", "outbound"})
    )


def _is_proto_dns_hijack(rule):
    return (
        _is_dns_hijack_action(rule)
        and rule.get("protocol") in ("dns", ["dns"])
        and "port" not in rule
        and "port_range" not in rule
        and not (set(rule.keys()) - {"protocol", "inbound", "action", "outbound"})
    )


def _is_main_sniff_rule(rule):
    if not (isinstance(rule, dict) and rule.get("action") == "sniff"):
        return False
    inb = rule.get("inbound")
    return inb is None or inb == ["tun-in", "mixed-in"] or set(inb if isinstance(inb, list) else []) == {"tun-in", "mixed-in"}


def _is_cloudflare_api_route_rule(rule):
    return (
        isinstance(rule, dict)
        and rule.get("domain") == list(CLOUDFLARE_API_DOMAINS)
        and isinstance(rule.get("outbound"), str)
        and not (set(rule.keys()) - {"domain", "outbound", "action"})
    )


def _is_surgical_quic_reject_rule(rule):
    if not (
        isinstance(rule, dict)
        and rule.get("action") == "reject"
        and rule.get("protocol") == "quic"
        and rule.get("network") == "udp"
        and rule.get("port") == 443
    ):
        return False
    ds = rule.get("domain_suffix")
    return isinstance(ds, list) and bool(ds) and set(ds) <= set(SURGICAL_QUIC_REJECT_SUFFIXES)


def _is_route_preamble_rule(rule):
    if not isinstance(rule, dict):
        return False
    if rule.get("action") in ("hijack-dns", "sniff", "resolve"):
        return True
    if "clash_mode" in rule or rule.get("ip_is_private") is True:
        return True
    if _rule_has_ruleset(rule, "geosite-private") or _rule_has_ruleset(rule, "geoip-private"):
        return True
    if rule.get("outbound") == "direct" and set(rule.keys()) <= {"domain", "outbound", "action"}:
        return True
    return False


def apply_inbound_and_route_optimizations(cfg, legacy_mode=False):
    # B2 & B5: inbound adjustments
    for inbound in cfg.get("inbounds") or []:
        if not isinstance(inbound, dict):
            continue
        tag = inbound.get("tag")
        if tag in ("tun-in", "mixed-in"):
            if REMOVE_INBOUND_SNIFF_OVERRIDE or not legacy_mode:
                inbound.pop("sniff", None)
                inbound.pop("sniff_override_destination", None)
                inbound.pop("sniff_timeout", None)
            else:
                inbound["sniff"] = True
                inbound["sniff_override_destination"] = True
                inbound["sniff_timeout"] = "300ms"
        if tag == "tun-in" or inbound.get("type") == "tun":
            inbound["mtu"] = TUN_IN_MTU
        elif tag == "dns-in":
            inbound["network"] = list(DNS_IN_NETWORK)

    route = cfg.get("route")
    if not isinstance(route, dict):
        return
    rules = route.get("rules")
    if not isinstance(rules, list):
        return

    # B3: sanitize ONLY auto-generated direct domain list (> 10 domains)
    for r in rules:
        if (
            isinstance(r, dict)
            and r.get("outbound") == "direct"
            and isinstance(r.get("domain"), list)
            and len(r["domain"]) > 10
            and set(r.keys()) <= {"domain", "outbound", "action"}
        ):
            cleaned = clean_auto_domain_list(r["domain"])
            if cleaned:
                r["domain"] = cleaned

    # B2: enforce port-53-only DNS hijack -> 300ms sniff, eliminating unported protocol=dns unpack errors
    sniff_rule = {"inbound": ["tun-in", "mixed-in"], "action": "sniff", "timeout": "300ms"}
    cleaned_rules = []
    for r in rules:
        if (
            _is_port53_hijack_dns(r)
            or _is_proto_dns_hijack(r)
            or _is_main_sniff_rule(r)
            or _is_cloudflare_api_route_rule(r)
            or _is_surgical_quic_reject_rule(r)
        ):
            continue
        if _is_dns_hijack_action(r):
            r = dict(r)
            if "port" not in r and "port_range" not in r:
                r["port"] = 53
            if r.get("protocol") in ("dns", ["dns"]):
                r.pop("protocol", None)
        cleaned_rules.append(r)

    rules = [
        {"port": 53, "action": "hijack-dns"},
        dict(sniff_rule),
    ] + cleaned_rules

    # Route api.cloudflare.com explicitly to CLOUDFLARE_API_OUTBOUND before general proxy rules
    cf_api_ob = (CLOUDFLARE_API_OUTBOUND or "").strip()
    if _has_outbound_tag(cfg, cf_api_ob):
        cf_pos = 2
        for idx, r in enumerate(rules):
            if _is_route_preamble_rule(r):
                cf_pos = idx + 1
            else:
                break
        rules.insert(cf_pos, {
            "domain": list(CLOUDFLARE_API_DOMAINS),
            "outbound": cf_api_ob,
        })

    # B1: surgical QUIC UDP:443 reject for googlevideo.com + AI domains before first AI/Google/YouTube/general proxy rule
    q_idx = None
    for idx, r in enumerate(rules):
        if not isinstance(r, dict):
            continue
        if r.get("outbound") in QUIC_REJECT_TARGET_OUTBOUNDS or any(
            _rule_has_ruleset(r, tag) for tag in QUIC_REJECT_TARGET_RULESETS
        ):
            q_idx = idx
            break
    quic_rule_copy = {
        "inbound": list(SURGICAL_QUIC_REJECT_RULE["inbound"]),
        "network": SURGICAL_QUIC_REJECT_RULE["network"],
        "port": SURGICAL_QUIC_REJECT_RULE["port"],
        "protocol": SURGICAL_QUIC_REJECT_RULE["protocol"],
        "domain_suffix": list(SURGICAL_QUIC_REJECT_RULE["domain_suffix"]),
        "action": SURGICAL_QUIC_REJECT_RULE["action"],
    }
    if q_idx is not None:
        rules.insert(q_idx, quic_rule_copy)
    elif any(_has_outbound_tag(cfg, t) for t in ("ai-proxy", "gemini-proxy", "media-proxy", "google-proxy")) or (
        route.get("final") in QUIC_REJECT_TARGET_OUTBOUNDS
    ):
        rules.append(quic_rule_copy)

    route["rules"] = rules


def apply_clash_api_gateway_port(cfg):
    exp = cfg.get("experimental")
    if isinstance(exp, dict):
        ca = exp.get("clash_api")
        if isinstance(ca, dict):
            ca["external_controller"] = "127.0.0.1:9091"


def main(src, dst):
    with open(src, encoding="utf-8") as fh:
        cfg = json.load(fh)

    is_main = is_main_appliance_config(src, cfg)

    dns = cfg.get("dns")
    if isinstance(dns, dict):
        for key in ("concurrent", "concurrent_count", "fallback_servers",
                    "fallback_filter", "fallback_threshold"):
            dns.pop(key, None)

    dropped = set()
    outbounds = []
    for ob in cfg.get("outbounds", []):
        if not isinstance(ob, dict):
            continue
        if ob.get("type") == "shadowsocks" and ("transport" in ob or "tls" in ob):
            dropped.add(ob.get("tag"))
            print("P-BOX translation: omitted unsupported Shadowsocks outbound %r" % ob.get("tag"), file=sys.stderr)
            continue
        outbounds.append(ob)

    normalized_outbounds = []
    for ob in outbounds:
        kind = ob.get("type")
        if kind in ("failover", "urltest"):
            ob = rebuild_urltest_from_whitelist(ob)
            kind = "urltest"
        if kind in ("selector", "loadbalance", "urltest"):
            configured = ob.get("outbounds", [])
            members = [tag for tag in configured if tag not in dropped]
            if configured and not members:
                raise ValueError("all outbounds in group %r are incompatible" % ob.get("tag"))
            if "outbounds" in ob:
                ob["outbounds"] = members
            if ob.get("default") in dropped:
                ob.pop("default", None)
        normalized_outbounds.append(ob)

    apply_outbound_ws_alpn_and_proxy_default(normalized_outbounds)
    cfg["outbounds"] = normalized_outbounds

    if is_main:
        apply_log_settings(cfg)
        apply_dns_optimizations(cfg)
        apply_inbound_and_route_optimizations(cfg, legacy_mode=False)
        apply_clash_api_gateway_port(cfg)
    else:
        inject_steam_dns(cfg)

    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False)


def legacy(src, dst):
    with open(src, encoding="utf-8") as source:
        cfg = json.load(source)

    apply_outbound_ws_alpn_and_proxy_default(cfg.get("outbounds"))
    if is_main_appliance_config(src, cfg):
        apply_log_settings(cfg)
        apply_dns_optimizations(cfg)
        apply_inbound_and_route_optimizations(cfg, legacy_mode=True)
        apply_clash_api_gateway_port(cfg)
    else:
        inject_steam_dns(cfg)

    with open(dst, "w", encoding="utf-8") as output:
        json.dump(cfg, output, ensure_ascii=False)


if __name__ == "__main__":
    action = legacy if sys.argv[3:] == ["--legacy"] else main
    action(sys.argv[1], sys.argv[2])
