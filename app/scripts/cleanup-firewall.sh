#!/bin/bash
# P-BOX 防火墙规则清理脚本
# 自动生成，用于 systemd ExecStopPost 或手动清理
# 处理 SIGKILL/崩溃/断电等异常终止情况

echo "[p-box] Cleaning up firewall rules..."

# ========== 清理 Mihomo iptables 规则 ==========
for chain in mihomo mihomo_local mihomo_prerouting mihomo_output mihomo_divert mihomo_dns \
             MIHOMO MIHOMO_LOCAL MIHOMO_PREROUTING MIHOMO_OUTPUT MIHOMO_DIVERT MIHOMO_DNS \
             clash clash_local clash_prerouting clash_output clash_divert clash_dns \
             CLASH CLASH_LOCAL CLASH_PREROUTING CLASH_OUTPUT CLASH_DIVERT CLASH_DNS; do
    iptables -t mangle -D PREROUTING -j $chain 2>/dev/null
    iptables -t mangle -D OUTPUT -j $chain 2>/dev/null
    iptables -t nat -D PREROUTING -j $chain 2>/dev/null
    iptables -t nat -D OUTPUT -j $chain 2>/dev/null
    iptables -t mangle -F $chain 2>/dev/null
    iptables -t mangle -X $chain 2>/dev/null
    iptables -t nat -F $chain 2>/dev/null
    iptables -t nat -X $chain 2>/dev/null
done

# ========== 清理 Singbox iptables 规则 ==========
for chain in sing_box_prerouting sing_box_output sing_box_divert sing_box_dns_output; do
    iptables -t mangle -D PREROUTING -j $chain 2>/dev/null
    iptables -t mangle -D OUTPUT -j $chain 2>/dev/null
    iptables -t mangle -F $chain 2>/dev/null
    iptables -t mangle -X $chain 2>/dev/null
done

for chain in sing_box_dns_output; do
    iptables -t nat -D OUTPUT -p tcp --dport 53 -j $chain 2>/dev/null
    iptables -t nat -D OUTPUT -p udp --dport 53 -j $chain 2>/dev/null
    iptables -t nat -F $chain 2>/dev/null
    iptables -t nat -X $chain 2>/dev/null
done

iptables -t raw -D OUTPUT -m owner --uid-owner 65534 -p tcp --syn -j CT --notrack 2>/dev/null

# ========== 清理 nftables 表 ==========
for table in "inet mihomo" "ip mihomo" "inet clash" "ip clash" \
             "inet sing-box" "ip sing-box" "inet singbox" "ip singbox" \
             "inet p-box" "ip p-box"; do
    nft flush table $table 2>/dev/null
    nft delete table $table 2>/dev/null
done

# ========== 清理路由规则 ==========
ip rule del fwmark 0x30 table 100 2>/dev/null
ip rule del fwmark 48 table 100 2>/dev/null
ip rule del fwmark 0x86e lookup 2158 2>/dev/null
ip route del local default dev lo table 2158 2>/dev/null
ip rule del fwmark 0x2d0 lookup 0x2d0 2>/dev/null
ip route del local default dev lo table 0x2d0 2>/dev/null
ip rule del fwmark 0x162 lookup 354 2>/dev/null
ip route del local default dev lo table 354 2>/dev/null

# ========== 清理 TUN 接口 ==========
for tun in mihomo p-box tun0 sing-box singbox; do
    ip link del $tun 2>/dev/null
done

# ========== 清理 DNS redirect 规则 ==========
for i in 1 2 3; do
    iptables -t nat -D PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null
    iptables -t nat -D PREROUTING -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null
done

echo "[p-box] Firewall cleanup complete"
