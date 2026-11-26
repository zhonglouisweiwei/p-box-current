#!/bin/bash
# TProxy 规则脚本 (参考 passwall2 nftables.sh)
# 用于 singbox TProxy 透明代理模式

set -e

# 配置参数
TPROXY_PORT=${TPROXY_PORT:-7893}
TABLE_ID=100
MARK=1
NFTABLE_NAME="inet p-box"
# 入站服务端使用的 mark (用于排除服务端出站流量，避免回环)
SERVER_MARK=${SERVER_MARK:-255}

# 本地网段 (不代理)
LOCAL_NETS="
    0.0.0.0/8
    10.0.0.0/8
    100.64.0.0/10
    127.0.0.0/8
    169.254.0.0/16
    172.16.0.0/12
    192.168.0.0/16
    224.0.0.0/4
    240.0.0.0/4
    255.255.255.255/32
"

LOCAL_NETS6="
    ::1/128
    fc00::/7
    fe80::/10
    ff00::/8
"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1"
}

# 检查 nft 是否可用
check_nft() {
    if ! command -v nft &> /dev/null; then
        log "Error: nft command not found"
        exit 1
    fi
}

# 创建 nftables 表和链
create_nft_table() {
    log "Creating nftables table..."
    
    # 检查表是否存在
    if nft list table $NFTABLE_NAME &>/dev/null; then
        log "Table $NFTABLE_NAME already exists, skipping creation"
        return 0
    fi
    
    nft -f - <<EOF
table $NFTABLE_NAME {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
    }
    chain output {
        type route hook output priority mangle; policy accept;
    }
}
EOF
}

# 添加 TProxy 规则
add_tproxy_rules() {
    log "Adding TProxy rules for sing-box..."
    
    # 添加策略路由
    ip rule add fwmark $MARK lookup $TABLE_ID 2>/dev/null || true
    ip route add local 0.0.0.0/0 dev lo table $TABLE_ID 2>/dev/null || true
    
    # IPv6 策略路由
    ip -6 rule add fwmark $MARK table $TABLE_ID 2>/dev/null || true
    ip -6 route add local ::/0 dev lo table $TABLE_ID 2>/dev/null || true
    
    # 删除旧表（如果存在）
    nft delete table $NFTABLE_NAME 2>/dev/null || true
    
    # 创建 nftables 规则 (参考 Linux 内核 TProxy 文档)
    nft -f - <<EOF
table $NFTABLE_NAME {
    # 本地地址集合 (不代理)
    set local_nets {
        type ipv4_addr
        flags interval
        elements = {
            0.0.0.0/8,
            10.0.0.0/8,
            100.64.0.0/10,
            127.0.0.0/8,
            169.254.0.0/16,
            172.16.0.0/12,
            192.168.0.0/16,
            224.0.0.0/4,
            240.0.0.0/4
        }
    }
    
    set local_nets6 {
        type ipv6_addr
        flags interval
        elements = {
            ::1/128,
            fc00::/7,
            fe80::/10,
            ff00::/8
        }
    }
    
    # Prerouting 链 - 处理入站流量
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        
        # 0. IPSec 端口不代理 (L2TP/IKEv2 VPN 隧道建立必需)
        udp dport { 500, 4500, 1701 } return
        meta l4proto esp return
        
        # 1. 已建立的 transparent socket 连接 - 打标记后接受
        meta l4proto { tcp, udp } socket transparent 1 meta mark set $MARK accept
        
        # 2. 本地地址不代理
        ip daddr @local_nets return
        ip6 daddr @local_nets6 return
        
        # 3. TCP/UDP 流量 TProxy 到 sing-box
        meta l4proto { tcp, udp } tproxy to :$TPROXY_PORT meta mark set $MARK accept
    }
    
    # Output 链 - 处理本机出站流量
    chain output {
        type route hook output priority mangle; policy accept;
        
        # 0. IPSec 端口不代理 (L2TP/IKEv2 VPN 隧道建立必需)
        udp dport { 500, 4500, 1701 } return
        meta l4proto esp return
        
        # 本地地址不代理
        ip daddr @local_nets return
        ip6 daddr @local_nets6 return
        
        # 已标记的包跳过 (避免循环)
        meta mark $MARK return
        
        # 入站服务端流量不代理 (mark 255，避免服务端出站被劫持形成回环)
        meta mark $SERVER_MARK return
        
        # 本机出站 TCP/UDP 打标记 (会触发重路由到 prerouting)
        meta l4proto { tcp, udp } meta mark set $MARK
    }
}
EOF

    log "TProxy rules added successfully"
}

# 删除 TProxy 规则 (完整清理)
del_tproxy_rules() {
    log "Deleting TProxy rules (full cleanup)..."
    
    # 删除策略路由 (可能有多条，循环删除)
    while ip rule del fwmark $MARK lookup $TABLE_ID 2>/dev/null; do :; done
    ip route del local 0.0.0.0/0 dev lo table $TABLE_ID 2>/dev/null || true
    
    # 删除 IPv6 策略路由
    while ip -6 rule del fwmark $MARK table $TABLE_ID 2>/dev/null; do :; done
    ip -6 route del local ::/0 dev lo table $TABLE_ID 2>/dev/null || true
    
    # 删除整个 nftables 表 (包含所有链、集合和规则)
    nft delete table $NFTABLE_NAME 2>/dev/null || true
    
    log "TProxy rules deleted"
}

# 删除整个表
flush_table() {
    log "Flushing nftables table..."
    nft flush table $NFTABLE_NAME 2>/dev/null || true
    nft delete table $NFTABLE_NAME 2>/dev/null || true
    log "Table flushed"
}

# 显示当前规则状态
status() {
    echo "=== Policy Routing ==="
    ip rule list | grep "fwmark $MARK" || echo "No fwmark rules"
    echo ""
    echo "=== Route Table $TABLE_ID ==="
    ip route show table $TABLE_ID 2>/dev/null || echo "No routes in table $TABLE_ID"
    echo ""
    echo "=== NFTables Rules ==="
    nft list table $NFTABLE_NAME 2>/dev/null || echo "Table $NFTABLE_NAME not found"
}

# 主入口
case "$1" in
    start)
        check_nft
        create_nft_table
        add_tproxy_rules
        ;;
    stop)
        del_tproxy_rules
        ;;
    flush)
        del_tproxy_rules
        flush_table
        ;;
    restart)
        del_tproxy_rules
        add_tproxy_rules
        ;;
    status)
        status
        ;;
    *)
        echo "Usage: $0 {start|stop|flush|restart|status}"
        echo ""
        echo "Environment variables:"
        echo "  TPROXY_PORT - TProxy listen port (default: 7893)"
        exit 1
        ;;
esac
