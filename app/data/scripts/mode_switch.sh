#!/bin/bash
# 代理模式切换脚本
# 在 TUN 和 TProxy 模式之间切换时清理旧规则

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [mode_switch] $1"
}

# 清理 TProxy 规则
cleanup_tproxy() {
    log "Cleaning up TProxy rules..."
    
    # 使用 tproxy_rules.sh 脚本清理
    if [ -f "$SCRIPT_DIR/tproxy_rules.sh" ]; then
        bash "$SCRIPT_DIR/tproxy_rules.sh" flush
    else
        # 手动清理
        ip rule del fwmark 1 lookup 100 2>/dev/null || true
        ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null || true
        ip -6 rule del fwmark 1 table 100 2>/dev/null || true
        ip -6 route del local ::/0 dev lo table 100 2>/dev/null || true
        
        # 清理 nftables
        nft flush table "inet p-box" 2>/dev/null || true
        nft delete table "inet p-box" 2>/dev/null || true
    fi
    
    log "TProxy rules cleaned up"
}

# 清理 TUN 规则
cleanup_tun() {
    log "Cleaning up TUN rules..."
    
    # TUN 接口名称 (sing-box 和 mihomo 可能使用不同名称)
    TUN_INTERFACES="p-box singbox sing-box mihomo tun0"
    
    for TUN_INTERFACE in $TUN_INTERFACES; do
        # 删除可能的路由规则
        ip route del default dev $TUN_INTERFACE 2>/dev/null || true
        ip -6 route del default dev $TUN_INTERFACE 2>/dev/null || true
        
        # 删除可能的策略路由
        ip rule del iif $TUN_INTERFACE 2>/dev/null || true
        ip -6 rule del iif $TUN_INTERFACE 2>/dev/null || true
        
        # 删除 TUN 接口
        ip link del $TUN_INTERFACE 2>/dev/null || true
    done
    
    # 清理 sing-box/mihomo 创建的 nftables 表 (关键！)
    log "Cleaning up TUN nftables tables..."
    NFTABLES_TABLES="inet sing-box ip sing-box inet mihomo ip mihomo inet clash ip clash"
    for table in $NFTABLES_TABLES; do
        nft delete table $table 2>/dev/null || true
    done
    
    # 清理可能的 fwmark 路由规则
    FWMARKS="0x1 1 0x2 2 0x8000 0x2022"
    ROUTE_TABLES="100 200 2022"
    for mark in $FWMARKS; do
        for rtable in $ROUTE_TABLES; do
            ip rule del fwmark $mark table $rtable 2>/dev/null || true
        done
    done
    
    # 清理路由表
    for rtable in $ROUTE_TABLES; do
        ip route flush table $rtable 2>/dev/null || true
    done
    
    log "TUN rules cleaned up"
}

# 切换到 TUN 模式
switch_to_tun() {
    log "Switching to TUN mode..."
    
    # 1. 先清理 TProxy 规则
    cleanup_tproxy
    
    # 2. TUN 模式由 singbox 自动配置，无需额外操作
    
    log "Switched to TUN mode"
}

# 切换到 TProxy 模式
switch_to_tproxy() {
    log "Switching to TProxy mode..."
    
    # 1. 先清理 TUN 规则
    cleanup_tun
    
    # 2. 启动 TProxy 规则
    if [ -f "$SCRIPT_DIR/tproxy_rules.sh" ]; then
        bash "$SCRIPT_DIR/tproxy_rules.sh" start
    else
        log "Error: tproxy_rules.sh not found"
        exit 1
    fi
    
    log "Switched to TProxy mode"
}

# 切换到系统代理模式 (关闭透明代理)
switch_to_off() {
    log "Switching to system proxy mode (off)..."
    
    # 清理所有透明代理规则
    cleanup_tproxy
    cleanup_tun
    
    log "Switched to system proxy mode"
}

# 显示当前状态
status() {
    echo "=== Current Mode Status ==="
    echo ""
    
    # 检查 TUN 接口
    if ip link show p-box &>/dev/null; then
        echo "TUN Interface: ACTIVE (p-box)"
    else
        echo "TUN Interface: INACTIVE"
    fi
    echo ""
    
    # 检查 TProxy 规则
    if ip rule list | grep -q "fwmark 1"; then
        echo "TProxy Rules: ACTIVE"
    else
        echo "TProxy Rules: INACTIVE"
    fi
    echo ""
    
    # 显示详细信息
    echo "=== Policy Routes ==="
    ip rule list | grep -E "fwmark|p-box" || echo "None"
    echo ""
    
    echo "=== NFTables ==="
    nft list tables 2>/dev/null | grep "p-box" || echo "No p-box tables"
}

# 主入口
case "$1" in
    tun)
        switch_to_tun
        ;;
    tproxy)
        switch_to_tproxy
        ;;
    off)
        switch_to_off
        ;;
    cleanup-tproxy)
        cleanup_tproxy
        ;;
    cleanup-tun)
        cleanup_tun
        ;;
    cleanup-all)
        cleanup_tproxy
        cleanup_tun
        ;;
    status)
        status
        ;;
    *)
        echo "Usage: $0 {tun|tproxy|off|cleanup-tproxy|cleanup-tun|cleanup-all|status}"
        echo ""
        echo "Commands:"
        echo "  tun            - Switch to TUN mode (cleanup TProxy rules)"
        echo "  tproxy         - Switch to TProxy mode (cleanup TUN rules, add TProxy rules)"
        echo "  off            - Switch to system proxy mode (cleanup all)"
        echo "  cleanup-tproxy - Only cleanup TProxy rules"
        echo "  cleanup-tun    - Only cleanup TUN rules"
        echo "  cleanup-all    - Cleanup all transparent proxy rules"
        echo "  status         - Show current mode status"
        exit 1
        ;;
esac
