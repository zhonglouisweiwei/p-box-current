#!/bin/bash
# TProxy 规则脚本 (iptables 版本)
# 用于不支持 nftables 的旧系统

set -e

# 配置参数
TPROXY_PORT=${TPROXY_PORT:-7893}
TABLE_ID=100
MARK=1
CHAIN_NAME="PBOX"
# 入站服务端使用的 mark (用于排除服务端出站流量，避免回环)
SERVER_MARK=${SERVER_MARK:-255}

# 本地网段 (不代理) - IPv4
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
"

# 本地网段 (不代理) - IPv6
LOCAL_NETS6="
::1/128
fc00::/7
fe80::/10
ff00::/8
"

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [iptables] $1"
}

# 检查 iptables 是否可用
check_iptables() {
    if ! command -v iptables &> /dev/null; then
        log "Error: iptables command not found"
        exit 1
    fi
}

# 添加 TProxy 规则
add_tproxy_rules() {
    log "Adding iptables TProxy rules for sing-box..."
    
    # 添加 IPv4 策略路由
    ip rule add fwmark $MARK lookup $TABLE_ID 2>/dev/null || true
    ip route add local 0.0.0.0/0 dev lo table $TABLE_ID 2>/dev/null || true
    
    # 添加 IPv6 策略路由
    ip -6 rule add fwmark $MARK table $TABLE_ID 2>/dev/null || true
    ip -6 route add local ::/0 dev lo table $TABLE_ID 2>/dev/null || true
    
    # 先清理旧规则
    del_tproxy_rules 2>/dev/null || true
    
    # ========== IPv4 规则 ==========
    # 创建自定义链
    iptables -t mangle -N ${CHAIN_NAME}_PREROUTING 2>/dev/null || true
    iptables -t mangle -N ${CHAIN_NAME}_OUTPUT 2>/dev/null || true
    
    # 本地地址不代理
    for net in $LOCAL_NETS; do
        iptables -t mangle -A ${CHAIN_NAME}_PREROUTING -d $net -j RETURN
        iptables -t mangle -A ${CHAIN_NAME}_OUTPUT -d $net -j RETURN
    done
    
    # 关键: socket 匹配 - 已建立连接的回程流量 (参考 Hysteria 官方文档)
    # 1. 先打标记
    iptables -t mangle -A ${CHAIN_NAME}_PREROUTING -p tcp -m socket --transparent -j MARK --set-mark $MARK
    iptables -t mangle -A ${CHAIN_NAME}_PREROUTING -p udp -m socket --transparent -j MARK --set-mark $MARK
    # 2. 然后 RETURN 跳过 (避免重复 TProxy)
    iptables -t mangle -A ${CHAIN_NAME}_PREROUTING -m socket -j RETURN
    
    # TProxy 规则 - TCP
    iptables -t mangle -A ${CHAIN_NAME}_PREROUTING -p tcp -j TPROXY --on-port $TPROXY_PORT --on-ip 127.0.0.1 --tproxy-mark $MARK
    
    # TProxy 规则 - UDP
    iptables -t mangle -A ${CHAIN_NAME}_PREROUTING -p udp -j TPROXY --on-port $TPROXY_PORT --on-ip 127.0.0.1 --tproxy-mark $MARK
    
    # OUTPUT 链规则
    # 已标记的包不再处理 (避免循环)
    iptables -t mangle -A ${CHAIN_NAME}_OUTPUT -m mark --mark $MARK -j RETURN
    # 入站服务端流量不代理 (mark 255，避免服务端出站被劫持形成回环)
    iptables -t mangle -A ${CHAIN_NAME}_OUTPUT -m mark --mark $SERVER_MARK -j RETURN
    # 本机出站 TCP/UDP 打标记
    iptables -t mangle -A ${CHAIN_NAME}_OUTPUT -p tcp -j MARK --set-mark $MARK
    iptables -t mangle -A ${CHAIN_NAME}_OUTPUT -p udp -j MARK --set-mark $MARK
    
    # 挂载到主链
    iptables -t mangle -A PREROUTING -j ${CHAIN_NAME}_PREROUTING 2>/dev/null || true
    iptables -t mangle -A OUTPUT -j ${CHAIN_NAME}_OUTPUT 2>/dev/null || true
    
    # ========== IPv6 规则 ==========
    if command -v ip6tables &> /dev/null; then
        log "Adding IPv6 TProxy rules..."
        
        # 创建自定义链
        ip6tables -t mangle -N ${CHAIN_NAME}_PREROUTING 2>/dev/null || true
        ip6tables -t mangle -N ${CHAIN_NAME}_OUTPUT 2>/dev/null || true
        
        # 本地地址不代理
        for net in $LOCAL_NETS6; do
            ip6tables -t mangle -A ${CHAIN_NAME}_PREROUTING -d $net -j RETURN
            ip6tables -t mangle -A ${CHAIN_NAME}_OUTPUT -d $net -j RETURN
        done
        
        # socket 匹配
        ip6tables -t mangle -A ${CHAIN_NAME}_PREROUTING -p tcp -m socket --transparent -j MARK --set-mark $MARK
        ip6tables -t mangle -A ${CHAIN_NAME}_PREROUTING -p udp -m socket --transparent -j MARK --set-mark $MARK
        ip6tables -t mangle -A ${CHAIN_NAME}_PREROUTING -m socket -j RETURN
        
        # TProxy 规则
        ip6tables -t mangle -A ${CHAIN_NAME}_PREROUTING -p tcp -j TPROXY --on-port $TPROXY_PORT --on-ip ::1 --tproxy-mark $MARK
        ip6tables -t mangle -A ${CHAIN_NAME}_PREROUTING -p udp -j TPROXY --on-port $TPROXY_PORT --on-ip ::1 --tproxy-mark $MARK
        
        # OUTPUT 链规则
        ip6tables -t mangle -A ${CHAIN_NAME}_OUTPUT -m mark --mark $MARK -j RETURN
        ip6tables -t mangle -A ${CHAIN_NAME}_OUTPUT -p tcp -j MARK --set-mark $MARK
        ip6tables -t mangle -A ${CHAIN_NAME}_OUTPUT -p udp -j MARK --set-mark $MARK
        
        # 挂载到主链
        ip6tables -t mangle -A PREROUTING -j ${CHAIN_NAME}_PREROUTING 2>/dev/null || true
        ip6tables -t mangle -A OUTPUT -j ${CHAIN_NAME}_OUTPUT 2>/dev/null || true
        
        log "IPv6 TProxy rules added"
    else
        log "ip6tables not available, skipping IPv6 rules"
    fi
    
    log "iptables TProxy rules added successfully"
}

# 删除 TProxy 规则 (完整清理)
del_tproxy_rules() {
    log "Deleting iptables TProxy rules (full cleanup)..."
    
    # ========== IPv4 清理 ==========
    # 从主链移除 (可能有多条，循环删除)
    while iptables -t mangle -D PREROUTING -j ${CHAIN_NAME}_PREROUTING 2>/dev/null; do :; done
    while iptables -t mangle -D OUTPUT -j ${CHAIN_NAME}_OUTPUT 2>/dev/null; do :; done
    
    # 清空并删除自定义链
    iptables -t mangle -F ${CHAIN_NAME}_PREROUTING 2>/dev/null || true
    iptables -t mangle -X ${CHAIN_NAME}_PREROUTING 2>/dev/null || true
    iptables -t mangle -F ${CHAIN_NAME}_OUTPUT 2>/dev/null || true
    iptables -t mangle -X ${CHAIN_NAME}_OUTPUT 2>/dev/null || true
    
    # 删除 IPv4 策略路由 (可能有多条，循环删除)
    while ip rule del fwmark $MARK lookup $TABLE_ID 2>/dev/null; do :; done
    ip route del local 0.0.0.0/0 dev lo table $TABLE_ID 2>/dev/null || true
    
    # ========== IPv6 清理 ==========
    if command -v ip6tables &> /dev/null; then
        # 从主链移除
        while ip6tables -t mangle -D PREROUTING -j ${CHAIN_NAME}_PREROUTING 2>/dev/null; do :; done
        while ip6tables -t mangle -D OUTPUT -j ${CHAIN_NAME}_OUTPUT 2>/dev/null; do :; done
        
        # 清空并删除自定义链
        ip6tables -t mangle -F ${CHAIN_NAME}_PREROUTING 2>/dev/null || true
        ip6tables -t mangle -X ${CHAIN_NAME}_PREROUTING 2>/dev/null || true
        ip6tables -t mangle -F ${CHAIN_NAME}_OUTPUT 2>/dev/null || true
        ip6tables -t mangle -X ${CHAIN_NAME}_OUTPUT 2>/dev/null || true
        
        # 删除 IPv6 策略路由
        while ip -6 rule del fwmark $MARK table $TABLE_ID 2>/dev/null; do :; done
        ip -6 route del local ::/0 dev lo table $TABLE_ID 2>/dev/null || true
    fi
    
    log "iptables TProxy rules deleted"
}

# 显示状态
status() {
    echo "=== IPv4 Policy Routing ==="
    ip rule list | grep "fwmark $MARK" || echo "No fwmark rules"
    echo ""
    echo "=== IPv6 Policy Routing ==="
    ip -6 rule list | grep "fwmark $MARK" 2>/dev/null || echo "No IPv6 fwmark rules"
    echo ""
    echo "=== iptables Mangle Rules (IPv4) ==="
    iptables -t mangle -L ${CHAIN_NAME}_PREROUTING -n -v 2>/dev/null || echo "Chain not found"
    iptables -t mangle -L ${CHAIN_NAME}_OUTPUT -n -v 2>/dev/null || echo "Chain not found"
    echo ""
    echo "=== ip6tables Mangle Rules (IPv6) ==="
    ip6tables -t mangle -L ${CHAIN_NAME}_PREROUTING -n -v 2>/dev/null || echo "Chain not found"
    ip6tables -t mangle -L ${CHAIN_NAME}_OUTPUT -n -v 2>/dev/null || echo "Chain not found"
}

# 主入口
case "$1" in
    start)
        check_iptables
        add_tproxy_rules
        ;;
    stop)
        del_tproxy_rules
        ;;
    restart)
        del_tproxy_rules
        add_tproxy_rules
        ;;
    status)
        status
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}"
        exit 1
        ;;
esac

