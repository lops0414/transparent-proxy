#!/bin/bash
# ==============================================================================
# 终极版 V6.1：事件驱动 + 并发双协议探测 + 系统级安全透明代理
# 特性：
#  1. 非 root 自动 exec sudo 提权（无多余父进程）
#  2. 自动定位 redsocks UID，杜绝回环死锁
#  3. 智能检测 SSH 服务名（ssh / sshd）
#  4. FIFO + 早停并发扫描，闪电级端口探测（已修复 Broken pipe）
#  5. IPv6 优雅阻断，触发 Happy Eyeballs 回退
#  6. 优雅捕获信号，清理无残留
# ==============================================================================

# --- 1. 自动提权（进程替换，无多余子进程） ---
if [ "$(id -u)" -ne 0 ]; then
	echo "⚡ 正在通过 sudo 原地提权运行..."
	exec sudo bash "$0" "$@"
fi

# --- 2. 自动定位 redsocks 运行用户（防死循环的关键） ---
REDSOCKS_USER=$(id -u redsocks 2>/dev/null)
if [ -z "$REDSOCKS_USER" ]; then
	REDSOCKS_USER=$(systemctl show -p User redsocks 2>/dev/null | awk -F= '{print $2}')
	[ -z "$REDSOCKS_USER" ] && REDSOCKS_USER="0"
fi
echo "👤 检测到 redsocks 运行身份 UID: [$REDSOCKS_USER]"

# --- 3. 智能检测 SSH 服务名 ---
detect_ssh_service() {
	if systemctl is-active --quiet ssh; then
		echo "ssh"
	elif systemctl is-active --quiet sshd; then
		echo "sshd"
	else
		systemctl list-units --type=service --state=active 2>/dev/null | grep -iE 'ssh' | awk '{print $1}' | head -n 1 | sed 's/\.service//'
	fi
}
LOG_UNIT=$(detect_ssh_service)
[ -z "$LOG_UNIT" ] && { echo "❌ 错误: 未检测到运行中的 SSH 服务"; exit 1; }
echo "🔍 监听 SSH 服务: [$LOG_UNIT]"

# --- 4. 配置常量 ---
REDSOCKS_PORT=12345
REDSOCKS_CONF="/etc/redsocks.conf"
TEST_URL="http://cp.cloudflare.com/generate_204"

# --- 5. 函数: 探测协议（纯状态码返回，杜绝并发 Broken Pipe） ---
detect_proto_and_test() {
	local port=$1
	local code_http=$(curl --proxy "http://127.0.0.1:$port" -s -o /dev/null -w "%{http_code}" --connect-timeout 1 --max-time 2 "$TEST_URL" 2>/dev/null)
	if [ "$code_http" = "204" ] || [ "$code_http" = "200" ]; then
		return 0 # 0 代表 http-connect
	fi

	local code_socks=$(curl --proxy "socks5h://127.0.0.1:$port" -s -o /dev/null -w "%{http_code}" --connect-timeout 1 --max-time 2 "$TEST_URL" 2>/dev/null)
	if [ "$code_socks" = "204" ] || [ "$code_socks" = "200" ]; then
		return 1 # 1 代表 socks5
	fi

	return 2 # 2 代表彻底失败
}

# --- 6. 函数: 安全优雅地清理防火墙链 ---
cleanup_iptables() {
	iptables -t nat -D OUTPUT -p tcp -j REDSOCKS 2>/dev/null
	iptables -t nat -F REDSOCKS 2>/dev/null
	iptables -t nat -X REDSOCKS 2>/dev/null

	if command -v ip6tables >/dev/null 2>&1; then
		ip6tables -D OUTPUT -p tcp -j REDSOCKS6_BLOCK 2>/dev/null
		ip6tables -F REDSOCKS6_BLOCK 2>/dev/null
		ip6tables -X REDSOCKS6_BLOCK 2>/dev/null
	fi
}

# --- 7. 函数: 构建透明代理链 ---
setup_iptables() {
	cleanup_iptables

	# [IPv4 劫持规则]
	iptables -t nat -N REDSOCKS
	iptables -t nat -A REDSOCKS -d 0.0.0.0/8 -j RETURN
	iptables -t nat -A REDSOCKS -d 10.0.0.0/8 -j RETURN
	iptables -t nat -A REDSOCKS -d 127.0.0.0/8 -j RETURN
	iptables -t nat -A REDSOCKS -d 169.254.0.0/16 -j RETURN
	iptables -t nat -A REDSOCKS -d 172.16.0.0/12 -j RETURN
	iptables -t nat -A REDSOCKS -d 192.168.0.0/16 -j RETURN
	iptables -t nat -A REDSOCKS -d 224.0.0.0/4 -j RETURN
	iptables -t nat -A REDSOCKS -d 240.0.0.0/4 -j RETURN
	iptables -t nat -A REDSOCKS -m owner --uid-owner "$REDSOCKS_USER" -j RETURN
	iptables -t nat -A REDSOCKS -p tcp -j REDIRECT --to-ports $REDSOCKS_PORT
	iptables -t nat -A OUTPUT -p tcp -j REDSOCKS

	# [IPv6 优雅阻断规则]
	if command -v ip6tables >/dev/null 2>&1; then
		ip6tables -N REDSOCKS6_BLOCK 2>/dev/null
		ip6tables -A REDSOCKS6_BLOCK -d ::1/128 -j RETURN
		ip6tables -A REDSOCKS6_BLOCK -d fe80::/10 -j RETURN
		ip6tables -A REDSOCKS6_BLOCK -d fc00::/7 -j RETURN
		ip6tables -A REDSOCKS6_BLOCK -m owner --uid-owner "$REDSOCKS_USER" -j RETURN
		ip6tables -A REDSOCKS6_BLOCK -p tcp -j REJECT --reject-with tcp-reset
		ip6tables -A OUTPUT -p tcp -j REDSOCKS6_BLOCK 2>/dev/null
	fi
}

# --- 8. 函数: 并发探测、配置并应用透明代理 ---
apply_transparent_proxy() {
	echo "[$(date '+%Y-%m-%d %H:%M:%S')] 正在并发扫描 SSH 隧道端口与协议..."
	local found_port=""
	local found_type=""

	local ports=$(ss -tlnH 2>/dev/null | awk '{print $4}' | awk -F':' '{print $NF}' | sort -u | grep -v -E '^22$|^80$|^443$|^53$|^$')

	if [ -n "$ports" ]; then
		local fifo=$(mktemp -u)
		mkfifo "$fifo"
		local pids=()

		# 并发测试所有候选端口
		for port in $ports; do
			(
				detect_proto_and_test "$port"
				local res=$?
				if [ $res -eq 0 ]; then
					echo "$port|http-connect" > "$fifo" 2>/dev/null
				elif [ $res -eq 1 ]; then
					echo "$port|socks5" > "$fifo" 2>/dev/null
				fi
			) &
			pids+=($!)
		done

		# 阻塞等待第一个成功结果（最多 5 秒）
		local result=$(timeout 5 cat "$fifo" | head -n 1)

		# 强杀所有未完成的测试进程
		for pid in "${pids[@]}"; do
			kill -9 "$pid" 2>/dev/null
		done
		wait 2>/dev/null
		rm -f "$fifo"

		if [ -n "$result" ]; then
			found_port=$(echo "$result" | cut -d'|' -f1)
			found_type=$(echo "$result" | cut -d'|' -f2)
		fi
	fi

	if [ -n "$found_port" ]; then
		echo "[$(date '+%Y-%m-%d %H:%M:%S')] ✅ 命中可用代理: 端口 [$found_port], 协议类型 [$found_type]"

		# 使用支持 Tab 缩进的 <<-EOF 优雅写入（内部必须是 Tab 键，不能用空格）
		cat <<-EOF > "$REDSOCKS_CONF"
			base {
				log_debug = off;
				log_info = on;
				daemon = on;
				redirector = iptables;
			}
			redsocks {
				local_ip = 127.0.0.1;
				local_port = $REDSOCKS_PORT;
				ip = 127.0.0.1;
				port = $found_port;
				type = $found_type;
			}
		EOF
		chmod 644 "$REDSOCKS_CONF"

		systemctl restart redsocks 2>/dev/null || service redsocks restart 2>/dev/null
		setup_iptables
		echo "[$(date '+%Y-%m-%d %H:%M:%S')] 🚀 系统级透明代理已激活"
	else
		echo "[$(date '+%Y-%m-%d %H:%M:%S')] ❌ 未检测到可用端口，回滚清理代理规则"
		cleanup_iptables
		systemctl stop redsocks 2>/dev/null || service redsocks stop 2>/dev/null
	fi
}

# 支持作为单独命令接收清理参数: ./script.sh cleanup
if [ "$1" = "cleanup" ]; then
	cleanup_iptables
	exit 0
fi

# --- 9. 信号捕获与运行循环（优雅清理子进程） ---
trap 'echo -e "\n正在安全清理防火墙规则并退出..."; pkill -P $$ journalctl 2>/dev/null; cleanup_iptables; exit 0' SIGINT SIGTERM

cleanup_iptables
apply_transparent_proxy

echo "[$(date '+%Y-%m-%d %H:%M:%S')] 📡 日志监听已就绪，实时监控 [$LOG_UNIT] 事件..."

journalctl -f -u "$LOG_UNIT" -n 0 2>/dev/null | while read -r line; do
	if echo "$line" | grep -qiE "remote forward success|Accepted publickey|Accepted password"; then
		sleep 0.5
		apply_transparent_proxy
	fi
	if echo "$line" | grep -qiE "Received disconnect|session closed|Closed connection|Disconnected from"; then
		sleep 0.5
		apply_transparent_proxy
	fi
done
