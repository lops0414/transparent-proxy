#!/bin/bash
# ==============================================================================
# transparent-proxy-daemon.sh
# SSH 反向隧道 → 系统级透明代理守护进程            Version: V7.1
# ------------------------------------------------------------------------------
# 本版修复 V6.1 的两个致命缺陷：
#
#  【缺陷 1】先启动本服务、后建立 SSH 反向隧道时毫无反应
#     真因 A：detect_ssh_service 用 `grep -iE 'ssh'` 匹配 systemctl 的整行输出，
#             会把本服务自己的描述 "...via SSH Reverse Tunnel" 当成 SSH 服务，
#             于是 journalctl 一直在监听自己，永远收不到登录事件。
#     真因 B：V6.1 依赖的正则 "remote forward success" 是 **SSH 客户端 -v 的
#             debug 日志**，服务端 sshd 默认 LogLevel=INFO 根本不会写这一行。
#             服务端真实文本只有：
#               Accepted password for pi from 192.168.3.52 port 62004 ssh2
#               Accepted publickey for pi from ... ssh2: ED25519 SHA256:...
#               pam_unix(sshd:session): session opened for user pi(uid=1000) ...
#               Received disconnect from ...:11: disconnected by user
#               Disconnected from user pi 192.168.3.52 port 62004
#               pam_unix(sshd:session): session closed for user pi
#     真因 C：Ubuntu 24.04 默认 ssh.socket 套接字激活，ssh.service 平时处于
#             inactive，`systemctl is-active ssh` 返回非 0，直接掉进错误分支。
#
#     本版对策：三重事件源，任一命中即可驱动
#       ① 日志事件  journalctl -f -t sshd（按 syslog 标识符过滤，与 unit 名、
#                   套接字激活、sshd 重启全部解耦；文本用宽松正则兜住）
#       ② 套接字边缘事件  每 TICK 秒对比内核 socket 表，只看"新增的监听端口"
#                   —— 反向隧道建立时必然新增一个监听端口，这是比日志更硬的
#                   事实（即使 LogLevel 调成 SUCCESS 也照样生效）
#       ③ 健康看门狗  隧道端口消失 / 嗅探代理退出 / 链路 204 自检连续失败
#                   → 立即拆规则
#
#  【缺陷 2】断开反向隧道后上不了网
#     真因：断开事件没触发 reconcile → iptables 规则继续把流量劫持到 12345，
#           而 redsocks 背后是死的 7890 → 全站超时。另外 V6.1 用
#           `id -u redsocks`（=123）做 owner 豁免，可打包的 redsocks.service
#           实际以 root 运行（User= 为空），豁免对象根本是错的。
#     本版对策：
#       · 拆规则顺序反转为"先摘 OUTPUT 跳转、再清链"，摘掉瞬间即恢复直连
#       · 任何失败路径（探测不到 / 配置非法 / redsocks 起不来 / 自检失败）
#        一律 fail-open：拆规则 + 停 redsocks
#       · 健康看门狗兜住"隧道被静默掐断、日志没有任何记录"的极端情况
#       · 双向 conntrack 豁免：已有连接不再被重定向，切换过程不断流
#       · 三层兜底：进程 trap(EXIT/INT/TERM/HUP) + systemd ExecStopPost + 启动自清
#  V7.1 变更：本地代理从 redsocks 换成本仓库的 transparent-sniffer.py。
#     redsocks 用 SO_ORIGINAL_DST 只拿得到 IP，向反代发的是 `CONNECT <IP>:443`；
#     本机 DNS 一旦被投毒（实测 google 被解析成 Facebook/Twitter 的 IP），
#     反代再强也只能把包送到那个假地址。嗅探器改从 TLS ClientHello 的 SNI
#     或 HTTP 的 Host 头取出真实域名，发 `CONNECT <域名>:443`，由反代那一侧
#     解析——本机 DNS 干不干净都不影响，也不必在 /etc/hosts 里写死任何 IP。
# ------------------------------------------------------------------------------
# 用法：
#   transparent-proxy-daemon.sh            前台运行（systemd 用这个）
#   transparent-proxy-daemon.sh cleanup    紧急恢复网络（摘除全部规则）
#   transparent-proxy-daemon.sh status     查看当前状态
#   transparent-proxy-daemon.sh probe      手动诊断：列出候选端口并逐个探测
# ------------------------------------------------------------------------------

set -u
umask 022

# ============================== 可覆盖参数 ==============================
# 仅供排障/测试覆盖，生产环境用默认值即可。
STATE_DIR=${STATE_DIR:-/run/transparent-proxy}

# 内置嗅探代理：监听端口（iptables REDIRECT 的目标）与可执行文件
PROXY_PORT=${PROXY_PORT:-12345}
SNIFFER_BIN=${SNIFFER_BIN:-/usr/local/lib/transparent-proxy/transparent-sniffer.py}
SNIFFER_LOG=${SNIFFER_LOG:-1}           # 1 = 每条连接都记到 $STATE_DIR/sniffer.log（0 关闭）
SNIFF_TIMEOUT=${SNIFF_TIMEOUT:-0.8}     # 等客户端首包（含 SNI）的时长
BLOCK_IPV6=${BLOCK_IPV6:-1}             # 1 = 阻断直连 IPv6（隧道只走 IPv4，避免绕过代理）
EXEMPT_UIDS=${EXEMPT_UIDS:-}            # 这些 UID 的进程不走透明代理（空格分隔，如 65534）
TUNNEL_IP=${TUNNEL_IP:-127.0.0.1}       # 反向隧道在树莓派上的落地地址
TEST_URL=${TEST_URL:-http://cp.cloudflare.com/generate_204}       # 探测上游代理
VERIFY_URL=${VERIFY_URL:-https://cp.cloudflare.com/generate_204}  # 端到端自检（必须 https，才会触发 CONNECT）

TICK=${TICK:-1}                         # 事件循环节拍（秒）
PROBE_ROUNDS=${PROBE_ROUNDS:-3}         # 单次校准的探测轮数（覆盖"端口刚 bind"的竞态）
PROBE_GAP=${PROBE_GAP:-0.4}             # 轮间隔（秒）
PROBE_WAIT=${PROBE_WAIT:-4}             # 单轮内等待最早结果的上限（秒）
PROBE_CONNECT_TIMEOUT=${PROBE_CONNECT_TIMEOUT:-1}
PROBE_MAX_TIME=${PROBE_MAX_TIME:-2}
HEALTH_EVERY=${HEALTH_EVERY:-20}        # 每 N 拍做一次端到端 204 自检
HEALTH_FAIL_LIMIT=${HEALTH_FAIL_LIMIT:-2}
MIN_RECONCILE_GAP=${MIN_RECONCILE_GAP:-2}   # 同一状态的最小重入间隔（秒）
SSH_PORTS=${SSH_PORTS:-22}              # 这些端口不作为隧道候选
EXTRA_EXCLUDE_PORTS=${EXTRA_EXCLUDE_PORTS:-53 139 445 631 3306 3389}

# ============================== 运行期状态 ==============================
MODE=down                 # down | up
TUNNEL_PORT=""
TUNNEL_TYPE=""
SNIFFER_PID=""            # 内置嗅探代理进程
KNOWN_PORTS=""            # 上一拍的监听端口快照
LAST_RECONCILE=0
RETRY_AT=0
RETRY_DELAY=5
HEALTH_TICK=0
HEALTH_FAILS=0
JPID=""
LOG_MATCH=()
FD_OPEN=0

# ============================== 基础工具 ==============================
log() { printf '[%s] %s\n' "$(date '+%F %T')" "$*"; }
die() { log "❌ $*"; exit 1; }

have() { command -v "$1" >/dev/null 2>&1; }

# 自动提权：非 root 时原地替换为 sudo（不留下多余父进程）。
# 测试/调试可用 TPD_SKIP_ROOT_CHECK=1 跳过。
if [ "$(id -u)" -ne 0 ] && [ "${TPD_SKIP_ROOT_CHECK:-0}" != "1" ]; then
	echo "⚡ 需要 root 权限，正在通过 sudo 原地提权..."
	exec sudo -- bash "$0" "$@"
fi

# ============================== 子命令 ==============================
SUB=${1:-run}

# ------------------------------------------------------------------ 规则存在性
rules_present() {
	iptables -t nat -C OUTPUT -p tcp -j TRANSPROXY >/dev/null 2>&1
}

# ------------------------------------------------------------------ 清理防火墙
# 顺序至关重要：先把 OUTPUT 的跳转摘掉（这一刻流量立刻回直连），
# 再清空、删除自定义链。任何一步失败都不影响后续步骤。
cleanup_iptables() {
	local removed=0 ch

	if have iptables; then
		# 新链名 + V7.0 遗留的旧链名都要清，保证升级/降级都干净
		for ch in TRANSPROXY REDSOCKS; do
			while iptables -t nat -C OUTPUT -p tcp -j "$ch" >/dev/null 2>&1; do
				iptables -t nat -D OUTPUT -p tcp -j "$ch" >/dev/null 2>&1 || break
				removed=1
			done
			iptables -t nat -F "$ch" >/dev/null 2>&1 || true
			iptables -t nat -X "$ch" >/dev/null 2>&1 || true
		done
	fi

	if have ip6tables; then
		for ch in TRANSPROXY6_BLOCK REDSOCKS6_BLOCK; do
			while ip6tables -t nat -C OUTPUT -p tcp -j "$ch" >/dev/null 2>&1; do
				ip6tables -t nat -D OUTPUT -p tcp -j "$ch" >/dev/null 2>&1 || break
				removed=1
			done
			# 兼容 V6.1 把 IPv6 链挂在 filter 表的写法
			while ip6tables -C OUTPUT -p tcp -j "$ch" >/dev/null 2>&1; do
				ip6tables -D OUTPUT -p tcp -j "$ch" >/dev/null 2>&1 || break
				removed=1
			done
			ip6tables -t nat -F "$ch" >/dev/null 2>&1 || true
			ip6tables -t nat -X "$ch" >/dev/null 2>&1 || true
			ip6tables -F "$ch" >/dev/null 2>&1 || true
			ip6tables -X "$ch" >/dev/null 2>&1 || true
		done
	fi

	[ "$removed" = 1 ] && log "🧹 已摘除透明代理规则，直连网络已恢复"
	return 0
}

# ------------------------------------------------------------------ 安装规则
# 注意：IPv6 用 nat 表会因内核不支持 nat6 而失败，因此 IPv6 阻断走 filter 表。
setup_iptables() {
	cleanup_iptables

	iptables -t nat -N TRANSPROXY || return 1
	# 1) 已建立的连接一律放行：保证切换规则时不打断正在传输的数据流
	iptables -t nat -A TRANSPROXY -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN || return 1
	# 2) 保留地址 / 内网 / 回环 不劫持
	local net
	for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
	           192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
		iptables -t nat -A TRANSPROXY -d "$net" -j RETURN || return 1
	done
	# 3) 嗅探代理自己连上游端点的这条连接绝不重定向（防回环）
	iptables -t nat -A TRANSPROXY -p tcp -d "$TUNNEL_IP" --dport "$TUNNEL_PORT" -j RETURN || return 1
	# 4) 嗅探代理本地监听端口本身
	iptables -t nat -A TRANSPROXY -p tcp --dport "$PROXY_PORT" -j RETURN || return 1
	# 5) 显式豁免的 UID：本机某些进程（如自带上游的测试服务）需要直连
	local uid
	for uid in $EXEMPT_UIDS; do
		iptables -t nat -A TRANSPROXY -m owner --uid-owner "$uid" -j RETURN || return 1
	done
	# 6) 其余 TCP 全部重定向到嗅探代理
	iptables -t nat -A TRANSPROXY -p tcp -j REDIRECT --to-ports "$PROXY_PORT" || return 1
	# 7) 最后一步才挂到 OUTPUT —— 链构建完整后才生效，把断流窗口压到最小
	iptables -t nat -A OUTPUT -p tcp -j TRANSPROXY || return 1

	# ---------------------------------------------------------------- IPv6
	# 走 filter 表，不走 nat：nat 表不允许 REJECT，规则会静默装不上（实测就是这样，
	# IPv6 一直绕过代理直连）。这里用 tcp-reset 让应用立刻回退到 IPv4，
	# 从而回到被劫持的 TCP 链路上；本机/链路本地/ULA 一律放行。
	if [ "$BLOCK_IPV6" = 1 ] && have ip6tables; then
		ip6tables -N TRANSPROXY6_BLOCK 2>/dev/null || true
		ip6tables -F TRANSPROXY6_BLOCK 2>/dev/null || true
		ip6tables -A TRANSPROXY6_BLOCK -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN 2>/dev/null || true
		ip6tables -A TRANSPROXY6_BLOCK -d ::1/128 -j RETURN 2>/dev/null || true
		ip6tables -A TRANSPROXY6_BLOCK -d fe80::/10 -j RETURN 2>/dev/null || true
		ip6tables -A TRANSPROXY6_BLOCK -d fc00::/7 -j RETURN 2>/dev/null || true
		ip6tables -A TRANSPROXY6_BLOCK -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || true
		ip6tables -A OUTPUT -p tcp -j TRANSPROXY6_BLOCK 2>/dev/null || true
	fi
	return 0
}

# ------------------------------------------------------------------ 端口快照
# 兼容 IPv4 / IPv6 / 通配：0.0.0.0:22  [::]:22  127.0.0.53%lo:53  *:3389
eligible_ports() {
	local p
	while read -r p; do
		[ -z "$p" ] && continue
		case $p in ''|*[!0-9]*) continue ;; esac
		[ "$p" -lt 1024 ] && continue
		[ "$p" = "$PROXY_PORT" ] && continue
		case " $SSH_PORTS $EXTRA_EXCLUDE_PORTS " in *" $p "*) continue ;; esac
		printf '%s\n' "$p"
	done < <(ss -Hltn 2>/dev/null | awk '{print $4}' | sed -E 's/.*:([0-9]+)$/\1/' | sort -un)
}

snapshot_ports() {
	eligible_ports | tr '\n' ' ' | sed -E 's/^ +//; s/ +$//'
}

port_listening() {
	ss -Hltn "sport = :$1" 2>/dev/null | grep -q .
}

# 嗅探代理是否活着：进程在 + 端口在听，两个条件都满足才算健康
sniffer_alive() {
	[ -n "$SNIFFER_PID" ] || return 1
	kill -0 "$SNIFFER_PID" 2>/dev/null || return 1
	port_listening "$PROXY_PORT"
}

# ------------------------------------------------------------------ 协议探测
# 单端口探测：成功则把 "port|type" 原子写入结果目录。
# 用"结果文件"而非 FIFO：并发子进程之间完全没有共享管道，
# 从结构上消灭了 SIGPIPE / Broken pipe（V6.1 的 head -n1 早停正是踩在这里）。
probe_one() {
	local port=$1 dir=$2 code

	code=$(curl --noproxy '' --proxy "http://127.0.0.1:$port" -s -o /dev/null \
		-w '%{http_code}' --connect-timeout "$PROBE_CONNECT_TIMEOUT" \
		--max-time "$PROBE_MAX_TIME" "$TEST_URL" 2>/dev/null) || true
	case $code in
		2??|3??) printf '%s|http-connect\n' "$port" >"$dir/r.$port"; return 0 ;;
	esac

	code=$(curl --noproxy '' --proxy "socks5h://127.0.0.1:$port" -s -o /dev/null \
		-w '%{http_code}' --connect-timeout "$PROBE_CONNECT_TIMEOUT" \
		--max-time "$PROBE_MAX_TIME" "$TEST_URL" 2>/dev/null) || true
	case $code in
		2??|3??) printf '%s|socks5\n' "$port" >"$dir/r.$port"; return 0 ;;
	esac

	return 1
}

# 并发探测一组端口，返回 "port|type"；全部失败返回空并 return 1。
probe_ports() {
	local dir wait_ms=0 f pid
	local -a pids=()
	local result=""

	dir=$(mktemp -d "$STATE_DIR/probe.XXXXXX") || return 1

	local p
	for p in "$@"; do
		probe_one "$p" "$dir" &
		pids+=("$!")
	done

	while [ "$wait_ms" -lt $((PROBE_WAIT * 1000)) ]; do
		f=$(find "$dir" -name 'r.*' -type f 2>/dev/null | head -n 1)
		if [ -n "$f" ]; then
			result=$(cat "$f" 2>/dev/null)
			break
		fi
		sleep 0.05
		wait_ms=$((wait_ms + 50))
	done

	for pid in "${pids[@]}"; do kill -9 "$pid" 2>/dev/null; done
	wait 2>/dev/null
	rm -rf "$dir"

	[ -n "$result" ] || return 1
	printf '%s\n' "$result"
}

# ------------------------------------------------------------------ 嗅探代理
# 用带 SNI/Host 嗅探的透明代理取代 redsocks。核心差别只有一句话：
#   redsocks 递给上游的是 `CONNECT <IP>:443`（本机 DNS 说啥就是啥），
#   嗅探代理递给上游的是 `CONNECT <域名>:443`（由反代那一侧去解析）。
# 因此本机 DNS 被污染（本机实测 google 被污染成 Facebook/Twitter 的 IP）
# 也不再影响任何带 SNI 的 TLS 站点，无需在任何地方写死 IP。
# 端口被"上一次异常退出、pidfile 又已丢失"的实例占着时接管它。
# 只杀 cmdline 里确实是本嗅探器的进程，绝不按名字扫。
reclaim_proxy_port() {
	local pid
	for pid in $(ss -Hltnp "sport = :$PROXY_PORT" 2>/dev/null \
			| grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u); do
		[ -n "$pid" ] || continue
		if tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -qF "$SNIFFER_BIN"; then
			log "🧹 接管残留嗅探进程 PID $pid（占用端口 $PROXY_PORT）"
			kill "$pid" 2>/dev/null || true
			sleep 0.2
		fi
	done
}

start_sniffer() {
	local up_port=$1 up_type=${2:-http-connect}

	stop_sniffer
	reclaim_proxy_port
	mkdir -p "$STATE_DIR" 2>/dev/null || true
	# 日志超过 1MB 就清空，避免在 SD 卡上无限增长
	if [ -f "$STATE_DIR/sniffer.log" ] && \
	   [ "$(stat -c %s "$STATE_DIR/sniffer.log" 2>/dev/null || echo 0)" -gt 1048576 ]; then
		: >"$STATE_DIR/sniffer.log"
	fi

	SNIFF_PORT="$PROXY_PORT" \
	UPSTREAM_HOST="$TUNNEL_IP" \
	UPSTREAM_PORT="$up_port" \
	UPSTREAM_TYPE="$up_type" \
	SNIFF_LOG="$SNIFFER_LOG" \
	SNIFF_TIMEOUT="$SNIFF_TIMEOUT" \
	python3 "$SNIFFER_BIN" >>"$STATE_DIR/sniffer.log" 2>&1 &
	SNIFFER_PID=$!
	printf '%s\n' "$SNIFFER_PID" >"$STATE_DIR/sniffer.pid" 2>/dev/null || true

	for _ in $(seq 1 40); do
		sniffer_alive && return 0
		# 进程已经死了就不用再等
		kill -0 "$SNIFFER_PID" 2>/dev/null || break
		sleep 0.1
	done
	stop_sniffer
	return 1
}

stop_sniffer() {
	if [ -n "$SNIFFER_PID" ]; then
		kill "$SNIFFER_PID" 2>/dev/null || true
		wait "$SNIFFER_PID" 2>/dev/null || true
		SNIFFER_PID=""
	fi
	# 兜底：清掉上次异常退出留下的孤儿实例。
	# 只认 pidfile 里的 PID，并且核对它的 cmdline 确实是我们这个脚本，
	# 绝不用 pkill -f 按名字扫（那样会误杀命令行里恰好带这串字符的无关进程）。
	local pf="$STATE_DIR/sniffer.pid" old=""
	[ -r "$pf" ] && old=$(cat "$pf" 2>/dev/null)
	if [ -n "$old" ] && kill -0 "$old" 2>/dev/null; then
		if tr '\0' ' ' <"/proc/$old/cmdline" 2>/dev/null | grep -qF "$SNIFFER_BIN"; then
			kill "$old" 2>/dev/null || true
			wait "$old" 2>/dev/null || true
		fi
	fi
	rm -f "$pf"
	return 0
}

# 升级路径：旧版靠 redsocks 占着 12345，不让位的话嗅探代理根本 bind 不上。
retire_redsocks() {
	have systemctl || return 0
	if systemctl is-enabled --quiet redsocks 2>/dev/null \
	   || systemctl is-active --quiet redsocks 2>/dev/null; then
		log "🔻 停用旧组件 redsocks（已由内置嗅探代理取代）"
		systemctl --no-block disable --now redsocks >/dev/null 2>&1 || true
		sleep 0.3
	fi
	return 0
}

# 端到端自检：**不带任何 --proxy 参数**直接请求，流量必须被 iptables 劫持，
# 依次穿过嗅探代理 → 上游反代。这才是真正验证"透明"的路径。
#
# 注意：绝不能写成 curl --proxy http://127.0.0.1:12345 —— 嗅探代理是透明
# 重定向器，它不解析 HTTP 代理请求，而是用 SO_ORIGINAL_DST 取原始目标。
# 直连 12345 时"原始目标"就是 12345 自己，会导致它连自己直到撞满连接上限
# （V6.1 实测 128 conn 全满）。这是 V6.1 自检思路的根本性错误。
verify_transparent() {
	local code
	code=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' \
		--connect-timeout 3 --max-time 5 "$VERIFY_URL" 2>/dev/null) || true
	case $code in
		2??) return 0 ;;
		*) return 1 ;;
	esac
}

# ------------------------------------------------------------------ 状态迁移
save_state() {
	mkdir -p "$STATE_DIR" 2>/dev/null || true
	printf 'MODE=%s\nTUNNEL_PORT=%s\nTUNNEL_TYPE=%s\nSNIFFER_PID=%s\nTICK_AT=%s\n' \
		"$MODE" "$TUNNEL_PORT" "$TUNNEL_TYPE" "$SNIFFER_PID" "$(date +%s)" \
		>"$STATE_DIR/state" 2>/dev/null || true
}

bring_down() {
	local why=$1
	local old_port=$TUNNEL_PORT
	HEALTH_FAILS=0
	HEALTH_TICK=0
	# 先摘跳转 → 网络这一瞬间就恢复了；再停嗅探代理。
	cleanup_iptables
	stop_sniffer
	MODE=down
	TUNNEL_PORT=""
	TUNNEL_TYPE=""
	# 重建"已知端口"基线，但必须把刚刚拆掉的隧道端口排除在外。
	# 否则：隧道断开→端口消失→立刻重连，端口又出现在基线里，
	# 边缘事件被吞掉，状态机永远醒不过来（这是 V7.0 初版的重连 bug）。
	KNOWN_PORTS=$(snapshot_ports)
	if [ -n "$old_port" ]; then
		KNOWN_PORTS=$(printf '%s\n' "$KNOWN_PORTS" | tr ' ' '\n' \
			| grep -vx "$old_port" | tr '\n' ' ' | sed -E 's/ +$//')
	fi
	save_state
	log "🔌 透明代理已关闭（$why），当前为直连"
}

bring_up() {
	local port=$1 type=$2 why=$3

	log "🎯 命中可用代理: 端口 [$port], 协议 [$type]（触发源: $why）"

	if ! start_sniffer "$port" "$type"; then
		log "❌ 嗅探代理启动失败（未监听 $PROXY_PORT）"
		bring_down "嗅探代理启动失败"
		return 1
	fi
	log "🕵 嗅探代理已就绪（$PROXY_PORT → $TUNNEL_IP:$port / $type），域名由反代解析"

	TUNNEL_PORT=$port
	TUNNEL_TYPE=$type
	if ! setup_iptables; then
		log "❌ iptables 规则安装失败"
		bring_down "iptables 安装失败"
		return 1
	fi

	# 规则挂上之后立刻做一次端到端自检（走真实 REDIRECT 路径）。
	# 自检失败就地回滚：宁可短暂失败一次，也绝不把全网长期掐死。
	if ! verify_transparent; then
		log "❌ 透明链路自检失败（$VERIFY_URL 未返回 2xx），立即回滚"
		bring_down "链路自检失败"
		return 1
	fi

	MODE=up
	HEALTH_TICK=0
	HEALTH_FAILS=0
	RETRY_AT=0
	RETRY_DELAY=5
	save_state
	log "🚀 系统级透明代理已激活（$TUNNEL_IP:$port / $type）"
	return 0
}

# 原地修复：隧道端口还在，坏的只是嗅探代理或它到上游的链路。
# 此时没必要走"下线"流程（那会白白把网络切回直连一次），
# 直接重启嗅探代理 → 重装规则 → 再自检。
repair_up() {
	local why=$1
	log "🛠 尝试原地修复（$why）"

	if ! start_sniffer "$TUNNEL_PORT" "$TUNNEL_TYPE"; then
		bring_down "$why：嗅探代理无法启动"
		RETRY_AT=$(( $(date +%s) + RETRY_DELAY ))
		return 1
	fi

	if setup_iptables && verify_transparent; then
		HEALTH_TICK=0
		HEALTH_FAILS=0
		RETRY_AT=0
		save_state
		log "✅ 原地修复成功，透明代理继续工作"
		return 0
	fi

	bring_down "$why：修复失败"
	RETRY_AT=$(( $(date +%s) + RETRY_DELAY ))
	return 1
}

# 校准：探测可用代理 → 应用；找不到 → 回滚并保持直连。
reconcile() {
	local why=$1
	shift || true
	local -a ports=("$@")
	local now result port type

	now=$(date +%s)
	if [ $((now - LAST_RECONCILE)) -lt "$MIN_RECONCILE_GAP" ]; then
		return 0
	fi
	LAST_RECONCILE=$now

	# 未指定端口时，退化为全量候选扫描
	if [ ${#ports[@]} -eq 0 ]; then
		mapfile -t ports < <(eligible_ports)
	fi
	if [ ${#ports[@]} -eq 0 ]; then
		[ "$MODE" = up ] && bring_down "无候选端口"
		return 1
	fi

	log "🔍 正在探测候选端口: ${ports[*]}（触发源: $why）"

	result=""
	for _round in $(seq 1 "$PROBE_ROUNDS"); do
		if result=$(probe_ports "${ports[@]}"); then
			break
		fi
		result=""
		sleep "$PROBE_GAP"
	done

	if [ -z "$result" ]; then
		if [ "$MODE" = up ]; then
			bring_down "候选端口全部探测失败"
		else
			log "❌ 未检测到可用代理，保持直连（${RETRY_DELAY}s 后重试）"
		fi
		# 指数退避：下次重试推迟，避免反复探测同一组无效端口
		RETRY_AT=$(( $(date +%s) + RETRY_DELAY ))
		RETRY_DELAY=$(( RETRY_DELAY * 2 )); [ "$RETRY_DELAY" -gt 60 ] && RETRY_DELAY=60
		return 1
	fi

	port=${result%%|*}
	type=${result##*|}

	# 状态没变就别折腾：避免重复事件导致的嗅探代理反复重启
	if [ "$MODE" = up ] && [ "$port" = "$TUNNEL_PORT" ] && [ "$type" = "$TUNNEL_TYPE" ]; then
		log "✅ 状态未变化（[$port] [$type]），跳过"
		return 0
	fi

	bring_up "$port" "$type" "$why"
}

# ------------------------------------------------------------------ 事件源 ② ③
tick() {
	local now cur newp

	if [ "$MODE" = up ]; then
		# 隧道端口消失 = 反向隧道已断
		if ! port_listening "$TUNNEL_PORT"; then
			bring_down "隧道端口 [$TUNNEL_PORT] 已消失"
			return 0
		fi
		# 嗅探代理掉线：隧道还在，原地修复即可，无需把网络切回直连
		if ! sniffer_alive; then
			repair_up "嗅探代理进程已退出"
			return 0
		fi
		# 周期性链路自检
		HEALTH_TICK=$((HEALTH_TICK + 1))
		if [ "$HEALTH_TICK" -ge "$HEALTH_EVERY" ]; then
			HEALTH_TICK=0
			if verify_transparent; then
				HEALTH_FAILS=0
			else
				HEALTH_FAILS=$((HEALTH_FAILS + 1))
				log "⚠ 链路自检失败（$HEALTH_FAILS/$HEALTH_FAIL_LIMIT）"
				if [ "$HEALTH_FAILS" -ge "$HEALTH_FAIL_LIMIT" ]; then
					repair_up "链路自检连续失败"
					return 0
				fi
			fi
		fi
		KNOWN_PORTS=$(snapshot_ports)
		return 0
	fi

	# MODE=down：只在"监听端口集合发生变化"这个边缘上动作
	cur=$(snapshot_ports)
	if [ "$cur" != "$KNOWN_PORTS" ]; then
		# 若刚做过一次校准，本拍先不动 KNOWN_PORTS，
		# 把这个"边缘"留给下一拍重试，否则会丢事件。
		now=$(date +%s)
		if [ $((now - LAST_RECONCILE)) -lt "$MIN_RECONCILE_GAP" ]; then
			return 0
		fi
		# comm 要求**字典序**输入（不是数值序），否则会报 "file 2 is not in
		# sorted order" 并给出错误的差集。这里必须 LC_ALL=C sort -u。
		newp=$(comm -13 \
			<(printf '%s\n' "$KNOWN_PORTS" | tr ' ' '\n' | sed '/^$/d' | LC_ALL=C sort -u) \
			<(printf '%s\n' "$cur" | tr ' ' '\n' | sed '/^$/d' | LC_ALL=C sort -u) | tr '\n' ' ')
		KNOWN_PORTS=$cur
		newp=$(printf '%s' "$newp" | sed -E 's/^ +//; s/ +$//')
		if [ -n "$newp" ]; then
			# shellcheck disable=SC2086
			reconcile "新增监听端口 [$newp]" $newp
			return 0
		fi
	fi

	# 失败重试（指数退避）
	now=$(date +%s)
	if [ "$RETRY_AT" -gt 0 ] && [ "$now" -ge "$RETRY_AT" ]; then
		# shellcheck disable=SC2086  # 故意按空格拆成多个端口参数
		[ -n "$cur" ] && reconcile "失败重试" $cur
	fi
	return 0
}

# ------------------------------------------------------------------ 事件源 ①
detect_log_matcher() {
	# 优先按 syslog 标识符：与 unit 名、套接字激活、sshd 重启全部解耦。
	# 若本次启动后 sshd 还没写过日志（全新开机），退回按 unit 名匹配。
	if [ -n "$(journalctl -q -o cat -t sshd -n 1 2>/dev/null)" ]; then
		LOG_MATCH=(-t sshd)
		log "🔍 日志事件源: journalctl -f -t sshd"
	else
		LOG_MATCH=(-u ssh -u sshd -u 'ssh@*' -u sshd.service)
		log "🔍 日志事件源: journalctl -f -u ssh -u sshd -u 'ssh@*'"
	fi
}

start_journal() {
	local -a pre=()
	close_journal
	have stdbuf && pre=(stdbuf -oL)
	exec 3< <("${pre[@]}" journalctl -f -n 0 -o cat "${LOG_MATCH[@]}" 2>/dev/null)
	JPID=$!
	FD_OPEN=1
}

close_journal() {
	if [ "$FD_OPEN" = 1 ]; then exec 3<&- 2>/dev/null || true; FD_OPEN=0; fi
	if [ -n "$JPID" ]; then kill "$JPID" 2>/dev/null || true; JPID=""; fi
}

# sshd 在 LogLevel=INFO（默认）下真正会写出来的文本，已按现网日志逐条核对。
# 注意：V6.1 依赖的 "remote forward success" 是客户端 -v 的 debug 输出，
#       服务端永远不会出现，所以它保留在这里只是兼容 LogLevel=DEBUG 的机器。
UP_RE='Accepted (password|publickey|keyboard-interactive|gssapi|hostbased) for |session opened for user|remote forward success|forwarded-tcpip|Server listening on'
DOWN_RE='Received disconnect|Disconnected from (user|port|authenticating)|session closed for user|Connection (closed|reset) by|Received signal|Received SIGHUP|Timeout before authentication'

handle_line() {
	local line=$1
	if [[ $line =~ $UP_RE ]]; then
		log "📡 登录类事件: ${line:0:160}"
		reconcile "SSH 事件"
		return 0
	fi
	if [[ $line =~ $DOWN_RE ]]; then
		log "📡 断开类事件: ${line:0:160}"
		reconcile "SSH 事件"
		return 0
	fi
	return 0
}

# ------------------------------------------------------------------ 退出清理
on_exit() {
	close_journal
	cleanup_iptables
	stop_sniffer
	MODE=down
	save_state
}

trap 'log "收到退出信号，正在安全恢复网络..."; exit 0' INT TERM HUP

# 所有子命令都可能用到状态目录（probe 的临时结果目录就放在这里）
mkdir -p "$STATE_DIR" 2>/dev/null || true

# ============================== 子命令实现 ==============================
case $SUB in
	cleanup)
		cleanup_iptables
		stop_sniffer
		mkdir -p "$STATE_DIR" 2>/dev/null || true
		printf 'MODE=down\n' >"$STATE_DIR/state" 2>/dev/null || true
		log "✅ 已执行紧急清理"
		exit 0
		;;
	status)
		echo "--- 服务状态 ---"
		systemctl is-active transparent-proxy 2>/dev/null || true
		echo "--- 状态文件 ---"
		cat "$STATE_DIR/state" 2>/dev/null || echo "(无状态文件，说明守护进程未运行)"
		echo "--- 嗅探代理 ---"
		eval "$(grep -E '^(TUNNEL_PORT|TUNNEL_TYPE|MODE)=' "$STATE_DIR/state" 2>/dev/null)" 2>/dev/null || true
		if port_listening "$PROXY_PORT"; then
			echo "监听中: 127.0.0.1:$PROXY_PORT（上游 127.0.0.1:${TUNNEL_PORT:-?}）"
		else
			echo "未监听（直连中）"
		fi
		echo "--- 最近解析 ---"
		tail -n 5 "$STATE_DIR/sniffer.log" 2>/dev/null || echo "(无日志)"
		echo "--- iptables ---"
		if rules_present; then
			iptables -t nat -S TRANSPROXY 2>/dev/null
			iptables -t nat -S OUTPUT 2>/dev/null | grep -F TRANSPROXY || true
		else
			echo "(规则未安装 = 直连)"
		fi
		echo "--- 候选端口 ---"
		eligible_ports | tr '\n' ' '; echo
		exit 0
		;;
	probe)
		echo "候选端口: $(snapshot_ports)"
		mapfile -t _p < <(eligible_ports)
		if [ ${#_p[@]} -eq 0 ]; then echo "无候选端口"; exit 1; fi
		if r=$(probe_ports "${_p[@]}"); then
			echo "✅ 探测命中: $r"
			exit 0
		fi
		echo "❌ 未探测到可用代理"
		exit 1
		;;
	run) : ;;
	*)
		sed -n '2,12p' "$0"
		exit 2
		;;
esac

# 只有常驻模式才安装退出陷阱：
# status/probe/cleanup 是瞬时命令，绝不能因为退出而顺手清掉规则。
trap 'on_exit' EXIT

# ============================== 主流程 ==============================
have iptables || die "未找到 iptables，请先 apt install iptables"
have curl || die "未找到 curl，请先 apt install curl"
have python3 || die "未找到 python3，请先 apt install python3"
[ -r "$SNIFFER_BIN" ] || die "未找到嗅探代理 $SNIFFER_BIN"
mkdir -p "$STATE_DIR" || die "无法创建状态目录 $STATE_DIR"

# 单实例互斥：手工调试和 systemd 同时拉起时不会互相打架
exec 9>"$STATE_DIR/daemon.lock"
if ! flock -n 9; then
	die "已有另一个实例在运行（$STATE_DIR/daemon.lock）"
fi

log "=============================================================="
log " 透明代理守护进程 V7.1 启动 (PID $$)"
log " 嗅探代理: 127.0.0.1:$PROXY_PORT  上游反代: $TUNNEL_IP:<动态端口>"
log " 域名由上游解析（本机 DNS 仅用于兜底，污染不影响 TLS 站点）"
log "=============================================================="

# 升级路径：让旧组件 redsocks 交出 12345，否则嗅探代理 bind 不上
retire_redsocks

# 启动自清：上一次异常退出可能残留规则（三层兜底之一）
if rules_present; then
	log "⚠ 检测到上次残留的 iptables 规则，先行清理"
fi
cleanup_iptables
MODE=down
save_state

detect_log_matcher
start_journal
[ -z "$JPID" ] && die "无法启动 journalctl 日志流"

# 冷启动先校准一次：覆盖"隧道早就连好了服务才启动"的场景
KNOWN_PORTS=$(snapshot_ports)
reconcile "冷启动"

log "📡 事件监听已就绪，等待 SSH 反向隧道上线/下线事件..."

while :; do
	# journalctl 意外退出时自愈
	if ! kill -0 "$JPID" 2>/dev/null; then
		log "⚠ 日志流已断开，2s 后重连"
		sleep 2
		start_journal
		[ -z "$JPID" ] && { sleep 2; continue; }
	fi

	line=""
	if read -r -t "$TICK" line <&3; then
		handle_line "$line"
	fi

	tick
done
