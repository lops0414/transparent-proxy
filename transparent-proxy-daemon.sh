#!/bin/bash
# ==============================================================================
# transparent-proxy-daemon.sh
# SSH 反向隧道 → 系统级透明代理守护进程            Version: V7.0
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
#       ③ 健康看门狗  隧道端口消失 / redsocks 退出 / 链路 204 自检连续失败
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
REDSOCKS_CONF=${REDSOCKS_CONF:-/etc/redsocks.conf}
STATE_DIR=${STATE_DIR:-/run/transparent-proxy}

REDSOCKS_IP=${REDSOCKS_IP:-127.0.0.1}   # redsocks 本地监听地址
REDSOCKS_PORT=${REDSOCKS_PORT:-12345}   # redsocks 本地监听端口（被 REDIRECT 的目标）
TUNNEL_IP=${TUNNEL_IP:-127.0.0.1}       # 反向隧道在树莓派上的落地地址
TEST_URL=${TEST_URL:-http://cp.cloudflare.com/generate_204}       # 探测上游代理
VERIFY_URL=${VERIFY_URL:-https://cp.cloudflare.com/generate_204}  # 校验 redsocks 链路（必须 https，才会触发 CONNECT）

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
REDSOCKS_UID=""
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
	iptables -t nat -C OUTPUT -p tcp -j REDSOCKS >/dev/null 2>&1
}

# ------------------------------------------------------------------ 清理防火墙
# 顺序至关重要：先把 OUTPUT 的跳转摘掉（这一刻流量立刻回直连），
# 再清空、删除自定义链。任何一步失败都不影响后续步骤。
cleanup_iptables() {
	local removed=0

	if have iptables; then
		while iptables -t nat -C OUTPUT -p tcp -j REDSOCKS >/dev/null 2>&1; do
			iptables -t nat -D OUTPUT -p tcp -j REDSOCKS >/dev/null 2>&1 || break
			removed=1
		done
		iptables -t nat -F REDSOCKS >/dev/null 2>&1 || true
		iptables -t nat -X REDSOCKS >/dev/null 2>&1 || true
	fi

	if have ip6tables; then
		while ip6tables -t nat -C OUTPUT -p tcp -j REDSOCKS6_BLOCK >/dev/null 2>&1; do
			ip6tables -t nat -D OUTPUT -p tcp -j REDSOCKS6_BLOCK >/dev/null 2>&1 || break
			removed=1
		done
		# 兼容 V6.1 把 IPv6 链挂在 filter 表的写法
		while ip6tables -C OUTPUT -p tcp -j REDSOCKS6_BLOCK >/dev/null 2>&1; do
			ip6tables -D OUTPUT -p tcp -j REDSOCKS6_BLOCK >/dev/null 2>&1 || break
			removed=1
		done
		ip6tables -t nat -F REDSOCKS6_BLOCK >/dev/null 2>&1 || true
		ip6tables -t nat -X REDSOCKS6_BLOCK >/dev/null 2>&1 || true
		ip6tables -F REDSOCKS6_BLOCK >/dev/null 2>&1 || true
		ip6tables -X REDSOCKS6_BLOCK >/dev/null 2>&1 || true
	fi

	[ "$removed" = 1 ] && log "🧹 已摘除透明代理规则，直连网络已恢复"
	return 0
}

# ------------------------------------------------------------------ 安装规则
# 注意：IPv6 用 nat 表会因内核不支持 nat6 而失败，因此 IPv6 阻断走 filter 表。
setup_iptables() {
	cleanup_iptables

	local uid_rule=()
	# 仅当 redsocks 不是以 root 运行时才加 owner 豁免；
	# 若 redsocks 以 root 运行，加 --uid-owner 0 会把所有 root 进程都放行，
	# 属于过度豁免。回环豁免 + 上游端点豁免已足以杜绝回环。
	if [ -n "$REDSOCKS_UID" ] && [ "$REDSOCKS_UID" != "0" ]; then
		uid_rule=(-m owner --uid-owner "$REDSOCKS_UID" -j RETURN)
	fi

	iptables -t nat -N REDSOCKS || return 1
	# 1) 已建立的连接一律放行：保证切换规则时不打断正在传输的数据流
	iptables -t nat -A REDSOCKS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN || return 1
	# 2) 保留地址 / 内网 / 回环 不劫持
	local net
	for net in 0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 \
	           192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
		iptables -t nat -A REDSOCKS -d "$net" -j RETURN || return 1
	done
	# 3) redsocks 自己 → 上游代理端点的连接绝不重定向（防回环，不依赖 UID）
	iptables -t nat -A REDSOCKS -p tcp -d "$TUNNEL_IP" --dport "$TUNNEL_PORT" -j RETURN || return 1
	# 4) redsocks 本地监听端口本身
	iptables -t nat -A REDSOCKS -p tcp --dport "$REDSOCKS_PORT" -j RETURN || return 1
	# 5) 非 root 运行 redsocks 时的 owner 豁免
	[ ${#uid_rule[@]} -gt 0 ] && { iptables -t nat -A REDSOCKS "${uid_rule[@]}" || return 1; }
	# 6) 其余 TCP 全部重定向到 redsocks
	iptables -t nat -A REDSOCKS -p tcp -j REDIRECT --to-ports "$REDSOCKS_PORT" || return 1
	# 7) 最后一步才挂到 OUTPUT —— 链构建完整后才生效，把断流窗口压到最小
	iptables -t nat -A OUTPUT -p tcp -j REDSOCKS || return 1

	# ---------------------------------------------------------------- IPv6
	if have ip6tables; then
		ip6tables -t nat -N REDSOCKS6_BLOCK 2>/dev/null || true
		ip6tables -t nat -F REDSOCKS6_BLOCK 2>/dev/null || true
		ip6tables -t nat -A REDSOCKS6_BLOCK -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN 2>/dev/null || true
		ip6tables -t nat -A REDSOCKS6_BLOCK -d ::1/128 -j RETURN 2>/dev/null || true
		ip6tables -t nat -A REDSOCKS6_BLOCK -d fe80::/10 -j RETURN 2>/dev/null || true
		ip6tables -t nat -A REDSOCKS6_BLOCK -d fc00::/7 -j RETURN 2>/dev/null || true
		ip6tables -t nat -A REDSOCKS6_BLOCK -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || true
		ip6tables -t nat -A OUTPUT -p tcp -j REDSOCKS6_BLOCK 2>/dev/null || true
	fi
	return 0
}

# ------------------------------------------------------------------ redsocks 身份
# 优先取"运行时真实 UID"：打包的 redsocks.service 里 User= 为空 = 以 root 运行，
# 此时 `id -u redsocks` 得到的 123 完全是个错误答案。
detect_redsocks_uid() {
	local pid uid unit_user

	pid=$(pgrep -x redsocks 2>/dev/null | head -n 1)
	if [ -n "$pid" ]; then
		uid=$(ps -o uid= -p "$pid" 2>/dev/null | tr -d ' ')
		[ -n "$uid" ] && { printf '%s' "$uid"; return 0; }
	fi

	unit_user=$(systemctl show -p User --value redsocks 2>/dev/null | tr -d ' ')
	if [ -n "$unit_user" ]; then
		uid=$(id -u "$unit_user" 2>/dev/null)
		[ -n "$uid" ] && { printf '%s' "$uid"; return 0; }
	fi

	uid=$(id -u redsocks 2>/dev/null)
	[ -n "$uid" ] && { printf '%s' "$uid"; return 0; }

	printf '0'
}

# ------------------------------------------------------------------ 端口快照
# 兼容 IPv4 / IPv6 / 通配：0.0.0.0:22  [::]:22  127.0.0.53%lo:53  *:3389
eligible_ports() {
	local p
	while read -r p; do
		[ -z "$p" ] && continue
		case $p in ''|*[!0-9]*) continue ;; esac
		[ "$p" -lt 1024 ] && continue
		[ "$p" = "$REDSOCKS_PORT" ] && continue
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

redsocks_alive() {
	if systemctl is-active --quiet redsocks 2>/dev/null; then return 0; fi
	pgrep -x redsocks >/dev/null 2>&1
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

# ------------------------------------------------------------------ redsocks 配置
# 直接把配置写成"每行以空格缩进"的纯文本。
# V6.1 的 <<-EOF 要求缩进必须是 Tab 的坑从此不存在（redsocks 的解析器
# 只认语法，不认缩进字符）。
write_redsocks_conf() {
	local port=$1 type=$2 tmp="$REDSOCKS_CONF.tmp.$$"

	mkdir -p "$(dirname "$REDSOCKS_CONF")" 2>/dev/null || true
	printf '%s\n' \
		'base {' \
		'    log_debug = off;' \
		'    log_info = on;' \
		'    daemon = on;' \
		'    redirector = iptables;' \
		'}' \
		'redsocks {' \
		"    local_ip = $REDSOCKS_IP;" \
		"    local_port = $REDSOCKS_PORT;" \
		"    ip = $TUNNEL_IP;" \
		"    port = $port;" \
		"    type = $type;" \
		'}' >"$tmp" || { rm -f "$tmp"; return 1; }
	chmod 0644 "$tmp" 2>/dev/null || true

	# 落盘前先让 redsocks 自己校验语法。配置非法则绝不 restart，
	# 否则 systemd 里 Type=forking 的 redsocks 会直接起不来 → 断网。
	if ! redsocks -t -c "$tmp" >/dev/null 2>&1; then
		log "❌ redsocks 配置语法校验失败，放弃应用（保持直连）"
		rm -f "$tmp"
		return 1
	fi

	mv -f "$tmp" "$REDSOCKS_CONF"
	chmod 0644 "$REDSOCKS_CONF" 2>/dev/null || true
	return 0
}

start_redsocks() {
	# 必须 --no-block：本进程经常是被 systemd 停掉的（主进程退出 trap / ExecStopPost），
	# 此时同步 systemctl 会卡在 systemd 的停止事务里出不来 → stop 超时被 SIGKILL。
	# --no-block 只投递作业就返回，随后轮询端口确认就绪。
	systemctl --no-block restart redsocks >/dev/null 2>&1 \
		|| service redsocks restart >/dev/null 2>&1 || true
	for _ in $(seq 1 30); do
		port_listening "$REDSOCKS_PORT" && return 0
		sleep 0.1
	done
	return 1
}

stop_redsocks() {
	# 同上：非阻塞投递，绝不让 systemd 停止事务被我们拖住
	systemctl --no-block stop redsocks >/dev/null 2>&1 \
		|| service redsocks stop >/dev/null 2>&1 || true
}

# 端到端自检：**不带任何 --proxy 参数**直接请求，流量必须被 iptables 劫持，
# 依次穿过 redsocks → 上游代理。这才是真正验证"透明"的路径。
#
# 注意：绝不能写成 curl --proxy http://127.0.0.1:12345 —— redsocks 是透明
# 重定向器，它不解析 HTTP 代理请求，而是用 SO_ORIGINAL_DST 取原始目标。
# 直连 12345 时"原始目标"就是 12345 自己，会导致 redsocks 连自己直到撞满
# 连接上限（实测 128 conn 全满）。这是 V6.1 自检思路的根本性错误。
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
	printf 'MODE=%s\nTUNNEL_PORT=%s\nTUNNEL_TYPE=%s\nREDSOCKS_UID=%s\nTICK_AT=%s\n' \
		"$MODE" "$TUNNEL_PORT" "$TUNNEL_TYPE" "$REDSOCKS_UID" "$(date +%s)" \
		>"$STATE_DIR/state" 2>/dev/null || true
}

bring_down() {
	local why=$1
	local old_port=$TUNNEL_PORT
	HEALTH_FAILS=0
	HEALTH_TICK=0
	# 先摘跳转 → 网络这一瞬间就恢复了；再停 redsocks。
	cleanup_iptables
	stop_redsocks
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

	if ! write_redsocks_conf "$port" "$type"; then
		bring_down "配置生成失败"
		return 1
	fi

	if ! start_redsocks; then
		log "❌ redsocks 启动失败（未监听 $REDSOCKS_PORT）"
		bring_down "redsocks 启动失败"
		return 1
	fi

	REDSOCKS_UID=$(detect_redsocks_uid)
	log "👤 redsocks 运行身份 UID: [$REDSOCKS_UID]"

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

# 原地修复：隧道端口还在，坏的只是 redsocks 或它到上游的链路。
# 此时没必要走"下线"流程（那会白白把网络切回直连一次），
# 直接重写配置 → 重启 redsocks → 重装规则 → 再自检。
repair_up() {
	local why=$1
	log "🛠 尝试原地修复（$why）"

	if write_redsocks_conf "$TUNNEL_PORT" "$TUNNEL_TYPE" \
		&& start_redsocks; then
		:
	else
		bring_down "$why：redsocks 无法启动"
		RETRY_AT=$(( $(date +%s) + RETRY_DELAY ))
		return 1
	fi

	REDSOCKS_UID=$(detect_redsocks_uid)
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

	# 状态没变就别折腾：避免重复事件导致的 redsocks 反复重启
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
		# redsocks 掉线：隧道还在，原地修复即可，无需把网络切回直连
		if ! redsocks_alive; then
			repair_up "redsocks 进程已退出"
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
	stop_redsocks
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
		stop_redsocks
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
		echo "--- redsocks ---"
		systemctl is-active redsocks 2>/dev/null || true
		echo "--- redsocks.conf ---"
		sed -n '1,20p' "$REDSOCKS_CONF" 2>/dev/null || echo "(无配置文件)"
		echo "--- iptables ---"
		if rules_present; then
			iptables -t nat -S REDSOCKS 2>/dev/null
			iptables -t nat -S OUTPUT 2>/dev/null | grep -F REDSOCKS || true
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
have redsocks || die "未找到 redsocks，请先 apt install redsocks"
mkdir -p "$STATE_DIR" || die "无法创建状态目录 $STATE_DIR"

# 单实例互斥：手工调试和 systemd 同时拉起时不会互相打架
exec 9>"$STATE_DIR/daemon.lock"
if ! flock -n 9; then
	die "已有另一个实例在运行（$STATE_DIR/daemon.lock）"
fi

log "=============================================================="
log " 透明代理守护进程 V7.0 启动 (PID $$)"
log " redsocks: $REDSOCKS_IP:$REDSOCKS_PORT  上游: $TUNNEL_IP:<动态端口>"
log "=============================================================="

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
