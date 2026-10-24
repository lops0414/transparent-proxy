#!/bin/bash
# ==============================================================================
# tests/run-tests.sh —— 透明代理守护进程场景测试（全 mock，不触碰真实网络）
#
# 覆盖：
#   T1  冷启动无隧道              —— 不装规则、不启 redsocks
#   T2  先启动服务、后建隧道      —— 缺陷① 事件能否真的触发探测并应用
#   T3  收到 disconnect 事件断开  —— 缺陷② 规则是否被摘除、网络是否恢复
#   T4  静默断线（日志无任何记录）—— 健康看门狗兜底
#   T5  冷启动时隧道已在          —— 启动即命中
#   T6  有监听端口但不是代理      —— 保持直连，不误伤
#   T7  SIGTERM 优雅退出          —— EXIT 兜底清理
#   T8  redsocks 配置无 Tab 且语法合法（真实 redsocks -t 校验）
#   T9  上游通了但 redsocks 链路坏 —— fail-open，绝不装规则
#   T10 规则含 conntrack 豁免      —— 切换不打断既有连接
# ==============================================================================
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/transparent-proxy-daemon.sh"
MOCKBIN="$ROOT/tests/mock"

PASS=0
FAIL=0
FAILED=()

c_green() { printf '\033[32m%s\033[0m\n' "$*"; }
c_red() { printf '\033[31m%s\033[0m\n' "$*"; }
c_dim() { printf '\033[2m%s\033[0m\n' "$*"; }

ok() { PASS=$((PASS + 1)); c_green "   ✔ $*"; }
bad() { FAIL=$((FAIL + 1)); FAILED+=("$CASE :: $*"); c_red "   ✘ $*"; }

# ---------------------------------------------------------------- 环境搭建
new_env() {
	T=$(mktemp -d /tmp/tpd-test.XXXXXX)
	ST="$T/state"
	mkdir -p "$ST" "$T/run"
	: >"$ST/ports"
	: >"$ST/proxies"
	: >"$ST/events"
	: >"$ST/ipt.log"
	: >"$ST/svc.log"
	export MOCK_STATE="$ST"
	export REDSOCKS_CONF="$T/redsocks.conf"
	export STATE_DIR="$T/run"
	export TPD_SKIP_ROOT_CHECK=1
	export TICK=1
	export PROBE_ROUNDS=1
	export PROBE_GAP=0.05
	export PROBE_WAIT=2
	export HEALTH_EVERY=3
	export MIN_RECONCILE_GAP=1
	DPID=""
}

cleanup_env() {
	stop_daemon
	rm -rf "$T"
}

start_daemon() {
	env PATH="$MOCKBIN:$PATH" bash "$SCRIPT" run >>"$T/daemon.log" 2>&1 &
	DPID=$!
}

stop_daemon() {
	if [ -n "${DPID:-}" ] && kill -0 "$DPID" 2>/dev/null; then
		kill -TERM "$DPID" 2>/dev/null
		for _ in $(seq 1 30); do
			kill -0 "$DPID" 2>/dev/null || break
			sleep 0.1
		done
		kill -9 "$DPID" 2>/dev/null
	fi
	wait "$DPID" 2>/dev/null
	DPID=""
}

wait_log() {
	local pat=$1 i
	for i in $(seq 1 100); do
		grep -qF "$pat" "$T/daemon.log" 2>/dev/null && return 0
		sleep 0.1
	done
	return 1
}

log_has() { grep -qF "$1" "$T/daemon.log" 2>/dev/null; }
ipt_has() { grep -qE -- "$1" "$ST/ipt.log" 2>/dev/null; }

# 断言 A 的最后一次出现早于 B 的最后一次出现
order_ok() {
	local la lb
	la=$(grep -nE -- "$1" "$ST/ipt.log" 2>/dev/null | tail -n 1 | cut -d: -f1)
	lb=$(grep -nE -- "$2" "$ST/ipt.log" 2>/dev/null | tail -n 1 | cut -d: -f1)
	[ -n "$la" ] && [ -n "$lb" ] && [ "$la" -lt "$lb" ]
}

add_tunnel() { # port type
	printf '%s\n' "$1" >>"$ST/ports"
	printf '%s|%s\n' "$1" "$2" >>"$ST/proxies"
	: >"$ST/redsocks_ok"
	: >"$ST/transparent_ok"      # 端到端链路可用
}

del_tunnel() {
	grep -vx "$1" "$ST/ports" >"$ST/ports.tmp" 2>/dev/null || true
	mv "$ST/ports.tmp" "$ST/ports"
}

emit() { printf '%s\n' "$*" >>"$ST/events"; }

# 用一条真实格式的 sshd 日志把系统带到 up 状态
activate_via_event() {
	add_tunnel 7890 socks5
	emit 'Accepted password for pi from 192.168.3.52 port 62004 ssh2'
	wait_log '系统级透明代理已激活'
}

# ==============================================================================
CASE="T1 冷启动无隧道"
new_env
c_dim "== $CASE =="
start_daemon
if wait_log '事件监听已就绪'; then ok "守护进程进入监听状态"; else bad "守护进程未就绪"; fi
sleep 1.2
if ipt_has ' -A OUTPUT '; then bad "不应安装 OUTPUT 跳转"; else ok "未安装任何 OUTPUT 跳转"; fi
if [ -f "$ST/jump4.on" ]; then bad "不应存在跳转"; else ok "无跳转残留"; fi
if [ -f "$ST/redsocks_running" ]; then bad "不应启动 redsocks"; else ok "未启动 redsocks"; fi
if grep -qx 'MODE=down' "$STATE_DIR/state" 2>/dev/null; then ok "状态为 down"; else bad "状态文件异常: $(cat "$STATE_DIR/state" 2>/dev/null)"; fi
cleanup_env

# ==============================================================================
CASE="T2 先启动服务、后建立隧道（缺陷①）"
new_env
c_dim "== $CASE =="
start_daemon
wait_log '事件监听已就绪' || bad "守护进程未就绪"
sleep 0.3
# 此时才出现反向隧道：新增监听端口 + 服务端 sshd 的真实 INFO 日志
add_tunnel 7890 socks5
emit 'Accepted password for pi from 192.168.3.52 port 62004 ssh2'

if wait_log '系统级透明代理已激活'; then
	ok "后建立隧道被正确探测并应用"
else
	bad "未探测到后建立的隧道"
fi
if log_has '命中可用代理: 端口 [7890], 协议 [socks5]'; then
	ok "协议判定为 socks5（未依赖 'remote forward success'）"
else
	bad "协议判定异常"
fi
if grep -q 'port = 7890;' "$REDSOCKS_CONF" 2>/dev/null; then ok "redsocks.conf 指向 7890"; else bad "配置未生成"; fi
if grep -q 'type = socks5;' "$REDSOCKS_CONF" 2>/dev/null; then ok "协议类型 socks5"; else bad "协议类型错误"; fi
if grep -q "$(printf '\t')" "$REDSOCKS_CONF" 2>/dev/null; then bad "配置包含 Tab 缩进"; else ok "配置不含 Tab（空格缩进，无缩进陷阱）"; fi
if redsocks -t -c "$REDSOCKS_CONF" >/dev/null 2>&1; then ok "真实 redsocks -t 校验通过"; else bad "真实 redsocks 拒绝该配置"; fi
if [ -f "$ST/jump4.on" ]; then ok "OUTPUT 跳转已安装"; else bad "OUTPUT 跳转未安装"; fi
if [ -f "$ST/redsocks_running" ]; then ok "redsocks 已启动"; else bad "redsocks 未启动"; fi
if grep -q 'restart redsocks OK noblock=1' "$ST/svc.log" 2>/dev/null; then
	ok "systemctl 使用 --no-block（不会卡住 systemd 停止事务）"
else
	bad "systemctl 未使用 --no-block，停止时可能被 SIGKILL"
fi
if ipt_has -- '--ctstate ESTABLISHED,RELATED -j RETURN'; then ok "含 conntrack 豁免（不断流）"; else bad "缺少 conntrack 豁免"; fi
if ipt_has -- '-A REDSOCKS -p tcp -j REDIRECT --to-ports 12345'; then ok "REDIRECT 目标端口 12345"; else bad "REDIRECT 规则缺失"; fi
cleanup_env

# ==============================================================================
CASE="T3 收到 disconnect 后断开（缺陷②）"
new_env
c_dim "== $CASE =="
start_daemon
wait_log '事件监听已就绪'
if activate_via_event; then ok "前置：已激活"; else bad "前置激活失败"; fi
# 反向隧道断开：端口消失 + 服务端真实断开日志
del_tunnel 7890
emit 'Received disconnect from 192.168.3.52 port 62004:11: disconnected by user'
emit 'Disconnected from user pi 192.168.3.52 port 62004'
emit 'pam_unix(sshd:session): session closed for user pi'

if wait_log '透明代理已关闭'; then ok "断开事件触发了关闭"; else bad "断开事件未触发关闭"; fi
if [ -f "$ST/jump4.on" ]; then bad "OUTPUT 跳转仍然存在（会断网）"; else ok "OUTPUT 跳转已摘除"; fi
if order_ok '^iptables -t nat -D OUTPUT -p tcp -j REDSOCKS$' '^iptables -t nat -F REDSOCKS$'; then
	ok "清理顺序正确：先摘跳转，再清链（摘除瞬间即恢复）"
else
	bad "清理顺序错误：先清链会留下指向空链的跳转"
fi
if [ -f "$ST/redsocks_running" ]; then bad "redsocks 仍在运行"; else ok "redsocks 已停止"; fi
if grep -qx 'MODE=down' "$STATE_DIR/state"; then ok "状态回落到 down"; else bad "状态未回落"; fi
cleanup_env

# ==============================================================================
CASE="T4 静默断线（日志无记录）"
new_env
c_dim "== $CASE =="
start_daemon
wait_log '事件监听已就绪'
activate_via_event || bad "前置激活失败"
# 只有端口消失，不写任何日志事件
del_tunnel 7890
if wait_log '隧道端口 [7890] 已消失'; then ok "健康看门狗发现端口消失"; else bad "看门狗未生效"; fi
if [ -f "$ST/jump4.on" ]; then bad "静默断线后规则残留"; else ok "静默断线后规则已摘除"; fi
cleanup_env

# ==============================================================================
CASE="T5 冷启动时隧道已存在"
new_env
c_dim "== $CASE =="
add_tunnel 1080 http-connect
start_daemon
if wait_log '系统级透明代理已激活'; then ok "启动即命中已有隧道"; else bad "冷启动未命中"; fi
if grep -q 'type = http-connect;' "$REDSOCKS_CONF" 2>/dev/null; then ok "识别为 http-connect"; else bad "协议识别错误"; fi
if [ -f "$ST/jump4.on" ]; then ok "规则已安装"; else bad "规则未安装"; fi
if [ -f "$ST/redsocks_running" ]; then ok "redsocks 运行中"; else bad "redsocks 未运行"; fi

# ---------------------------------------------------------------- T7 同场景续做
CASE="T7 SIGTERM 优雅退出"
c_dim "== $CASE =="
stop_daemon
if [ -f "$ST/jump4.on" ]; then bad "SIGTERM 后跳转残留（会断网）"; else ok "SIGTERM 后跳转已摘除"; fi
if [ -f "$ST/redsocks_running" ]; then bad "SIGTERM 后 redsocks 仍在"; else ok "SIGTERM 后 redsocks 已停"; fi
if grep -qx 'MODE=down' "$STATE_DIR/state" 2>/dev/null; then ok "退出时状态已回落"; else bad "退出时状态未回落"; fi
cleanup_env

# ==============================================================================
CASE="T6 有监听端口但不是代理"
new_env
c_dim "== $CASE =="
printf '9999\n' >>"$ST/ports"
start_daemon
wait_log '事件监听已就绪'
emit 'Accepted publickey for pi from 192.168.3.52 port 62004 ssh2: ED25519 SHA256:abcdef'
if wait_log '未检测到可用代理'; then ok "非代理端口未被误判"; else bad "探测结论缺失"; fi
if [ -f "$ST/jump4.on" ]; then bad "误装了规则"; else ok "未安装规则，保持直连"; fi
if [ -f "$ST/redsocks_running" ]; then bad "无需启动 redsocks"; else ok "未启动 redsocks"; fi
cleanup_env

# ==============================================================================
CASE="T9 上游通但 redsocks 链路坏 → fail-open"
new_env
c_dim "== $CASE =="
start_daemon
wait_log '事件监听已就绪'
add_tunnel 7890 socks5
rm -f "$ST/transparent_ok"       # 让端到端自检必然失败
emit 'Accepted password for pi from 192.168.3.52 port 62004 ssh2'
if wait_log '链路自检失败'; then ok "识别出链路不可用"; else bad "未做链路自检"; fi
if wait_log '透明代理已关闭'; then ok "自动回滚"; else bad "未回滚"; fi
if [ -f "$ST/jump4.on" ]; then bad "链路坏却装了规则（会断网）"; else ok "未安装规则（fail-open）"; fi
if [ -f "$ST/redsocks_running" ]; then bad "redsocks 未被停止"; else ok "redsocks 已停止"; fi
cleanup_env

# ==============================================================================
printf '\n'
printf '==========================================\n'
printf '  通过: %s    失败: %s\n' "$PASS" "$FAIL"
printf '==========================================\n'
if [ "$FAIL" -gt 0 ]; then
	printf '失败明细:\n'
	printf '  - %s\n' "${FAILED[@]}"
	exit 1
fi
exit 0
