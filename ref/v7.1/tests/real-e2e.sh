#!/bin/bash
# ==============================================================================
# tests/real-e2e.sh —— 真机端到端验证（会短暂改动本机 iptables）
#
# 验证链路：
#   本地 SOCKS5 服务器(= 模拟 Windows 端 ssh -R 的落地端口)
#     → 脚本自动探测
#     → 启动嗅探代理（把域名交给上游，而不是 IP）
#     → 安装 iptables
#     → 不带 --proxy 的 curl 也能走代理（真正的透明代理）
#     → 杀掉 SOCKS 服务器(= 反向隧道断开) → 规则自动摘除、直连恢复
#     → 重新拉起 SOCKS 服务器(= 隧道重连) → 规则自动恢复
#
# 安全措施：
#   · 只影响新建的 TCP 连接（nat OUTPUT + conntrack 豁免），既有的 SSH 会话不受影响
#   · 后台看门狗 150s 后强制拆规则
#   · 退出 trap + 强制拆除规则
#
# 用法：sudo bash tests/real-e2e.sh
# ==============================================================================
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/transparent-proxy-daemon.sh"
SOCKS_PORT=17890
PX_PORT=12999          # 用独立端口，避免和正在运行的生产服务抢 12345

if [ "$(id -u)" -ne 0 ]; then
	echo "⚡ 需要 root 运行（会改动 iptables），通过 sudo 重新执行..."
	exec sudo -- bash "$0" "$@"
fi

PASS=0
FAIL=0
FAILED=()
ok() { printf '   \033[32m✔\033[0m %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf '   \033[31m✘\033[0m %s\n' "$*"; FAIL=$((FAIL + 1)); FAILED+=("$*"); }

T=$(mktemp -d /tmp/tpd-e2e.XXXXXX)
chmod 0777 "$T"          # 让 nobody 身份的模拟上游能写日志
# /home/pi 通常是 0700，nobody 读不到仓库里的文件，先复制到 $T
cp "$ROOT/tests/socks5_server.py" "$T/socks5_server.py"
chmod 0644 "$T/socks5_server.py"
LOG=$T/socks.log
DAEMON_LOG=$T/daemon.log
SPID=""
DPID=""
WD=""

force_cleanup() {
	local ch
	for ch in TRANSPROXY REDSOCKS; do
		iptables -t nat -D OUTPUT -p tcp -j "$ch" 2>/dev/null
		iptables -t nat -F "$ch" 2>/dev/null
		iptables -t nat -X "$ch" 2>/dev/null
	done
	for ch in TRANSPROXY6_BLOCK REDSOCKS6_BLOCK; do
		ip6tables -t nat -D OUTPUT -p tcp -j "$ch" 2>/dev/null
		ip6tables -t nat -F "$ch" 2>/dev/null
		ip6tables -t nat -X "$ch" 2>/dev/null
		ip6tables -D OUTPUT -p tcp -j "$ch" 2>/dev/null
		ip6tables -F "$ch" 2>/dev/null
		ip6tables -X "$ch" 2>/dev/null
	done
	return 0
}

cleanup() {
	[ -n "$WD" ] && kill "$WD" 2>/dev/null
	[ -n "$DPID" ] && kill -TERM "$DPID" 2>/dev/null
	[ -n "$SPID" ] && kill "$SPID" 2>/dev/null
	sleep 1
	[ -n "$DPID" ] && kill -9 "$DPID" 2>/dev/null
	force_cleanup
	rm -rf "$T"
}
trap cleanup EXIT INT TERM

start_socks() {
	# 用 nobody 身份跑，并把它的 UID 交给守护进程豁免：
	# 这个"上游"和被测机器在同一台机器上，不豁免的话它自己的出站连接
	# 会被 nf 规则再次劫持回来，形成 上游→嗅探器→上游 的死循环。
	setpriv --reuid=nobody --regid=nogroup --clear-groups \
		python3 "$T/socks5_server.py" "$SOCKS_PORT" "$LOG" >>"$T/socks.out" 2>&1 &
	SPID=$!
	for _ in $(seq 1 50); do
		ss -Hltn "sport = :$SOCKS_PORT" 2>/dev/null | grep -q . && return 0
		sleep 0.1
	done
	return 1
}

wait_log() {
	for _ in $(seq 1 400); do
		grep -qF "$1" "$DAEMON_LOG" 2>/dev/null && return 0
		sleep 0.1
	done
	return 1
}

wait_rule() {
	for _ in $(seq 1 300); do
		iptables -t nat -S OUTPUT 2>/dev/null | grep -q -- '-j TRANSPROXY' && return 0
		sleep 0.1
	done
	return 1
}

rule_gone() {
	for _ in $(seq 1 300); do
		iptables -t nat -S OUTPUT 2>/dev/null | grep -q -- '-j TRANSPROXY' || return 0
		sleep 0.1
	done
	return 1
}

direct_ok() {
	local code
	code=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 8 \
		https://cp.cloudflare.com/generate_204 2>/dev/null) || true
	[ "$code" = "204" ]
}

printf '\n\033[1m=== 真机端到端验证 ===\033[0m\n'
printf '   本地 SOCKS5: 127.0.0.1:%s\n' "$SOCKS_PORT"
printf '   本地嗅探:    127.0.0.1:%s（域名交给上游解析）\n\n' "$PX_PORT"

# ---------------------------------------------------------------- 前置
printf '\033[2m-- 0. 前置检查\033[0m\n'
if iptables -t nat -S 2>/dev/null | grep -qE 'TRANSPROXY|REDSOCKS'; then
	bad "环境不干净：已存在透明代理规则，先排障再测"
	force_cleanup
fi
if ! direct_ok; then
	bad "当前直连不通，无法验证（请先恢复网络）"
	exit 1
fi
ok "直连正常（基线）"

# 看门狗：无论发生什么，150s 后强制拆规则
( sleep 150; force_cleanup >/dev/null 2>&1 ) &
WD=$!

# ---------------------------------------------------------------- 隧道上线
printf '\n\033[2m-- 1. 模拟反向隧道上线\033[0m\n'
start_socks && ok "SOCKS5 服务已监听 $SOCKS_PORT" || { bad "SOCKS5 启动失败"; exit 1; }

STATE_DIR=$T/run SNIFFER_BIN="$ROOT/transparent-sniffer.py" \
	EXEMPT_UIDS="$(id -u nobody)" PROXY_PORT="$PX_PORT" \
	TICK=1 MIN_RECONCILE_GAP=1 PROBE_ROUNDS=3 PROBE_GAP=0.4 \
	bash "$SCRIPT" run >>"$DAEMON_LOG" 2>&1 &
DPID=$!

if wait_log '系统级透明代理已激活'; then
	ok "守护进程自动探测并激活（事件驱动）"
else
	bad "未激活"; sed 's/^/     /' "$DAEMON_LOG"; exit 1
fi

# ---------------------------------------------------------------- 透明性
printf '\n\033[2m-- 2. 验证真的"透明"（curl 不带 --proxy）\033[0m\n'
if grep -q "UPSTREAM_PORT=$SOCKS_PORT" "$T/run/sniffer.log" 2>/dev/null \
   || grep -q "上游 127.0.0.1:$SOCKS_PORT" "$T/run/sniffer.log" 2>/dev/null; then
	ok "嗅探代理上游已指向 $SOCKS_PORT"
else
	bad "嗅探代理未指向 $SOCKS_PORT"
fi
ss -Hltn "sport = :$PX_PORT" 2>/dev/null | grep -q . && ok "嗅探代理监听 $PX_PORT" || bad "嗅探代理未监听 $PX_PORT"
iptables -t nat -S OUTPUT 2>/dev/null | grep -q -- '-j TRANSPROXY' && ok "iptables 跳转已挂载" || bad "iptables 跳转缺失"

code=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 10 \
	https://cp.cloudflare.com/generate_204 2>/dev/null) || true
if [ "$code" = "204" ]; then ok "无代理参数的 curl 成功（$code）"; else bad "透明代理不通（code=$code）"; fi
if grep -q 'CONNECT' "$LOG" 2>/dev/null; then
	ok "流量确实经过了隧道（SOCKS 侧有 CONNECT 记录）"
	sed 's/^/     /' "$LOG" | head -3
else
	bad "SOCKS 侧没有 CONNECT 记录，说明并未真正代理"
fi

# 本轮的核心能力：故意让本机解析出一个假 IP，看上游收到的是域名还是假 IP
curl --noproxy '*' -s -o /dev/null --max-time 8 \
	--resolve www.google.com:443:203.0.113.7 https://www.google.com >/dev/null 2>&1 || true
sleep 0.3
if grep -q 'CONNECT www.google.com:443' "$LOG" 2>/dev/null; then
	ok "假 IP 203.0.113.7 被还原成域名：上游收到 CONNECT www.google.com:443"
else
	bad "上游没有收到域名（说明仍把假 IP 直接递了过去）"
fi
if grep -q 'CONNECT 203.0.113.7:443' "$LOG" 2>/dev/null; then
	bad "假 IP 被直接递给了上游"
else
	ok "假 IP 没有被递给上游"
fi

# ---------------------------------------------------------------- 隧道断开
printf '\n\033[2m-- 3. 模拟反向隧道断开（关键：必须恢复上网）\033[0m\n'
kill "$SPID" 2>/dev/null
SPID=""
for _ in $(seq 1 100); do
	grep -qF '透明代理已关闭' "$DAEMON_LOG" && break
	sleep 0.1
done

if grep -qF '透明代理已关闭' "$DAEMON_LOG"; then ok "守护进程检测到隧道消失并关闭代理"; else bad "未检测到断开"; fi
if iptables -t nat -S OUTPUT 2>/dev/null | grep -q -- '-j TRANSPROXY'; then
	bad "OUTPUT 跳转残留（这就会导致断网）"
else
	ok "OUTPUT 跳转已摘除"
fi
if iptables -t nat -S 2>/dev/null | grep -qE 'TRANSPROXY|REDSOCKS'; then bad "nat 表仍有残留链"; else ok "nat 表干净"; fi
ss -Hltn "sport = :$PX_PORT" 2>/dev/null | grep -q . && bad "嗅探代理未停止" || ok "嗅探代理已停止"
if direct_ok; then ok "直连网络已恢复（curl 204）"; else bad "断开后仍然上不了网"; fi

# ---------------------------------------------------------------- 隧道重连
printf '\n\033[2m-- 4. 模拟反向隧道重连\033[0m\n'
start_socks && ok "SOCKS5 重新监听 $SOCKS_PORT" || bad "SOCKS5 重启失败"
# 注意：不能用 wait_log —— "已激活" 在日志里已存在，必须等"规则重新出现"这个新事实
if wait_rule; then
	ok "隧道重连后自动恢复代理（无需重启服务）"
else
	bad "重连后未自动恢复"
	echo "     --- 守护进程日志尾部 ---"
	tail -n 12 "$DAEMON_LOG" | sed 's/^/     /'
	echo "     --- 当前 nat OUTPUT ---"
	iptables -t nat -S OUTPUT 2>/dev/null | sed 's/^/     /'
fi
code=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 10 \
	https://cp.cloudflare.com/generate_204 2>/dev/null) || true
[ "$code" = "204" ] && ok "重连后透明代理再次可用" || bad "重连后仍不通（code=$code）"

# ---------------------------------------------------------------- 退出清理
printf '\n\033[2m-- 5. SIGTERM 优雅退出\033[0m\n'
kill -TERM "$DPID" 2>/dev/null
for _ in $(seq 1 100); do kill -0 "$DPID" 2>/dev/null || break; sleep 0.1; done
DPID=""
if iptables -t nat -S 2>/dev/null | grep -qE 'TRANSPROXY|REDSOCKS'; then bad "退出后规则残留"; else ok "退出后规则已清理"; fi
if direct_ok; then ok "退出后网络正常"; else bad "退出后断网"; fi

printf '\n==========================================\n'
printf '  通过: %s    失败: %s\n' "$PASS" "$FAIL"
printf '==========================================\n'
if [ "$FAIL" -gt 0 ]; then
	printf '失败明细:\n  - %s\n' "${FAILED[@]}"
	exit 1
fi
exit 0
