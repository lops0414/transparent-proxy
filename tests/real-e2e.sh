#!/usr/bin/env bash
# 真机端到端验收：真 iptables + 真上游 + 真外网。
# 必须 root，且会临时接管 iptables（会先停掉生产服务，结束时恢复）。
#
#   sudo bash tests/real-e2e.sh
#
# 覆盖：
#   1. 隧道上线 → 自动激活
#   2. 真透明：curl 不带 --proxy 也能通，且上游收到的是域名
#   3. 假 IP → 域名还原（本项目存在的唯一理由）
#   4. 隧道断开 → 规则摘除、网络恢复（不能断网）
#   5. 隧道重连 → 自动恢复
#   6. SIGTERM → 清理干净
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d /tmp/tp-e2e.XXXXXX)
chmod 0777 "$T"          # 让 nobody 身份的模拟上游能写日志
SOCKS_PORT=17890
PX_PORT=12999
PASS=0; FAIL=0

ok()   { printf '   \033[32m✔\033[0m %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '   \033[31m✘\033[0m %s\n' "$1"; FAIL=$((FAIL+1)); }
step() { printf '\n\033[2m-- %s\033[0m\n' "$1"; }

if [ "$(id -u)" -ne 0 ]; then echo "请用 sudo 运行"; exit 2; fi
if ! command -v go >/dev/null; then echo "缺少 go 工具链"; exit 2; fi

cleanup() {
	[ -n "${DPID:-}" ] && kill -TERM "$DPID" 2>/dev/null
	[ -n "${SPID:-}" ] && kill "$SPID" 2>/dev/null
	sleep 0.3
	"$T/tp" cleanup >/dev/null 2>&1
	rm -rf "$T"
}
trap cleanup EXIT

RESTORE_PROD=0
if systemctl is-active --quiet transparent-proxy 2>/dev/null; then
	systemctl stop transparent-proxy
	RESTORE_PROD=1
fi

wait_for() { # wait_for <秒> <命令...>
	local deadline=$(( $(date +%s) + $1 )); shift
	while [ "$(date +%s)" -lt "$deadline" ]; do
		if "$@" >/dev/null 2>&1; then return 0; fi
		sleep 0.2
	done
	return 1
}

ss_has() { ss -Hltn "sport = :$1" 2>/dev/null | grep -q .; }

step "0. 构建与前置检查"
( cd "$ROOT" && go build -trimpath -ldflags='-s -w' -o "$T/tp" transparent-proxy.go ) || { echo "构建失败"; exit 1; }
cp "$ROOT/tests/socks5_server.py" "$T/socks5_server.py"; chmod 0644 "$T/socks5_server.py"
ok "二进制已构建（$(stat -c%s "$T/tp" | numfmt --to=iec)）"
if curl --noproxy '*' -sS -o /dev/null --max-time 8 https://cp.cloudflare.com/generate_204; then
	ok "直连正常（基线）"
else
	bad "直连异常，测试无意义"; exit 1
fi

start_socks() {
	# 用 nobody 跑并交给 EXEMPT_UIDS：这个"上游"和被代理的机器是同一台，
	# 不豁免的话它自己的出站会被规则再劫持回代理，形成 上游→代理→上游 的死循环。
	setpriv --reuid=nobody --regid=nogroup --clear-groups \
		python3 "$T/socks5_server.py" "$SOCKS_PORT" "$T/socks.log" >>"$T/socks.out" 2>&1 &
	SPID=$!
	wait_for 6 ss_has "$SOCKS_PORT"
}

DAEMON_ENV=(STATE_DIR="$T/run" PROXY_PORT="$PX_PORT" EXEMPT_UIDS="$(id -u nobody)"
	TICK=1s MIN_RECONCILE_GAP=1s PROBE_WAIT=6s HEALTH_EVERY=6)

step "1. 模拟反向隧道上线"
start_socks && ok "SOCKS5 服务已监听 $SOCKS_PORT" || { bad "SOCKS5 启动失败"; cat "$T/socks.out"; exit 1; }
env "${DAEMON_ENV[@]}" "$T/tp" >"$T/daemon.log" 2>&1 &
DPID=$!
if wait_for 30 bash -c "grep -q '透明代理已激活' '$T/daemon.log'"; then
	ok "守护进程自动探测并激活（事件驱动）"
else
	bad "未在 30s 内激活"; tail -20 "$T/daemon.log"; exit 1
fi

step "2. 验证真的透明效果（curl 不带 --proxy）"
grep -q "嗅探代理已就绪.*$SOCKS_PORT" "$T/daemon.log" && ok "代理已指向上游 $SOCKS_PORT" || bad "上游端口不对"
ss_has "$PX_PORT" && ok "嗅探代理监听 $PX_PORT" || bad "嗅探代理未监听 $PX_PORT"
iptables -w 3 -t nat -C OUTPUT -p tcp -j TRANSPROXY 2>/dev/null && ok "iptables 跳转已挂载" || bad "iptables 跳转缺失"

if curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 12 https://cp.cloudflare.com/generate_204 | grep -qE '20[0-9]'; then
	ok "无代理参数的 curl 成功（2xx）"
else
	bad "无代理参数的 curl 失败"
fi
grep -q 'CONNECT cp.cloudflare.com:443' "$T/socks.log" && ok "流量确实经过隧道（上游有 CONNECT 记录）" || bad "上游没有收到请求"

step "3. 假 IP → 域名还原（关键能力）"
: >"$T/socks.log"
curl --noproxy '*' -sS -o /dev/null --max-time 12 \
	--resolve www.google.com:443:203.0.113.7 https://www.google.com/ >/dev/null 2>&1
if grep -q 'CONNECT www.google.com:443' "$T/socks.log"; then
	ok "假 IP 203.0.113.7 被还原成域名，上游收到 CONNECT www.google.com:443"
else
	bad "上游没收到域名：$(head -3 "$T/socks.log" | tr '\n' ' ')"
fi
grep -q '203.0.113.7' "$T/socks.log" && bad "假 IP 被直接递给了上游" || ok "假 IP 没有被递给上游"
grep -q 'www.google.com:443' "$T/run/sniffer.log" && ok "嗅探日志记录了域名" || bad "嗅探日志没有记录"

step "4. 模拟反向隧道断开（必须恢复上网）"
kill "$SPID" 2>/dev/null; SPID=""
wait_for 8 bash -c "! ss -Hltn 'sport = :$SOCKS_PORT' 2>/dev/null | grep -q ."
if wait_for 15 bash -c "! iptables -w 3 -t nat -C OUTPUT -p tcp -j TRANSPROXY 2>/dev/null"; then
	ok "守护进程检测到隧道消失并摘除规则"
else
	bad "断线后规则仍残留（这就会断网）"
fi
if wait_for 4 bash -c "! ss -Hltn 'sport = :$PX_PORT' 2>/dev/null | grep -q ."; then
	ok "嗅探代理已停止"
else
	bad "嗅探代理未停止"
fi
iptables -w 3 -t nat -S TRANSPROXY 2>/dev/null | grep -q . && bad "nat 表仍有残留链" || ok "nat 表干净"
if curl --noproxy '*' -sS -o /dev/null --max-time 10 https://cp.cloudflare.com/generate_204; then
	ok "直连网络已恢复"
else
	bad "断线后无法上网"
fi

step "5. 模拟反向隧道重连（不重启服务）"
start_socks && ok "SOCKS5 重新监听 $SOCKS_PORT" || bad "重连失败"
if wait_for 25 bash -c "grep -q '透明代理已关闭' '$T/daemon.log' && [ \$(grep -c '透明代理已激活' '$T/daemon.log') -ge 2 ]"; then
	ok "隧道重连后自动恢复代理"
else
	bad "重连后没有自动恢复"; tail -10 "$T/daemon.log"
fi
curl --noproxy '*' -sS -o /dev/null --max-time 10 https://cp.cloudflare.com/generate_204 \
	&& ok "重连后透明代理再次可用" || bad "重连后代理不可用"

step "6. SIGTERM 优雅退出"
kill -TERM "$DPID" 2>/dev/null
wait "$DPID" 2>/dev/null
DPID=""
sleep 0.5
iptables -w 3 -t nat -C OUTPUT -p tcp -j TRANSPROXY 2>/dev/null && bad "退出后规则残留" || ok "退出后规则已清理"
iptables -w 3 -t nat -S TRANSPROXY 2>/dev/null | grep -q . && bad "退出后链残留" || ok "退出后链已删除"
ss_has "$PX_PORT" && bad "退出后代理仍在监听" || ok "退出后代理已停止"
curl --noproxy '*' -sS -o /dev/null --max-time 10 https://cp.cloudflare.com/generate_204 \
	&& ok "退出后网络正常" || bad "退出后网络异常"

printf '\n==========================================\n'
printf '  通过: %d    失败: %d\n' "$PASS" "$FAIL"
printf '==========================================\n'

if [ "${RESTORE_PROD:-0}" = "1" ]; then
	systemctl start transparent-proxy && echo "已恢复生产服务"
fi
[ "$FAIL" -eq 0 ]
