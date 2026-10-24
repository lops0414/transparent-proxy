#!/bin/bash
# ==============================================================================
# tests/real-iptables-netns.sh
#
# 用 **真实 iptables**（在隔离的 network namespace 内，绝不碰宿主机规则）
# 验证 setup_iptables / cleanup_iptables 的语法与语义。
#
# 需要 sudo（netns 内才拥有 CAP_NET_ADMIN）。
# ==============================================================================
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
INNER=$(mktemp /tmp/tpd-netns-inner.XXXXXX.sh)
trap 'rm -f "$INNER"' EXIT

cat >"$INNER" <<'INNER_EOF'
set -u
ROOT=$1
T=$(mktemp -d /tmp/tpd-netns.XXXXXX)
ST=$T/state
mkdir -p "$ST" "$T/run"
: >"$ST/ports"; : >"$ST/proxies"; : >"$ST/events"; : >"$ST/ipt.log"; : >"$ST/svc.log"
echo 17890 >"$ST/ports"
echo '17890|socks5' >"$ST/proxies"
: >"$ST/transparent_ok"   # 端到端链路自检通过

export MOCK_STATE=$ST STATE_DIR=$T/run
export SNIFFER_BIN="$ROOT/tests/mock/sniffer.py"
export TPD_SKIP_ROOT_CHECK=1 TICK=1 PROBE_ROUNDS=1 PROBE_GAP=0.05 PROBE_WAIT=2
export MIN_RECONCILE_GAP=1

PASS=0; FAIL=0
ok()  { printf '   ✔ %s\n' "$*"; PASS=$((PASS+1)); }
bad() { printf '   ✘ %s\n' "$*"; FAIL=$((FAIL+1)); }

# 只替身 ss/systemctl/journalctl/curl…，iptables 必须是真货
MOCK2=$T/mock
mkdir -p "$MOCK2"
for m in ss systemctl service journalctl curl pgrep ps; do
	ln -s "$ROOT/tests/mock/$m" "$MOCK2/$m"
done
export PATH="$MOCK2:$PATH"

bash "$ROOT/transparent-proxy-daemon.sh" run >"$T/d.log" 2>&1 &
DPID=$!
for i in $(seq 1 100); do grep -qF '系统级透明代理已激活' "$T/d.log" && break; sleep 0.1; done

if grep -qF '系统级透明代理已激活' "$T/d.log"; then ok "在真实内核上激活成功"; else bad "激活失败"; cat "$T/d.log"; fi

echo "   --- 真实 iptables 规则 ---"
iptables -t nat -S TRANSPROXY | sed 's/^/     /'
iptables -t nat -S OUTPUT | grep -F TRANSPROXY | sed 's/^/     /'

if iptables -t nat -S OUTPUT | grep -q -- '-j TRANSPROXY'; then ok "OUTPUT 跳转已挂载"; else bad "OUTPUT 跳转缺失"; fi
if iptables -t nat -S TRANSPROXY | grep -q -- '--ctstate RELATED,ESTABLISHED -j RETURN'; then ok "conntrack 豁免生效"; else bad "conntrack 豁免缺失"; fi
if iptables -t nat -S TRANSPROXY | grep -q -- '--uid-owner'; then bad "仍存在 uid 豁免（嗅探代理由本进程以 root 拉起，不需要）"; else ok "无 uid 豁免（回环 + 上游端点豁免已足够）"; fi
if iptables -t nat -S TRANSPROXY | grep -q -- 'REDIRECT --to-ports 12345'; then ok "REDIRECT 规则生效"; else bad "REDIRECT 缺失"; fi
if iptables -t nat -S TRANSPROXY | grep -q -- '--dport 17890 -j RETURN'; then ok "上游端点豁免生效（防回环）"; else bad "上游端点豁免缺失"; fi

# ---- 触发下线：端口消失 + 断开日志 ----
grep -vx 17890 "$ST/ports" >"$ST/p.tmp"; mv "$ST/p.tmp" "$ST/ports"
echo 'Received disconnect from 192.168.3.52 port 62004:11: disconnected by user' >>"$ST/events"
for i in $(seq 1 100); do grep -qF '透明代理已关闭' "$T/d.log" && break; sleep 0.1; done
sleep 0.3

if iptables -t nat -S OUTPUT | grep -q -- '-j TRANSPROXY'; then bad "下线后 OUTPUT 跳转残留"; else ok "下线后 OUTPUT 跳转已摘除"; fi
if iptables -t nat -S | grep -qE 'TRANSPROXY|REDSOCKS'; then bad "下线后规则残留"; else ok "下线后 nat 表干净"; fi

kill -TERM "$DPID" 2>/dev/null
wait "$DPID" 2>/dev/null

# ---- 幂等性：重复 cleanup 不应报错 ----
bash "$ROOT/transparent-proxy-daemon.sh" cleanup >/dev/null 2>&1
rc1=$?
bash "$ROOT/transparent-proxy-daemon.sh" cleanup >/dev/null 2>&1
rc2=$?
[ "$rc1" = 0 ] && [ "$rc2" = 0 ] && ok "cleanup 幂等（可重复执行）" || bad "cleanup 非幂等 rc=$rc1/$rc2"

# ---- 残留规则时也能干净摘除 ----
iptables -t nat -N TRANSPROXY 2>/dev/null
iptables -t nat -A TRANSPROXY -p tcp -j REDIRECT --to-ports 12345 2>/dev/null
iptables -t nat -A OUTPUT -p tcp -j TRANSPROXY 2>/dev/null
bash "$ROOT/transparent-proxy-daemon.sh" cleanup >/dev/null 2>&1
if iptables -t nat -S OUTPUT | grep -q -- '-j TRANSPROXY'; then bad "人为构造的残留未被清除"; else ok "能清除人为构造的残留规则"; fi

printf '\n通过: %s   失败: %s\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
INNER_EOF

if [ "$(id -u)" -ne 0 ]; then
	exec sudo -- unshare -n -- bash "$INNER" "$ROOT"
fi
exec unshare -n -- bash "$INNER" "$ROOT"
