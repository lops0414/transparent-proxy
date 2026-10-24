#!/bin/bash
# ==============================================================================
# 验证 SNI 嗅探透明代理：在隔离 netns 内用【真实 iptables REDIRECT】跑一遍
#
# 核心断言：
#   客户端连一个【完全虚假的目标 IP】，但 TLS SNI 是 www.google.com，
#   嗅探器必须把 CONNECT 目标还原成域名，而不是那个假 IP。
#   这正是"本机 DNS 被污染、但反代那一侧能解析"的关键能力。
# ==============================================================================
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
SNIFFER="$ROOT/transparent-sniffer.py"
PROXY="$HERE/mock_http_proxy.py"

[ "$(id -u)" -eq 0 ] || { echo "需要 root（unshare -n）"; exit 1; }

SUFFIX=$$
UP_PORT=$((20000 + SUFFIX % 10000))
SNIFF_PORT=$((30000 + SUFFIX % 10000))
T=$(mktemp -d /tmp/sniffer-e2e.XXXXXX)
trap 'rm -rf "$T"' EXIT

OUT=$(unshare -n bash -s "$UP_PORT" "$SNIFF_PORT" "$T" "$SNIFFER" "$PROXY" <<'INNER'
UP_PORT=$1; SNIFF_PORT=$2; T=$3; SNIFFER=$4; PROXY=$5
ok()  { echo "PASS $1"; }
bad() { echo "FAIL $1"; }

ip link set lo up
# 伪造 IP 必须有路由，否则包在 nat OUTPUT 之前就被路由丢了
ip route add 203.0.113.0/24 dev lo 2>/dev/null || true

python3 "$PROXY" "$UP_PORT" "$T/connects.log" >/dev/null 2>&1 &
PROXY_PID=$!
SNIFF_PORT=$SNIFF_PORT UPSTREAM_PORT=$UP_PORT SNIFF_LOG=1 \
	python3 "$SNIFFER" >"$T/sniffer.log" 2>&1 &
SNIFF_PID=$!
sleep 1

for p in 443 80; do
	iptables -t nat -A OUTPUT -p tcp --dport $p -j REDIRECT --to-ports "$SNIFF_PORT"
done

# 1) HTTPS：目标是伪造 IP，但 SNI 是 www.google.com
curl -sS -o /dev/null --max-time 6 --resolve www.google.com:443:203.0.113.7 \
	https://www.google.com >/dev/null 2>&1 || true
sleep 0.4

echo "--- 上游收到的请求 ---"
sed 's/^/  /' "$T/connects.log" 2>/dev/null

if grep -q "CONNECT www.google.com:443" "$T/connects.log" 2>/dev/null; then
	ok "TLS SNI 还原成功：CONNECT 目标是域名而不是假 IP"
else
	bad "TLS SNI 未还原（期望 CONNECT www.google.com:443）"
fi
if grep -q "203.0.113.7" "$T/connects.log" 2>/dev/null; then
	bad "仍把伪造 IP 递给了上游"
else
	ok "伪造 IP 未被递给上游"
fi

# 2) 纯 HTTP：靠 Host 头还原
curl -sS -o /dev/null --max-time 6 --resolve example.org:80:203.0.113.9 \
	http://example.org/ >/dev/null 2>&1 || true
sleep 0.4
if grep -q "CONNECT example.org:80" "$T/connects.log" 2>/dev/null; then
	ok "HTTP Host 还原成功：CONNECT example.org:80"
else
	bad "HTTP Host 未还原"
fi

# 3) 无域名可嗅探（客户端不发数据）→ 退回原始 IP
( exec 3<>/dev/tcp/203.0.113.11/443; sleep 0.2 ) 2>/dev/null || true
sleep 1.5
if grep -q "CONNECT 203.0.113.11:443" "$T/connects.log" 2>/dev/null; then
	ok "无 SNI 时退回原始 IP（兜底与 redsocks 行为一致）"
else
	bad "无 SNI 时未退回原始 IP"
fi

echo "--- 嗅探器日志 ---"
tail -4 "$T/sniffer.log" | sed 's/^/  /'

kill "$SNIFF_PID" "$PROXY_PID" 2>/dev/null
for p in 443 80; do
	iptables -t nat -D OUTPUT -p tcp --dport $p -j REDIRECT --to-ports "$SNIFF_PORT" 2>/dev/null
done
INNER
)

while IFS= read -r line; do
	case $line in
		PASS\ *) printf '   \033[32m✔\033[0m %s\n' "${line#PASS }" ;;
		FAIL\ *) printf '   \033[31m✘\033[0m %s\n' "${line#FAIL }" ;;
		*) printf '%s\n' "$line" ;;
	esac
done <<<"$OUT"
pass=$(printf '%s\n' "$OUT" | grep -c '^PASS ')
fail=$(printf '%s\n' "$OUT" | grep -c '^FAIL ')

echo
echo "=========================================="
printf '  通过: %s    失败: %s\n' "$pass" "$fail"
echo "=========================================="
[ "$fail" -eq 0 ]
