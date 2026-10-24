#!/usr/bin/env bash
# 性能基准：在独立网络命名空间里测，不碰生产环境的规则。
#
#   sudo bash tests/bench.sh
#
# 测三件事（每项都对比 直连 vs 经过透明代理）：
#   1. 单流吞吐（512 MiB 连续传输）
#   2. 并发连接（200 条并发 × 32 KiB）
#   3. 建连延迟（200 次串行 1 KiB 短连接）
# 另附：常驻内存 RSS、转发期间的 CPU 时间。
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=$(mktemp -d /tmp/tp-bench.XXXXXX)
chmod 0777 "$T"
NS="tpbench$$"
BIG=536870912   # 512 MiB
PX_PORT=12998
UP_PORT=17891

if [ "$(id -u)" -ne 0 ]; then echo "请用 sudo 运行"; exit 2; fi

cleanup() {
	[ -n "${DPID:-}" ] && kill -TERM "$DPID" 2>/dev/null
	[ -n "${TPID:-}" ] && kill "$TPID" 2>/dev/null
	[ -n "${HPID:-}" ] && kill "$HPID" 2>/dev/null
	[ -n "${UPID:-}" ] && kill "$UPID" 2>/dev/null
	ip netns del "$NS" 2>/dev/null
	rm -rf "$T"
}
trap cleanup EXIT

echo "==> 编译"
( cd "$ROOT" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$T/tp" transparent-proxy.go ) || exit 1
cp "$ROOT"/tests/bench_*.py "$T/"; chmod 0644 "$T"/*.py

echo "==> 准备隔离网络 (netns $NS, 10.9.9.1)"
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add 10.9.9.1/32 dev lo

ip netns exec "$NS" python3 "$T/bench_target.py" 10.9.9.1 18080 "$BIG" & TPID=$!
ip netns exec "$NS" python3 "$T/bench_http204.py" 10.9.9.1 18081 & HPID=$!
# 上游用 nobody 跑 + EXEMPT_UIDS：它和被测程序同机，不豁免会自己劫持自己
ip netns exec "$NS" setpriv --reuid=nobody --regid=nogroup --clear-groups \
	python3 "$T/bench_upstream.py" "$UP_PORT" & UPID=$!
sleep 1

run() { ip netns exec "$NS" python3 "$T/bench_client.py" 10.9.9.1 18080 "$1" "$2" "$3"; }

echo
echo "==> 基线（直连）"
BASE_TP=$(run "$BIG" 1 1)
BASE_CONC=$(run 32768 200 20)
BASE_LAT=$(run 1024 200 1)
echo "  吞吐: $BASE_TP"
echo "  并发: $BASE_CONC"
echo "  延迟: $BASE_LAT"

echo
echo "==> 启动透明代理"
ip netns exec "$NS" env STATE_DIR="$T/run" PROXY_PORT="$PX_PORT" \
	EXEMPT_UIDS="$(id -u nobody)" TICK=1s MIN_RECONCILE_GAP=1s PROBE_WAIT=6s \
	TEST_URL="http://10.9.9.1:18081/" VERIFY_URL="http://10.9.9.1:18081/generate_204" \
	"$T/tp" >"$T/daemon.log" 2>&1 &
DPID=$!

for _ in $(seq 1 150); do grep -q '透明代理已激活' "$T/daemon.log" && break; sleep 0.2; done
if ! grep -q '透明代理已激活' "$T/daemon.log"; then
	echo "激活失败："; tail -15 "$T/daemon.log"; exit 1
fi
grep '命中可用代理' "$T/daemon.log"
sleep 0.5

cpu_of() { awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0; }
C0=$(cpu_of "$DPID")

echo "==> 经过透明代理"
PROX_TP=$(run "$BIG" 1 1)
PROX_CONC=$(run 32768 200 20)
PROX_LAT=$(run 1024 200 1)
C1=$(cpu_of "$DPID")
echo "  吞吐: $PROX_TP"
echo "  并发: $PROX_CONC"
echo "  延迟: $PROX_LAT"

RSS=$(awk '/VmRSS/{print $2}' "/proc/$DPID/status" 2>/dev/null)
THREADS=$(awk '/Threads/{print $2}' "/proc/$DPID/status" 2>/dev/null)

mbps() { sed -n 's/.*MBPS=\([0-9.]*\).*/\1/p' <<<"$1"; }
secs() { sed -n 's/.*SECONDS=\([0-9.]*\).*/\1/p' <<<"$1"; }
errs() { sed -n 's/.*ERRORS=\([0-9]*\).*/\1/p' <<<"$1"; }

pct() { awk -v a="$1" -v b="$2" 'BEGIN{ if (b==0) print "n/a"; else printf "%+.1f%%", (a-b)/b*100 }'; }

echo
echo "======================== 结果 ========================"
printf '%-22s %12s %12s %10s\n' "项目" "直连" "经代理" "差异"
printf '%-22s %12s %12s %10s\n' "单流吞吐 (MiB/s)" "$(mbps "$BASE_TP")" "$(mbps "$PROX_TP")" "$(pct "$(mbps "$PROX_TP")" "$(mbps "$BASE_TP")")"
printf '%-22s %12s %12s %10s\n' "并发 200 用时 (s)" "$(secs "$BASE_CONC")" "$(secs "$PROX_CONC")" "$(pct "$(secs "$PROX_CONC")" "$(secs "$BASE_CONC")")"
printf '%-22s %12s %12s %10s\n' "200 次建连 (s)" "$(secs "$BASE_LAT")" "$(secs "$PROX_LAT")" "$(pct "$(secs "$PROX_LAT")" "$(secs "$BASE_LAT")")"
printf '%-22s %12s %12s\n' "错误数 (并发/延迟)" "$(errs "$BASE_CONC")/$(errs "$BASE_LAT")" "$(errs "$PROX_CONC")/$(errs "$PROX_LAT")"
echo "-----------------------------------------------------"
echo "代理常驻内存 RSS: ${RSS} KiB"
echo "代理线程数: ${THREADS}"
echo "转发 512MiB+并发+短连接期间 CPU 时间: $(( (C1-C0) )) 个时钟节拍（$(awk -v c=$((C1-C0)) 'BEGIN{printf "%.2f", c/100}') 秒）"
echo "====================================================="
