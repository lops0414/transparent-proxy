#!/bin/bash
# ==============================================================================
# install.sh —— 一键安装（幂等，可重复执行）
#
#   sudo bash install.sh              # 编译/安装 + 启用服务
#   sudo bash install.sh --no-start   # 只装文件，不启动服务
#   sudo bash install.sh --rebuild    # 强制重新编译（忽略已有二进制）
#
# 说明：本地代理由本程序自己实现（SNI 嗅探 + 转发），域名交给反向隧道另一侧
#       解析。安装过程【不会修改系统 DNS 配置】，也不会写 /etc/hosts。
# ==============================================================================
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
DO_START=1
FORCE_BUILD=0

for a in "$@"; do
	case $a in
		--no-start) DO_START=0 ;;
		--rebuild)  FORCE_BUILD=1 ;;
		-h|--help)  sed -n '2,12p' "$0"; exit 0 ;;
		*) echo "未知参数: $a"; exit 2 ;;
	esac
done

[ "$(id -u)" -eq 0 ] || { echo "请用 sudo 运行"; exit 1; }

echo "==> 检查依赖"
command -v iptables >/dev/null || {
	echo "缺少 iptables，请先安装：apt-get install -y iptables"
	exit 1
}

BIN="$HERE/transparent-proxy"
if [ "$FORCE_BUILD" = 1 ] || [ ! -x "$BIN" ]; then
	if command -v go >/dev/null 2>&1; then
		echo "==> 编译（Go $(go version | awk '{print $3}')，静态链接）"
		( cd "$HERE" && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$BIN" transparent-proxy.go )
	else
		echo "缺少 Go 工具链且没有现成的 ./transparent-proxy，"
		echo "请在开发机执行 'make build' 后把二进制一起拷过来，或安装 golang-go。"
		exit 1
	fi
else
	echo "==> 使用已编译的二进制（--rebuild 可强制重编）"
fi

echo "==> 停止旧服务（若在运行）"
systemctl stop transparent-proxy.service 2>/dev/null || true

echo "==> 安装二进制到 /usr/local/bin/transparent-proxy"
install -m 0755 "$BIN" /usr/local/bin/transparent-proxy

echo "==> 安装 systemd 服务"
install -m 0644 "$HERE/transparent-proxy.service" /etc/systemd/system/transparent-proxy.service

echo "==> 清理旧版本残留"
# V7.1 的 bash 守护进程 + python 嗅探器
rm -f /usr/local/bin/transparent-proxy-daemon.sh
rm -rf /usr/local/lib/transparent-proxy
# 更早版本留下的 redsocks 与 DoT 配置（本方案都不再需要）
rm -f /etc/systemd/resolved.conf.d/99-transparent-proxy-dns.conf
systemctl disable --now redsocks.service >/dev/null 2>&1 || true
# 旧进程若还占着 12345，新程序启动时会自动接管（按 cmdline 精确匹配）

echo "==> 安装文档"
install -d -m 0755 /usr/local/share/doc/transparent-proxy
install -m 0644 "$HERE/README.md" /usr/local/share/doc/transparent-proxy/README.md

echo "==> 重载 systemd"
systemctl daemon-reload

if [ "$DO_START" = 1 ]; then
	echo "==> 启动服务"
	systemctl enable --now transparent-proxy.service
	sleep 1
	systemctl --no-pager --lines=8 status transparent-proxy.service || true
else
	echo "==> 已跳过启动：稍后执行 sudo systemctl enable --now transparent-proxy.service"
fi

cat <<'EOF'

完成。常用命令：
  sudo systemctl status transparent-proxy      服务状态
  sudo journalctl -u transparent-proxy -f      守护进程日志
  sudo tail -f /run/transparent-proxy/sniffer.log   实时看域名还原
  sudo transparent-proxy status                状态 + 候选端口 + 规则
  sudo transparent-proxy probe                 手动诊断探测
  sudo transparent-proxy cleanup               紧急恢复直连（摘规则）
EOF
