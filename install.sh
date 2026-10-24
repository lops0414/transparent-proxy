#!/bin/bash
# ==============================================================================
# install.sh —— 一键安装（幂等，可重复执行）
#
#   sudo bash install.sh              # 装脚本 + systemd 服务 + DNS 加固，并启动
#   sudo bash install.sh --with-dns   # 同上（默认就带 DNS，显式写出来更清楚）
#   sudo bash install.sh --no-dns     # 不动 DNS 配置
#   sudo bash install.sh --no-start   # 只装文件，不启动服务
# ==============================================================================
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
WITH_DNS=1
DO_START=1

for a in "$@"; do
	case $a in
		--with-dns) WITH_DNS=1 ;;
		--no-dns) WITH_DNS=0 ;;
		--no-start) DO_START=0 ;;
		-h|--help) sed -n '2,10p' "$0"; exit 0 ;;
		*) echo "未知参数: $a"; exit 2 ;;
	esac
done

[ "$(id -u)" -eq 0 ] || { echo "请用 sudo 运行"; exit 1; }

echo "==> 安装依赖 (redsocks / iptables / curl)"
if command -v apt-get >/dev/null 2>&1; then
	apt-get update -qq
	apt-get install -y -qq redsocks iptables curl >/dev/null
fi

echo "==> 安装主脚本"
install -m 0755 "$HERE/transparent-proxy-daemon.sh" /usr/local/bin/transparent-proxy-daemon.sh

echo "==> 安装 systemd 服务"
install -m 0644 "$HERE/transparent-proxy.service" /etc/systemd/system/transparent-proxy.service

echo "==> 安装文档"
install -d -m 0755 /usr/local/share/doc/transparent-proxy
install -m 0644 "$HERE/README.md" /usr/local/share/doc/transparent-proxy/README.md

if [ "$WITH_DNS" = 1 ]; then
	echo "==> 加固 DNS (DoT)"
	install -d -m 0755 /etc/systemd/resolved.conf.d
	install -m 0644 "$HERE/resolved.conf.d/99-transparent-proxy-dns.conf" \
		/etc/systemd/resolved.conf.d/99-transparent-proxy-dns.conf
	systemctl restart systemd-resolved || true
fi

echo "==> 重载 systemd"
systemctl daemon-reload
systemctl enable redsocks.service >/dev/null 2>&1 || true

if [ "$DO_START" = 1 ]; then
	echo "==> 启动服务"
	systemctl enable --now transparent-proxy.service
	sleep 1
	systemctl --no-pager --lines=5 status transparent-proxy.service || true
else
	echo "==> 已跳过启动：稍后执行 sudo systemctl enable --now transparent-proxy.service"
fi

echo
echo "完成。查看日志：sudo journalctl -u transparent-proxy -f"