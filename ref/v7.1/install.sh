#!/bin/bash
# ==============================================================================
# install.sh —— 一键安装（幂等，可重复执行）
#
#   sudo bash install.sh              # 装脚本 + 嗅探器 + systemd 服务，并启动
#   sudo bash install.sh --no-start   # 只装文件，不启动服务
#
# 说明：V7.1 起本地代理改为自带的 SNI 嗅探器，域名由反向隧道另一侧解析，
#       因此安装过程【不会修改系统 DNS 配置】，也不会写任何 /etc/hosts 条目。
# ==============================================================================
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
DO_START=1

for a in "$@"; do
	case $a in
		--no-start) DO_START=0 ;;
		-h|--help) sed -n '2,11p' "$0"; exit 0 ;;
		*) echo "未知参数: $a"; exit 2 ;;
	esac
done

[ "$(id -u)" -eq 0 ] || { echo "请用 sudo 运行"; exit 1; }

echo "==> 安装依赖 (iptables / curl / python3)"
if command -v apt-get >/dev/null 2>&1; then
	apt-get update -qq
	apt-get install -y -qq iptables curl python3 >/dev/null
fi

echo "==> 安装主脚本与嗅探代理"
install -m 0755 "$HERE/transparent-proxy-daemon.sh" /usr/local/bin/transparent-proxy-daemon.sh
install -d -m 0755 /usr/local/lib/transparent-proxy
install -m 0755 "$HERE/transparent-sniffer.py" /usr/local/lib/transparent-proxy/transparent-sniffer.py

echo "==> 安装 systemd 服务"
install -m 0644 "$HERE/transparent-proxy.service" /etc/systemd/system/transparent-proxy.service

echo "==> 安装文档"
install -d -m 0755 /usr/local/share/doc/transparent-proxy
install -m 0644 "$HERE/README.md" /usr/local/share/doc/transparent-proxy/README.md

echo "==> 重载 systemd"
systemctl daemon-reload

# 旧版依赖 redsocks 并占着 12345；升级时让它让位，否则嗅探代理 bind 不上
if systemctl list-unit-files redsocks.service >/dev/null 2>&1; then
	echo "==> 停用旧组件 redsocks（已由内置嗅探代理取代）"
	systemctl disable --now redsocks.service >/dev/null 2>&1 || true
fi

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
echo "查看域名解析：sudo tail -f /run/transparent-proxy/sniffer.log"
