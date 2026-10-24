#!/usr/bin/env bash
# 构建 arm64 的 .deb（也可打 amd64，仅用于本地对比）
#
#   bash packaging/deb/build.sh                      # 默认 8.0.0 / Ubuntu 24.04 / arm64
#   VERSION=8.0.1 UBUNTU=22.04 bash packaging/deb/build.sh
#   USE_CONTAINER=1 bash packaging/deb/build.sh      # 在 ubuntu:<版本> 的 arm64 容器里打 deb（CI 用）
#
# 产物: dist/transparent-proxy_<版本>-0ubuntu<发行版>_<架构>.deb
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

VERSION=${VERSION:-8.0.0}
UBUNTU=${UBUNTU:-24.04}
ARCH=${ARCH:-arm64}
OUT=${OUT:-$ROOT/dist}
USE_CONTAINER=${USE_CONTAINER:-0}

case "$ARCH" in
  arm64) GOARCH=arm64 ;;
  amd64) GOARCH=amd64 ;;
  *) echo "不支持的架构: $ARCH" >&2; exit 1 ;;
esac

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
# 版本用 Debian 惯用的 "<上游>-0ubuntu<发行版>"，全是可以安全出现在文件名里的字符
# （GitHub Release 会把 ~ 和 + 改写成 . ，所以不能用 ~ubuntu）
PKG_VERSION="${VERSION}-0ubuntu${UBUNTU}"
DEB_NAME="transparent-proxy_${PKG_VERSION}_${ARCH}.deb"

echo "==> 构建二进制 (linux/$GOARCH)"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

mkdir -p "$stage/DEBIAN" \
         "$stage/usr/bin" \
         "$stage/lib/systemd/system" \
         "$stage/usr/share/doc/transparent-proxy/examples"

CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" \
  go build -trimpath -ldflags="-s -w" -o "$stage/usr/bin/transparent-proxy" transparent-proxy.go

# 单元里的路径改成 deb 的 /usr/bin
sed 's#/usr/local/bin/transparent-proxy#/usr/bin/transparent-proxy#g' \
  transparent-proxy.service > "$stage/lib/systemd/system/transparent-proxy.service"

cp README.md "$stage/usr/share/doc/transparent-proxy/README.md"
cp install.sh "$stage/usr/share/doc/transparent-proxy/examples/install.sh"
chmod 0755 "$stage/usr/share/doc/transparent-proxy/examples/install.sh"

installed_kb=$(du -sk "$stage/usr" | cut -f1)

cat > "$stage/DEBIAN/control" <<EOF
Package: transparent-proxy
Version: ${PKG_VERSION}
Architecture: ${ARCH}
Maintainer: sfqr0414 <sfqr0414@gmail.com>
Installed-Size: ${installed_kb}
Depends: iptables, systemd
Recommends: ca-certificates
Section: net
Priority: optional
Homepage: https://github.com/sfqr0414/transparent-proxy
Description: SSH 反向隧道驱动的系统级透明代理
 在树莓派（或其他 Linux 主机）上常驻一个进程：自动发现你电脑上
 ssh -R 建立的隧道端口，把整台机器的出站 TCP 流量重定向到本地嗅探代理，
 从 TLS SNI / HTTP Host 取出域名后交给隧道另一侧解析和连接，
 因此本机 DNS 被污染也不影响访问。
 .
 隧道断开时自动摘除 iptables 规则并恢复直连；端口探测走内核 kprobe
 事件（socket 版 inotify），空闲不占 CPU。
EOF

# postinst：刷新 systemd、开机自启、装完即运行
cat > "$stage/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable transparent-proxy.service >/dev/null 2>&1 || true
    if systemctl is-active --quiet transparent-proxy.service; then
        systemctl restart transparent-proxy.service >/dev/null 2>&1 || true
    else
        systemctl start transparent-proxy.service >/dev/null 2>&1 || true
    fi
fi

exit 0
EOF

# prerm：先停服务（它会自己摘规则），再兜底清一次，绝不把断网的规则留在系统里
cat > "$stage/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "upgrade" ] || [ "$1" = "deconfigure" ]; then
    systemctl stop transparent-proxy.service >/dev/null 2>&1 || true
    /usr/bin/transparent-proxy cleanup >/dev/null 2>&1 || true
fi

exit 0
EOF

cat > "$stage/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

systemctl daemon-reload >/dev/null 2>&1 || true

if [ "$1" = "purge" ]; then
    systemctl disable transparent-proxy.service >/dev/null 2>&1 || true
    rm -rf /run/transparent-proxy
fi

exit 0
EOF

chmod 0755 "$stage/DEBIAN/postinst" "$stage/DEBIAN/prerm" "$stage/DEBIAN/postrm"

# 统一权限：mktemp 是 0700、当前 umask 可能是 002，都不能带进包里
find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +
chmod 0755 "$stage/usr/bin/transparent-proxy" \
           "$stage/DEBIAN/postinst" "$stage/DEBIAN/prerm" "$stage/DEBIAN/postrm" \
           "$stage/usr/share/doc/transparent-proxy/examples/install.sh"

echo "==> 打包 ($ARCH)"
if [ "$USE_CONTAINER" = "1" ]; then
  # 在目标发行版的 arm64 容器里打 deb：验证该发行版的 dpkg 能接受这个包
  docker run --rm --platform "linux/${ARCH}" \
    -v "$stage:/stage" -v "$OUT:/out" \
    "ubuntu:${UBUNTU}" \
    dpkg-deb --root-owner-group --build /stage "/out/${DEB_NAME}"
else
  dpkg-deb --root-owner-group --build "$stage" "$OUT/${DEB_NAME}"
fi

echo
echo "==> 完成: $OUT/${DEB_NAME}"
dpkg-deb -f "$OUT/${DEB_NAME}" Package Version Architecture Depends
ls -lh "$OUT/${DEB_NAME}" | awk '{print "    大小:", $5}'
# 只写文件名，不写构建机的绝对路径，用户才能直接 sha256sum -c
( cd "$OUT" && sha256sum "${DEB_NAME}" > SHA256SUMS )
cat "$OUT/SHA256SUMS"
