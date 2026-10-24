#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
transparent-sniffer.py —— 带域名嗅探的透明代理（替代 redsocks）

为什么需要它
------------
redsocks 是"只认 IP"的透明重定向器：它用 SO_ORIGINAL_DST 拿到原始目标 IP，
然后向代理发 `CONNECT <IP>:<端口>`。域名在到达它之前就已经在本机解析掉了，
一旦本机 DNS 被投毒（本机实测 223.5.5.5/119.29.29.29/路由器 对 google 的
回答全是 Facebook/Twitter 的 IP），递给反代的就必然是个假地址，VPN/代理再强
也只能把包送到那个假地址。

本程序的做法
------------
监听 REDIRECT 过来的连接，先读一小段客户端数据：

  1. TLS ClientHello 里有 SNI         → 取出真实域名
  2. HTTP 请求头里有 Host             → 取出真实域名
  3. 都不是（服务端先说话的协议等）   → 退回原始目标 IP（与 redsocks 行为一致）

然后向 127.0.0.1:<上游端口> 发 `CONNECT <域名>:<端口>`，由**反代那一侧**去解析
域名、去连接。这样域名解析发生在 VPN 出口，本机 DNS 是否正确变得无关紧要，
也不需要往 /etc/hosts 里写任何固定 IP。

用法
----
  SNIFF_PORT=12345 UPSTREAM_PORT=7890 ./transparent-sniffer.py
  ./transparent-sniffer.py --test        # 只跑解析器单测，不监听

环境变量
--------
  SNIFF_PORT        本地监听端口（iptables REDIRECT 的目标），默认 12345
  UPSTREAM_HOST     上游代理地址，默认 127.0.0.1
  UPSTREAM_PORT     上游代理端口（反向隧道端口），默认 7890
  UPSTREAM_TYPE     上游协议：http-connect（默认）或 socks5
  SNIFF_TIMEOUT     等待客户端首包的时间（秒），默认 0.8
  SNIFF_LOG         设为 1 时把每条连接打到 stderr
  SNIFF_MAX_BYTES   最多嗅探多少字节，默认 16384
"""

import ipaddress
import os
import socket
import struct
import sys
import threading
import time

SO_ORIGINAL_DST = 80          # Linux 上用于取 REDIRECT 前目标地址的 sockopt

LISTEN_HOST = os.environ.get("SNIFF_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("SNIFF_PORT", "12345"))
UPSTREAM_HOST = os.environ.get("UPSTREAM_HOST", "127.0.0.1")
UPSTREAM_PORT = int(os.environ.get("UPSTREAM_PORT", "7890"))
UPSTREAM_TYPE = os.environ.get("UPSTREAM_TYPE", "http-connect")  # http-connect | socks5
SNIFF_TIMEOUT = float(os.environ.get("SNIFF_TIMEOUT", "0.8"))
MAX_SNIFF = int(os.environ.get("SNIFF_MAX_BYTES", "16384"))
LOG_CONN = os.environ.get("SNIFF_LOG", "0") == "1"

# ----------------------------------------------------------------- 域名嗅探

def parse_tls_sni(data):
    """从 TLS ClientHello 里取 SNI；不是 TLS 或没有 SNI 时返回 None。"""
    if len(data) < 5 or data[0] != 0x16 or data[1] != 0x03:
        return None
    rec_len = (data[3] << 8) | data[4]
    if len(data) < 5 + rec_len:
        return None                      # ClientHello 跨了多个 TCP 段
    p = 5
    if data[p] != 0x01:                  # handshake type: ClientHello
        return None
    p += 4                               # handshake 头（type + 3 字节长度）
    p += 2                               # client_version
    p += 32                              # random
    if p >= len(data):
        return None
    sid_len = data[p]
    p += 1 + sid_len
    if p + 2 > len(data):
        return None
    cs_len = (data[p] << 8) | data[p + 1]
    p += 2 + cs_len
    if p >= len(data):
        return None
    cm_len = data[p]
    p += 1 + cm_len
    if p + 2 > len(data):
        return None
    ext_total = (data[p] << 8) | data[p + 1]
    p += 2
    end = min(p + ext_total, len(data))
    while p + 4 <= end:
        etype = (data[p] << 8) | data[p + 1]
        elen = (data[p + 2] << 8) | data[p + 3]
        p += 4
        if etype == 0:                   # server_name
            if p + 5 > end:
                return None
            name_len = (data[p + 3] << 8) | data[p + 4]
            name = data[p + 5:p + 5 + name_len]
            try:
                return name.decode("idna").lower() if b"." in name else None
            except Exception:
                return None
        p += elen
    return None


_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ",
                 b"OPTIONS ", b"PATCH ", b"CONNECT ")


def parse_http_host(data, default_port):
    """从 HTTP 请求头里取 Host；不是 HTTP 时返回 None。"""
    if not data.startswith(_HTTP_METHODS):
        return None
    head = data.split(b"\r\n\r\n", 1)[0][:8192]
    lines = head.split(b"\r\n")
    host = None
    for line in lines[1:]:
        low = line.lower()
        if low.startswith(b"host:"):
            host = line.split(b":", 1)[1].strip()
            break
    if not host:
        # 绝对 URI 形式：GET http://example.com/path HTTP/1.1
        first = lines[0].split(b" ")
        if len(first) >= 2 and first[1].lower().startswith((b"http://", b"https://")):
            rest = first[1].split(b"://", 1)[1]
            host = rest.split(b"/", 1)[0]
    if not host:
        return None
    try:
        text = host.decode("latin-1").strip()
    except Exception:
        return None
    if text.startswith("["):             # [::1]:443
        return text[1:].split("]", 1)[0].lower()
    # 去掉 :port
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.lower() or None


def sniff_domain(buf, dst_port):
    d = parse_tls_sni(buf)
    if d:
        return d
    return parse_http_host(buf, dst_port)

# ----------------------------------------------------------------- 连接处理

def original_dst(sock):
    """SO_ORIGINAL_DST：REDIRECT 之前的真实目标（IPv4）。"""
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        dst_ip = socket.inet_ntoa(raw[4:8])
        dst_port = struct.unpack("!H", raw[2:4])[0]
        return dst_ip, dst_port
    except OSError:
        try:
            peer = sock.getpeername()
            return peer[0], peer[1]
        except OSError:
            return None, None


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def open_http_connect(target, port):
    """HTTP 代理：CONNECT <target>:<port>，target 可以是域名。"""
    up = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=8)
    up.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                % (target, port, target, port)).encode())
    head = read_head(up)
    first = head.split(b"\r\n", 1)[0]
    if b" 200" not in first:
        up.close()
        raise OSError("上游拒绝: %s" % first.decode("latin-1", "replace"))
    return up, b""


def open_socks5(target, port):
    """SOCKS5：域名用 ATYP=3 原样递过去，由上游解析（这正是要的效果）。"""
    up = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=8)
    up.sendall(b"\x05\x01\x00")
    rep = up.recv(2)
    if len(rep) != 2 or rep[0] != 5 or rep[1] != 0:
        up.close()
        raise OSError("上游未接受 SOCKS5 无认证")
    if is_ip(target):
        if ":" in target:
            req = b"\x05\x01\x00\x04" + socket.inet_pton(socket.AF_INET6, target)
        else:
            req = b"\x05\x01\x00\x01" + socket.inet_aton(target)
    else:
        raw = target.encode("idna")
        req = b"\x05\x01\x00\x03" + bytes([len(raw)]) + raw
    up.sendall(req + struct.pack("!H", port))
    head = up.recv(4)
    if len(head) < 4 or head[0] != 5 or head[1] != 0:
        up.close()
        raise OSError("SOCKS5 上游返回失败: %r" % (head,))
    atyp = head[3]
    if atyp == 1:
        up.recv(4 + 2)
    elif atyp == 3:
        n = up.recv(1)[0]
        up.recv(n + 2)
    elif atyp == 4:
        up.recv(16 + 2)
    return up, b""


def open_upstream(target, port):
    if UPSTREAM_TYPE == "socks5":
        return open_socks5(target, port)
    return open_http_connect(target, port)


def read_head(sock, limit=8192):
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < limit:
        try:
            chunk = sock.recv(2048)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
    return buf


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def log(msg):
    if LOG_CONN:
        sys.stderr.write(msg + "\n")
        sys.stderr.flush()


def handle(client):
    up = None
    try:
        dst_ip, dst_port = original_dst(client)
        if not dst_ip:
            return

        # 1) 嗅探首包，尽量拿到域名
        client.settimeout(SNIFF_TIMEOUT)
        buf = b""
        deadline = time.time() + SNIFF_TIMEOUT
        while len(buf) < MAX_SNIFF and time.time() < deadline:
            try:
                chunk = client.recv(8192)
            except socket.timeout:
                break
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            # TLS 记录已完整却仍无 SNI，就没必要继续等
            if len(buf) >= 5 and buf[0] == 0x16:
                need = 5 + ((buf[3] << 8) | buf[4])
                if len(buf) >= need:
                    break
            elif parse_http_host(buf, dst_port):
                break
        client.settimeout(None)

        domain = sniff_domain(buf, dst_port)
        target = domain or dst_ip

        # 2) 交给上游代理，由它解析域名并连接
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        up, _ = open_upstream(target, dst_port)
        up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        log("[sni] %-40s → %s:%d" % ("%s:%d" % (target, dst_port), dst_ip, dst_port))

        # 3) 已经读走的数据先补发，再双向转发
        if buf:
            up.sendall(buf)
        t = threading.Thread(target=pump, args=(client, up), daemon=True)
        t.start()
        pump(up, client)
        t.join(timeout=5)
    except OSError as exc:
        log("[sni] 错误: %s" % exc)
    finally:
        for s in (client, up):
            try:
                if s is not None:
                    s.close()
            except OSError:
                pass


def serve():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_HOST, LISTEN_PORT))
    srv.listen(512)
    sys.stderr.write("[sni] 监听 %s:%d，上游 %s:%d\n" %
                     (LISTEN_HOST, LISTEN_PORT, UPSTREAM_HOST, UPSTREAM_PORT))
    sys.stderr.flush()
    while True:
        try:
            client, _ = srv.accept()
        except OSError:
            continue
        threading.Thread(target=handle, args=(client,), daemon=True).start()

# ----------------------------------------------------------------- 自测

def _self_test():
    import binascii
    # 手工拼一个带 SNI 的 ClientHello（长度字段都填对）
    def hello(sni):
        name = sni.encode()
        ext_sni = b"\x00\x00" + struct.pack("!H", len(name) + 5) + \
            struct.pack("!H", len(name) + 3) + b"\x00" + struct.pack("!H", len(name)) + name
        exts = ext_sni
        body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + \
            struct.pack("!H", len(exts)) + exts
        hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
        return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

    cases = [
        ("www.google.com", hello("www.google.com")),
        ("a.b.example.org", hello("a.b.example.org")),
    ]
    for want, pkt in cases:
        got = parse_tls_sni(pkt)
        assert got == want, "TLS SNI 解析失败: %r != %r" % (got, want)
    assert parse_tls_sni(b"GET / HTTP/1.1\r\n") is None
    assert parse_http_host(b"GET / HTTP/1.1\r\nHost: Example.COM\r\n\r\n", 80) == "example.com"
    assert parse_http_host(b"GET http://foo.bar/x HTTP/1.1\r\n\r\n", 80) == "foo.bar"
    assert parse_http_host(b"GET / HTTP/1.1\r\nHost: h.example:8080\r\n\r\n", 80) == "h.example"
    assert parse_http_host(b"\x16\x03\x01xx", 80) is None
    print("自测通过：TLS SNI / HTTP Host 解析正常")


if __name__ == "__main__":
    if "--test" in sys.argv:
        _self_test()
    else:
        try:
            serve()
        except KeyboardInterrupt:
            pass
