#!/usr/bin/env python3
"""最小可用的 SOCKS5（CONNECT）服务器，仅用于自动化测试。

用法: socks5_server.py <port> <logfile>
每次建立 CONNECT 都往 logfile 追加一行 "CONNECT <host>:<port>"，
测试用它来证明"流量确实走了隧道"，而不是直连碰巧成功。
"""
import os
import socket
import struct
import sys
import threading


def relay(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass


def log_target(path, text):
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(text + "\n")


def handle(conn, logfile):
    try:
        conn.settimeout(15)
        head = conn.recv(2)
        if len(head) != 2 or head[0] != 5:
            conn.close()
            return
        nmethods = head[1]
        conn.recv(nmethods)
        conn.sendall(b"\x05\x00")

        req = conn.recv(4)
        if len(req) != 4 or req[0] != 5 or req[1] != 1:
            conn.close()
            return
        atyp = req[3]
        if atyp == 1:
            host = socket.inet_ntoa(conn.recv(4))
        elif atyp == 3:
            n = conn.recv(1)[0]
            host = conn.recv(n).decode("utf-8", "replace")
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, conn.recv(16))
        else:
            conn.close()
            return
        port = struct.unpack("!H", conn.recv(2))[0]

        log_target(logfile, f"CONNECT {host}:{port}")

        # 强制 IPv4：被测环境会阻断直连 IPv6，测试服务器不能自己踩上去
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream.settimeout(10)
        upstream.connect(infos[0][4])
        conn.sendall(b"\x05\x00\x00\x01" + b"\x00\x00\x00\x00" + b"\x00\x00")
        conn.settimeout(None)
        upstream.settimeout(None)
        threading.Thread(target=relay, args=(conn, upstream), daemon=True).start()
        relay(upstream, conn)
    except OSError:
        try:
            conn.close()
        except OSError:
            pass


def main():
    port = int(sys.argv[1])
    logfile = sys.argv[2]
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    open(logfile, "a", encoding="utf-8").close()
    print(f"listening on 127.0.0.1:{port}", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn, logfile), daemon=True).start()


if __name__ == "__main__":
    main()
