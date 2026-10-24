#!/usr/bin/env python3
"""基准测试用的上游：最小 HTTP CONNECT 代理，只做管道，不做任何解析。

    bench_upstream.py <端口>
"""
import socket
import sys
import threading

port = int(sys.argv[1])

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(256)


def pump(src, dst):
    try:
        while True:
            data = src.recv(262144)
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


def handle(conn):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                conn.close()
                return
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        line = head.split(b"\r\n", 1)[0].decode()
        if not line.startswith("CONNECT "):
            conn.close()
            return
        target = line.split()[1]
        host, p = target.rsplit(":", 1)
        up = socket.create_connection((host, int(p)), timeout=5)
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        if rest:
            up.sendall(rest)
        threading.Thread(target=pump, args=(conn, up), daemon=True).start()
        pump(up, conn)
    except OSError:
        pass
    finally:
        conn.close()


while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
