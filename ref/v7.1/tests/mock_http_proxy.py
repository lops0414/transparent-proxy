#!/usr/bin/env python3
"""极简 HTTP CONNECT 上游代理，只用于测试：把收到的 CONNECT 目标写进日志文件。

用法: mock_http_proxy.py <端口> <日志文件>
"""
import socket
import sys
import threading

PORT = int(sys.argv[1])
LOG = sys.argv[2]


def handle(conn):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = conn.recv(1024)
            if not chunk:
                return
            buf += chunk
        first = buf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        with open(LOG, "a") as f:
            f.write(first + "\n")
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        # 保持连接直到对端关闭（curl 会在 TLS 握手阶段自行放弃）
        while conn.recv(4096):
            pass
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT))
    srv.listen(64)
    open(LOG, "a").close()
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
