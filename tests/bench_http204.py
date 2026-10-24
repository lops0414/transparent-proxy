#!/usr/bin/env python3
"""基准测试用的 204 服务器（给守护进程的自检用，返回合法 HTTP 响应）。

    bench_http204.py <地址> <端口>
"""
import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, port))
srv.listen(256)

while True:
    c, _ = srv.accept()
    try:
        c.recv(4096)
        c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
    except OSError:
        pass
    finally:
        c.close()
