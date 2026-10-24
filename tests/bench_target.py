#!/usr/bin/env python3
"""基准测试用的目标服务器：收到请求后连续吐 N 字节，然后关闭。

    bench_target.py <监听地址> <端口> <每连接字节数>
"""
import socket
import sys
import threading

host, port, size = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
CHUNK = b"\0" * 65536

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, port))
srv.listen(256)


def handle(conn):
    try:
        conn.recv(4096)          # 吃掉请求头
        sent = 0
        while sent < size:
            n = min(len(CHUNK), size - sent)
            conn.sendall(CHUNK[:n])
            sent += n
    except OSError:
        pass
    finally:
        conn.close()


while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
