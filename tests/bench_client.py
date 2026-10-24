#!/usr/bin/env python3
"""基准测试客户端：并发建连、读固定字节数，输出吞吐与错误数。

    bench_client.py <地址> <端口> <每连接字节> <连接数> <并发度>

输出一行：
    CONNS=... BYTES=... SECONDS=... MBPS=... ERRORS=...
"""
import socket
import sys
import threading
import time

host, port = sys.argv[1], int(sys.argv[2])
per_conn, conns, parallel = int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])

errors = 0
done = 0
lock = threading.Lock()
start = time.monotonic()


def worker(n):
    global errors, done
    for _ in range(n):
        try:
            s = socket.create_connection((host, port), timeout=15)
            s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            got = 0
            while got < per_conn:
                d = s.recv(min(262144, per_conn - got))
                if not d:
                    break
                got += len(d)
            s.close()
            if got != per_conn:
                with lock:
                    errors += 1
        except OSError:
            with lock:
                errors += 1
        finally:
            with lock:
                done += 1


batch = max(1, conns // parallel)
threads = [threading.Thread(target=worker, args=(batch,)) for _ in range(parallel)]
for t in threads:
    t.start()
for t in threads:
    t.join()

elapsed = time.monotonic() - start
total = per_conn * batch * parallel
mbps = (total / (1024 * 1024)) / elapsed if elapsed > 0 else 0
print(f"CONNS={batch * parallel} BYTES={total} SECONDS={elapsed:.3f} MBPS={mbps:.1f} ERRORS={errors}")
