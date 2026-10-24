#!/usr/bin/env python3
"""测试替身：嗅探代理。

只做两件事：
  1. 把收到的启动参数记录到 $MOCK_STATE/sniffer.cmd（供断言上游端口是否正确）
  2. 把监听端口写进 $MOCK_STATE/sniffer.port，让 mock 的 ss 能"看到"它在监听
收到 SIGTERM 时撤销端口文件，模拟进程退出。
"""
import os
import signal
import sys
import time

state = os.environ["MOCK_STATE"]
port = os.environ.get("SNIFF_PORT", "12345")
PORT_FILE = os.path.join(state, "sniffer.port")

with open(os.path.join(state, "sniffer.cmd"), "w") as f:
    f.write("SNIFF_PORT=%s UPSTREAM_HOST=%s UPSTREAM_PORT=%s UPSTREAM_TYPE=%s\n" % (
        port,
        os.environ.get("UPSTREAM_HOST", ""),
        os.environ.get("UPSTREAM_PORT", ""),
        os.environ.get("UPSTREAM_TYPE", ""),
    ))
with open(PORT_FILE, "w") as f:
    f.write(port + "\n")


def stop(*_):
    try:
        os.unlink(PORT_FILE)
    except OSError:
        pass
    sys.exit(0)


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)

while True:
    time.sleep(0.2)
