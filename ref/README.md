# ref/ —— 历史实现归档

这里保存 V8.0 之前的完整实现，只用于对照与回溯，**不建议直接部署**。

```
ref/
├── v6.1/   最初的 redsocks 版本
└── v7.1/   bash 守护进程 + Python 嗅探器
```

## v6.1 —— 最初的版本

| 文件 | 说明 |
|---|---|
| `v6.1/transparent-proxy-daemon.sh` | 202 行 bash：发现隧道端口 → 起 redsocks → 写 iptables 规则 |
| `v6.1/redsocks.conf` | redsocks 配置（上游指向隧道端口） |
| `v6.1/transparent-proxy.service` | systemd 单元 |

**做法**：把流量重定向到 redsocks，redsocks 用 `SO_ORIGINAL_DST` 拿到原始 IP，
再向隧道另一侧发 `CONNECT <IP>:443`。

**为什么被淘汰**：

- redsocks 只能拿到 IP，拿不到域名 → 本机 DNS 一旦被投毒，整条链必然失败
- 两个真实缺陷：先启动服务再建隧道不生效；断开隧道后上不了网
- 重启要 61 秒（systemd 停止事务里同步调用 `systemctl`，自己等自己）

## v7.1 —— 嗅探器版本

| 文件 | 说明 |
|---|---|
| `v7.1/transparent-proxy-daemon.sh` | 791 行 bash 守护进程：事件循环、iptables 规则、状态机 |
| `v7.1/transparent-sniffer.py` | 372 行 Python 嗅探代理：TLS SNI / HTTP Host 解析、上游转发 |
| `v7.1/transparent-proxy.service` | 对应的 systemd 单元 |
| `v7.1/install.sh` | 对应的安装脚本 |
| `v7.1/tests/` | 37 项 mock 场景测试 + 真机 e2e + netns 规则测试 |
| `v7.1/README.md` | 当时的文档全文 |

**进步**：从 ClientHello / Host 头里取域名，向上游发 `CONNECT <域名>:443`，
彻底绕开本机 DNS；改成事件驱动，修复了"先启动服务后建隧道不生效"和"断开后断网"。

**为什么又重写**：bash 里做并发转发不划算，且需要一个独立的 Python 进程；
V8.0 用 Go 单文件把状态机、规则管理、嗅探代理合并进同一个进程。

## 为什么保留这些代码

它们记录了关键结论的推导过程，删掉就只剩 git diff 里看不懂的补丁：

- 为什么不能用 redsocks（它只拿得到 IP）
- 为什么要嗅探 SNI / Host（域名必须在隧道另一侧解析）
- 事件驱动的两路信号是怎么定下来的（sshd 日志 + 端口表）
- 断线为什么必须先摘 `OUTPUT` 跳转再清链

## 如果确实要跑旧实现

```bash
sudo bash ref/v7.1/install.sh    # 或 ref/v6.1/ 里手动安装
```

更推荐用 git 整体回退（会同时回退服务单元与安装脚本）：

```bash
git checkout v7.1 && sudo bash install.sh
```

> 注意：v7.1 的嗅探器是独立 Python 进程，V8.0 是进程内实现；
> 两者都会占用 12345 端口，安装任一版本时会自动接管残留的另一个。
