# 树莓派 SSH 反向隧道 · 系统级透明代理

> **V8.0** · Go 单文件 · 静态二进制 · 无第三方依赖

树莓派上什么都不用配：在**你自己的电脑**上建一条 SSH 反向隧道，把本机代理端口
映射到树莓派，整台树莓派的出站流量就自动走进这条隧道，所有程序照常上网、
无需任何代理设置；这条 SSH 一断，网络立刻恢复直连，不留规则、不留进程。

```bash
# 在你自己电脑上执行（Windows / macOS / Linux 命令相同）
ssh -N -R <树莓派端口>:127.0.0.1:<本机代理端口> <用户>@<树莓派地址>
```

| 占位符 | 含义 | 举例 |
|---|---|---|
| `<树莓派端口>` | 隧道在树莓派上的落地端口，**随便填**，程序会自动发现 | `7890` |
| `<本机代理端口>` | 你电脑上代理软件监听的 HTTP / SOCKS5 端口 | `57777` |
| `<用户>@<树莓派地址>` | 你平时 `ssh` 登录树莓派用的账户和地址 | `pi@raspberrypi.local` |

命令里没有需要和本程序对齐的东西：端口不用改代码，也不要求是 7890，
只要别占用 22 和 12345 即可。

> 本程序只需要 **Linux + `iptables` + root**，不限于树莓派；文中"树莓派"泛指
> 运行本程序的那台 Linux 机器，端口、用户、地址都请替换成你自己的。

---

## 一、需求与实现

### ① 无感探测反代

**需求**：不要在树莓派上配置"隧道端口是多少、对端是 SOCKS5 还是 HTTP 代理"，
也不要规定必须先启动服务还是先建隧道。

**实现**：

- **双事件源，都不轮询**：
  - ① `journalctl -f -t sshd` 的登录/断连事件——阻塞式读取，空闲 **0 CPU**
  - ② 内核探针 `kprobe`：`r:inet_listen`（有人开始监听）、`r:inet_csk_listen_stop`
    （监听已关闭），经 `trace_pipe` 推送——同样是阻塞流，空闲 **0 CPU**
- **这就是 socket 版 inotify**：Linux 没有给监听端口装 inotify，但内核函数探针能把
  "端口出现/消失"主动推上来，不需要任何周期性枚举
- **端口表是硬事实**：事件到达后枚举一次监听表再下结论，避免"日志说连上了、
  端口其实早没了"；两个事件源谁先到都行，重复触发会被防抖合并
- **退化路径（只在内核事件拿不到时才启用）**：正常运行时，端口检测是 100% 事件驱动，
  一次枚举都没有。只有三种情况会退回"每 5 秒扫一次端口表"：
  ① 内核没编译 kprobe；② tracefs 不可写（容器、受限环境）；
  ③ 事件流中途断掉（读端报错，程序会发现并切回）。
  退回后功能完全一样，只是空闲 CPU 从 0 变成约 0.05%
- **走的是哪条路，日志会直说**：
  - `📡 端口事件源: kprobe inet_listen / inet_csk_listen_stop（无轮询，空闲 0 CPU）`
  - `⚠ 内核端口事件不可用（原因），退回 5s 周期扫描`
- **自动识别协议**：先按 HTTP 代理发 `CONNECT`，不通用再按 SOCKS5 握手，命中哪个用哪个
- **冷启动校准**：服务后启动也能立刻发现"隧道其实早就连好了"（启动即探测一次）
- **并发探测**：所有候选端口同时探测，总预算 4 秒，不串行等待
- **排除噪声**：`<1024`、22、12345，以及 53/139/445/631/3306/3389 不参与探测
- **零配置**：端口、协议、时机全部自动判定；`transparent-proxy probe` 可随时手动复核

### ② 全自动代理上网

**需求**：任何程序（包括不认 `HTTP_PROXY` 环境的）都自动走代理，用户与应用都无感知。

**实现**：

- **内核级劫持**：`iptables -t nat OUTPUT` 链把 TCP 重定向到本地嗅探代理，程序侧零改动
- **真透明**：程序以为自己直连成功，`SO_ORIGINAL_DST` 还原出它原本要去的地址
- **局域网不受影响**：`0/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、
  `224/4`、`240/4`、`127/8` 全部直连
- **不打断已有连接**：链首 `conntrack ESTABLISHED,RELATED → RETURN`，切换规则时正在传输的流不受影响
- **原子切换**：先把链建完整，**最后一步**才挂到 `OUTPUT`，断流窗口最小
- **上游故障即回滚**：激活前做端到端自检，失败立刻摘规则，绝不留下半死状态

### ③ 无感断开 + 清理

**需求**：隧道断开后必须立刻能上网，不能出现"断开后上不了网、必须重启服务"。

**实现**：

- **先摘跳转，再清链**：`-D OUTPUT` 执行的那一刻流量就已经回到直连，后面清理失败也不影响上网
- **三重兜底**：
  1. 端口消失 → 事件循环立即 `bringDown`
  2. 收到 `SIGTERM` → 进程自己清理后退出
  3. `systemd ExecStopPost` → 无论崩溃、`systemctl stop`、关机，都再清一次
- **启动自清**：每次启动先检查并清除上次异常退出留下的规则
- **幂等 cleanup**：`transparent-proxy cleanup` 可重复执行，随时手动恢复直连
- **清理彻底**：`OUTPUT` 跳转、自定义链、IPv6 阻断、本地监听进程，一个不留
- **重连自愈**：隧道重新上线会自动重新激活，**不需要重启服务**

### ④ 避免 DNS 问题

**需求**：不要靠修 DNS（DoT / `/etc/hosts` / 改 `resolv.conf`）来让代理可用。

**实现**：

- **不碰系统 DNS**：安装与运行都不修改 `resolv.conf`、不写 `/etc/hosts`、不开 DoT
- **向上游发域名**：从 TLS ClientHello 的 SNI 或 HTTP 的 `Host` 头取出域名，
  发给对端的是 `CONNECT www.google.com:443`
- **解析发生在对端**：域名在隧道另一侧解析，本机 DNS 被投毒也不影响 TLS/HTTP 站点
- **嗅探不到就兜底**：非 TLS/HTTP 协议取不到域名时退回原始 IP，行为等同传统透明代理
- **本机 DNS 只决定"连哪个 IP"**：连到任何可路由 IP 都会被 REDIRECT 截住，所以污染 IP 不影响成功率

实测对照（这台机器上 DNS 确实被投毒）：

| 场景 | 结果 |
|---|---|
| 真实 IP 直连 `www.google.com` | 200 |
| 投毒 IP（`174.132.167.252`）直连 | 000 / `Empty reply` |
| 投毒 IP + 嗅探器还原域名 | **200** |
| 投毒 IP 不还原域名、直接把 IP 递给上游 | 000（对端不会替我们嗅探） |

#### ⑤ CPU 使用率

**需求**：常驻进程要足够轻，不能为了代理把树莓派 CPU 吃掉。

**实现**：

- **没有轮询**：两个事件源都是阻塞读（`journalctl -f` 的管道、`trace_pipe` 的文件描述符），
  没有事件时进程完全休眠，一个时钟节拍都不花
- **事件才干活**：只有"监听出现/消失"或"SSH 登录/断连"到达时才枚举一次端口表（1.3 ms）
- **心跳自适应**：没有内核事件源时才需要 1 秒心跳；有事件源时心跳退化成 60 秒的自检定时器
- **没流量不自检**：一轮自检期间没有任何连接就直接跳过（连自检自己产生的连接也不计）
- **`splice(2)` 零拷贝**：`io.Copy` + `*net.TCPConn.ReadFrom`，数据不经过用户态
- **缓冲区池**：嗅探用的 16 KiB 缓冲 `sync.Pool` 复用，每条连接零额外分配
- **单 goroutine 状态机**：没有锁竞争、没有唤醒风暴；每条连接只有 2 个 goroutine
- **不用 `/proc` 扛热路径**：枚举走 `netlink sock_diag` 的二进制接口（`/proc/net/tcp`
  要把所有 socket 格式化成文本，这台机器上只有 40 条记录也要 1.7 ms）

实测（树莓派 aarch64，8 核，120 秒采样）：

| 场景 | CPU |
|---|---|
| 空闲，隧道在线 | **0 个时钟节拍**（< 0.01% 单核） |
| 空闲，隧道离线 | **0 个时钟节拍** |
| 有后台流量、恰好触发自检 | ≈ 0.02% 单核（一次真实的 TLS 往返） |
| 内核事件源不可用，退回扫表 | ≈ 0.05% 单核 |
| 转发 512 MiB | **< 10 ms**（不到一个时钟节拍） |
| 200 并发连接 | ≈ 与直连持平 |

> 上表是**当前这台机器**的实测：日志里是 `📡 端口事件源: kprobe ...`，走的是事件路径，
> 不存在任何后台轮询。只有日志出现 `⚠ ... 退回 5s 周期扫描` 时，才会是 0.05% 那一档。
>
> **为什么能做到 0**：内核没有"端口开始监听"的系统调用事件，但有内核函数。
> 挂 `kretprobe` 在 `inet_listen` / `inet_csk_listen_stop` 上，函数返回时事件已经
> 写进 trace buffer，我们用 `trace_pipe` 阻塞读——和 inotify 一样是"内核推、我们不查"。

### ⑥ 易于诊断

**需求**：出问题时能一眼看出"隧道识别到没有、规则在不在、域名解析成什么、卡在哪一步"。

**实现**：

- **五个命令**：`status` / `probe` / `watch` / `cleanup` / `version`
- **中文日志**：每个关键动作一行，带时间戳，包含触发源
- **域名对照日志**：`sniffer.log` 记录 `域名 → 本机 DNS 给的 IP`，一眼看出污染
- **状态文件**：`/run/transparent-proxy/state.json`（模式、端口、协议、PID、更新时间）
- **探测过程可见**：`🔍 正在探测候选端口: [7890 8080]` → `🎯 命中 ... 协议 ...`
- **失败原因明确**：`❌ 透明链路自检失败（... 未返回 2xx），立即回滚`

```bash
sudo transparent-proxy status      # 状态 + 最近解析 + iptables 规则 + 候选端口
sudo transparent-proxy probe       # 隧道端口能被识别吗？逐个探测
sudo transparent-proxy watch       # 内核端口事件还活着吗？（10 秒试听）
sudo journalctl -u transparent-proxy -n 50
sudo tail -20 /run/transparent-proxy/sniffer.log
```

---

## 二、功能清单

- 自动探测 SSH 反向隧道端口，支持 **HTTP CONNECT** 与 **SOCKS5** 两种上游
- TLS **SNI** 与 HTTP **Host** 嗅探，向上游发送**域名**而非 IP
- 内核级透明劫持，**应用零配置**
- 隧道上线自动激活、下线自动退出、重连自动恢复
- 激活前**端到端自检**，失败**自动回滚**
- 周期性**健康检查**，连续失败**原地修复**（重启代理 → 重装规则 → 自检）
- 断线**优先摘跳转**，保证"断开即恢复直连"
- `SIGTERM` 优雅清理 + `systemd ExecStopPost` 兜底
- **IPv6 兜底阻断**（filter 表），防止流量绕过代理直连
- **单实例**保护（flock），重复启动会直接报错退出
- **残留接管**：端口被旧进程占用时，按 `cmdline` 精确识别并接管，不误杀
- 嗅探日志自动轮转（超过 1 MiB 截断）
- 全部参数可用环境变量覆盖

## 三、技术特点

- **单文件**：`transparent-proxy.go`，纯标准库，`CGO_ENABLED=0` 静态编译，约 5 MB
- **结构性无死锁**：状态机单 goroutine，状态无锁；外部命令全部带超时；不调用 `systemctl`
- **零拷贝转发**：`splice(2)`，数据不进用户态
- **启动快、重启快**：冷启动即完成校准，`systemctl restart` 实测 **0.16–0.42 秒**
- **内存小**：常驻约 **10 MiB**
- **依赖少**：运行只需 `iptables`；端口表不依赖 `ss`，事件源不依赖 `rsyslog`
- **可回滚**：历史实现完整归档在 `ref/`，`git checkout v7.1` 可整体回退

---

## 四、快速开始

### 方式一：装 deb 包（推荐，机器上不用装 Go）

```bash
# 从 Releases 下载对应 Ubuntu 版本的 arm64 包
sudo apt install ./transparent-proxy_8.0.0-0ubuntu24.04_arm64.deb
```

装完自动 `enable` 并启动服务；卸载：

```bash
sudo apt remove transparent-proxy     # 移除程序与单元
sudo apt purge  transparent-proxy     # 额外清掉 /run/transparent-proxy
```

包是 **arm64**。支持 Ubuntu 20.04 / 22.04 / 24.04，版本由 GitHub Actions 按你选的
目标版本构建（仓库 → Actions → “构建 .deb（arm64）” → Run workflow，默认 24.04），
产物同时上传为 artifact 并发布到 Release。

### 方式二：源码安装

```bash
git clone https://github.com/sfqr0414/transparent-proxy.git
cd transparent-proxy
sudo bash install.sh              # 需要 Go 工具链；也可先 make build 再拷二进制
```

自己打包（不改系统，只产出文件）：

```bash
bash packaging/deb/build.sh                  # dist/transparent-proxy_8.0.0-0ubuntu24.04_arm64.deb
VERSION=8.0.1 UBUNTU=22.04 bash packaging/deb/build.sh
```

然后在你自己的电脑上建隧道（三个占位符的含义见开头的表格）：

```bash
ssh -N -R <树莓派端口>:127.0.0.1:<本机代理端口> <用户>@<树莓派地址>
```

例如：

```bash
ssh -N -R 7890:127.0.0.1:57777 pi@raspberrypi.local
```

验证：

```bash
sudo transparent-proxy status
sudo tail -f /run/transparent-proxy/sniffer.log
# [11:51:51] www.google.com:443      → 185.45.5.35:443
#            ↑ 递给上游的域名           ↑ 本机 DNS 给的（投毒也无所谓）
```

---

## 五、运行流程

```
        ┌──────────── 事件源（都阻塞，空闲 0 CPU）────────────┐
        │ journalctl -f -t sshd                               │  登录 / 断连
        │ kprobe inet_listen / inet_csk_listen_stop →trace_pipe│  端口出现 / 消失
        └───────────────┬─────────────────────────────────────┘
                        ▼
              单 goroutine 状态机
                        │
      ┌─────────────────┼──────────────────┐
      ▼                 ▼                  ▼
  并发探测端口      启停嗅探代理        安装/摘除规则
  (CONNECT/SOCKS5)  (进程内监听)       (带超时，失败回滚)
                        │
                        ▼
   客户端 ──REDIRECT──▶ 12345 ──嗅探 SNI/Host──▶ CONNECT 域名:443
                                                    │
                                              SSH 反向隧道
                                                    ▼
                                            对端解析 + 连接
```

---

## 六、参数

全部通过环境变量覆盖（systemd 用 `Environment=`）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `PROXY_HOST` | `127.0.0.1` | 嗅探代理监听地址 |
| `PROXY_PORT` | `12345` | 嗅探代理监听端口，也是 REDIRECT 目标 |
| `TUNNEL_IP` | `127.0.0.1` | 反向隧道落地地址 |
| `STATE_DIR` | `/run/transparent-proxy` | 状态文件、日志 |
| `TEST_URL` | `http://cp.cloudflare.com/generate_204` | 探测上游用 |
| `VERIFY_URL` | `https://cp.cloudflare.com/generate_204` | 端到端自检用 |
| `TICK` | `1s` | 事件循环心跳；有内核事件源时只用于自检计时 |
| `PORT_EVENTS` | `1` | 用 kprobe + trace_pipe 作为端口事件源（0 时退回周期扫表） |
| `SCAN_EVERY` | `5s` | 兜底扫表间隔，仅在内核事件源不可用时生效 |
| `PROBE_WAIT` | `4s` | 单轮探测总预算 |
| `PROBE_CONNECT_TIMEOUT` | `1s` | 单端口探测超时 |
| `HEALTH_EVERY` | `60` | 每 N 个 tick 做一次链路自检 |
| `HEALTH_FAIL_LIMIT` | `2` | 连续失败几次触发原地修复 |
| `MIN_RECONCILE_GAP` | `2s` | 两次状态迁移最小间隔（防抖） |
| `RETRY_DELAY` | `5s` | 修复失败后的重试间隔 |
| `SSH_PORTS` | `22` | 永不代理的端口 |
| `EXTRA_EXCLUDE_PORTS` | `53 139 445 631 3306 3389` | 额外排除 |
| `BLOCK_IPV6` | `1` | 阻断直连 IPv6（隧道只走 IPv4） |
| `EXEMPT_UIDS` | 空 | 这些 UID 的进程不走代理 |
| `SNIFF_TIMEOUT` | `800ms` | 等客户端首包的时长；超时按 IP 兜底 |
| `SNIFF_LOG` | `1` | 是否记录域名解析日志 |
| `SNIFF_LOG_LIMIT` | `1048576` | 日志超过该大小自动截断 |

---

## 七、性能实测

树莓派 aarch64 / 8 核，独立 netns，上游与目标都是 Python 程序（最不利情况）：

| 项目 | 直连 | 经代理 | 差异 |
|---|---|---|---|
| 单流吞吐 | 2598 MiB/s | **2205 MiB/s** | −15% |
| 200 并发 × 32 KiB | 0.095 s | **0.089 s** | −6% |
| 200 次短连接 | 0.110 s | **0.134 s** | +0.12 ms/次 |
| 常驻内存 | — | **约 10 MiB** | — |
| 空闲 CPU | — | **0 个时钟节拍**（事件驱动，无轮询） | — |
| 转发 512 MiB 的 CPU | — | **< 10 ms** | — |

那 15% 吞吐差主要来自"多了一跳 Python 上游"，不是本程序的拷贝开销。
复现：`sudo bash tests/bench.sh`。

---

## 八、测试

```bash
sudo bash tests/real-e2e.sh   # 23 项真机端到端（真 iptables + 真上游 + 真外网）
sudo bash tests/bench.sh      # 性能基准（独立 netns）
```

真机 e2e 里最关键的三条：

1. `curl` 不带任何 `--proxy` 参数能通 → 证明是**透明**的
2. `--resolve www.google.com:443:203.0.113.7` 时上游收到 `CONNECT www.google.com:443`
   而不是那个假 IP → 证明**域名还原**生效
3. 杀掉上游后规则被摘除、`curl` 直连恢复 204 → 证明**断线不断网**

---

## 九、边界与限制

- **只处理 TCP**。UDP（含 QUIC/HTTP3）不劫持；需要的话可自行加
  `-p udp --dport 443 -j REJECT`，代价是部分站点降级到 TCP。
- **只有 TLS/HTTP 能还原域名**。其他协议退回原始 IP，此时行为等同传统透明代理
  （本机 DNS 正确时照样能用）。
- **不做 DNS 劫持、不做 DNS 加密**。本程序绕开 DNS，而不是修它。
- **隧道仅监听回环**。`ssh -R` 不要加 `-g`，否则会把代理暴露到局域网。
- **需要 root**：iptables 与底层 socket 选项都需要 `CAP_NET_ADMIN`。

---

## 十、目录结构与归档

```
transparent-proxy.go          实现（单文件，1600+ 行）
transparent-proxy.service     systemd 单元
install.sh                    编译安装（幂等）
packaging/deb/build.sh        deb 打包脚本（arm64 / 指定 Ubuntu 版本）
.github/workflows/deb.yml    GitHub Actions：手动选 Ubuntu 版本构建并发布
Makefile                      build / e2e / install
tests/real-e2e.sh             真机端到端验收
tests/bench*.py, bench.sh     性能基准
ref/v6.1/                     最初的 redsocks 版本（202 行 bash）
ref/v7.1/                     嗅探器版本（791 行 bash + 372 行 Python）
```

`ref/` 里保存前两代完整实现（v6.1 的 redsocks 版、v7.1 的 bash+Python 版），
只用于对照与回溯，不建议部署；详见 [ref/README.md](ref/README.md)。

---

## 十一、版本历史

| 版本 | 说明 |
|---|---|
| **V8.0** | Go 单文件重写：单 goroutine 状态机、`splice` 零拷贝、`/proc` 端口表、进程内代理、不依赖 systemd 管理进程 |
| V7.1 | bash + Python 嗅探器：域名交给上游解析，解决 DNS 污染导致的 TLS 失败 |
| V7.0 | 事件驱动重构：修复"先启动服务后建隧道不生效"与"断开后断网" |
| V6.1 | 原始版本（redsocks 转发），归档在 `ref/v6.1/` |
