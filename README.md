# 树莓派 SSH 反向隧道系统级透明代理 · 部署与排障手册

> 版本：**V7.0**（在 V6.1「终极版」基础上，修复了两个会导致"探测不到隧道"和"断线后彻底断网"的致命缺陷）
>
> 本目录已按文件拆分，可直接复制留存并随时部署。

---

## 一、文件清单

| 文件 | 用途 | 安装位置 |
| --- | --- | --- |
| `transparent-proxy-daemon.sh` | 主守护进程（探测 + 配置 + 规则 + 事件循环） | `/usr/local/bin/transparent-proxy-daemon.sh` |
| `transparent-proxy.service` | systemd 服务单元 | `/etc/systemd/system/transparent-proxy.service` |
| `resolved.conf.d/99-transparent-proxy-dns.conf` | 防 DNS 污染（DoT） | `/etc/systemd/resolved.conf.d/` |
| `install.sh` | 一键安装（幂等） | — |
| `README.md` | 本手册 | `/usr/local/share/doc/transparent-proxy/README.md` |
| `tests/` | 自动化验证（见第八节） | — |

**快速部署：**

```bash
sudo bash install.sh                 # 装文件 + DNS 加固 + 启动服务
sudo bash install.sh --no-dns        # 不动 DNS
sudo bash install.sh --no-start      # 只装文件，稍后手动启动
```

---

## 二、它在做什么

```
  Windows 上的代理软件 (Clash/v2rayN, 监听 57777, 开"允许局域网")
        ↑
        │ ssh -N -R 7890:127.0.0.1:57777 pi@<树莓派>
        │   （把 Windows 的 57777 反向映射成树莓派上的 127.0.0.1:7890）
        ↓
  树莓派 127.0.0.1:7890   ←── 本守护进程自动发现这个"新出现的监听端口"
        ↓
  redsocks (127.0.0.1:12345)  ←── 由本进程生成 /etc/redsocks.conf 并按需启动/停止
        ↑
  iptables -t nat OUTPUT → REDSOCKS 链 → REDIRECT 12345
        ↑
  树莓派上**所有**新建 TCP 连接（含 apt / curl / 任何服务），无需逐个配代理
```

`iptables` 的 nat 表只处理**新建**连接，已建立的连接由 conntrack 记住，所以
开关代理时既有的 SSH 会话、正在传输的数据都不会被切断。

---

## 三、V6.1 的两个致命缺陷：根因与真实证据

### 缺陷① 先启动服务、后建立反向隧道 → 毫无反应

| # | 真因 | 证据 |
| --- | --- | --- |
| A | `detect_ssh_service()` 用 `grep -iE 'ssh'` 匹配 `systemctl list-units` 的**整行输出**，把本服务自己的描述 `...via SSH Reverse Tunnel` 当成了 SSH 服务 | 已部署机器的真实日志：`🔍 监听 SSH 服务: [transparent-proxy]` —— 它一直在 `journalctl -f -u transparent-proxy` 监听自己 |
| B | V6.1 依赖的正则 `remote forward success` 是 **SSH 客户端 `-v` 的 debug 文本**，服务端 sshd 在默认 `LogLevel=INFO` 下**永远不会**写这一行 | 见下表，现网 journal 全文检索无此串 |
| C | Ubuntu/Debian 24.04 默认启用 `ssh.socket` 套接字激活，平时 `ssh.service` 是 `inactive`，`systemctl is-active ssh` 返回非 0，直接掉进 A 的错误分支 | `systemctl is-active ssh` → `inactive`；`ssh.socket` → `active (listening)` |

### 真实日志文本对照表（答案：事件到底长什么样）

以下全部来自本机 `journalctl -o cat -t sshd` 实测：

| 场景 | sshd 实际输出（逐字） | V6.1 能否匹配 |
| --- | --- | --- |
| 公钥登录成功 | `Accepted publickey for pi from 192.168.3.52 port 62004 ssh2: ED25519 SHA256:xxx` | ✅ |
| 密码登录成功 | `Accepted password for pi from 192.168.3.52 port 62004 ssh2` | ✅ |
| 会话打开（`-N` 也会打） | `pam_unix(sshd:session): session opened for user pi(uid=1000) by pi(uid=0)` | ✅ |
| 对端断开 | `Received disconnect from 192.168.3.52 port 62004:11: disconnected by user` | ✅ |
| 对端断开（另一句） | `Disconnected from user pi 192.168.3.52 port 62004` | ✅ |
| 会话关闭 | `pam_unix(sshd:session): session closed for user pi` | ✅ |
| 连接被复位 | `Connection reset by authenticating user pi 192.168.3.52 port 61376 [preauth]` | ✅ |
| sshd 重启 | `Server listening on 0.0.0.0 port 22.` | — |
| 反向隧道建立成功 | **`remote forward success ...`** | ❌ **只存在于客户端 debug，服务端不产生** |

**结论：事件文本只能靠"宽松正则 + 多重事件源"，绝不能依赖单一字符串。**

### 缺陷② 断开反向隧道后彻底上不了网

| # | 真因 |
| --- | --- |
| A | 断开事件根本没被触发（见缺陷①）→ `cleanup_iptables` 不执行 → 规则继续把流量劫持到 12345，而 redsocks 背后是一个已经死掉的 7890 → 全站超时 |
| B | 豁免对象搞错了：V6.1 用 `id -u redsocks`（=123）做 owner 豁免，但打包的 `redsocks.service` 里 `User=` **为空**，即以 **root** 运行 → 豁免规则形同虚设 |
| C | 没有任何兜底：隧道被静默掐断（断电、断 WiFi，日志一条都没有）时，永远不会有人来拆规则 |

---

## 四、V7.0 的事件模型（三个事件源 + 状态机）

```
  ┌────────────────────────────────────────────────────────────┐
  │ ① journalctl -f -o cat -t sshd   登录/断开类事件（宽松正则） │
  │ ② 内核 socket 表边缘检测          1s 拍频，只对"新增监听端口"动作│
  │ ③ 健康看门狗                      端口消失 / redsocks 退出 / 204│
  └────────────────────────────────────────────────────────────┘
                                 ↓
      reconcile()  实时探测真实状态（不是照抄事件），再决定切换
                                 ↓
        成功：写配置 → 重起 redsocks → 装规则 → **端到端 204 自检**
        失败：一律 fail-open —— 拆规则 + 停 redsocks → 回到直连
```

关键设计：

1. **不依赖日志文本正确性**。反向隧道建立的必然结果是"多出一个监听端口"，这个事实来自内核，`LogLevel` 调成什么都不影响。日志只是让它更快触发。
2. **日志事件源按 syslog 标识符过滤**（`-t sshd`），与 unit 名、套接字激活、sshd 重启全部解耦；本机没日志历史时自动退回 `-u ssh -u sshd -u 'ssh@*'`。
3. **fail-open 优先于一切**：探测不到、配置非法、redsocks 起不来、204 自检失败，全部立即拆规则回到直连，绝不把全网长期掐死。
4. **拆规则顺序是反的**：先摘 `OUTPUT` 跳转（**这一刻流量立刻回直连**），再清空并删除自定义链。
5. **conntrack 豁免**：`-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN` 放在链首，切换期间已有连接不断。
6. **原地修复**：隧道端口还在、只是 redsocks 挂了时，直接重写配置→重启→重装规则→自检，不会白白把网络切回直连一次。
7. **三层兜底**：进程 `trap EXIT/INT/TERM/HUP` + systemd `ExecStopPost=... cleanup` + 启动时自清残留。

### 一个必须知道的坑

**不要用 `curl --proxy http://127.0.0.1:12345` 去"测试" redsocks。**
redsocks 是透明重定向器，它不解析 HTTP 代理请求，而是用 `SO_ORIGINAL_DST` 取原始目标；
直连 12345 时"原始目标"就是 12345 自己 → redsocks 连自己 → 连接数打满（实测撞满 128 conn）。
本脚本的自检是**不带任何 `--proxy` 参数**发起请求，让流量真正被 iptables 劫持走一遍完整链路。

---

## 五、手动部署（不用 install.sh）

### 1. 装依赖

```bash
sudo apt update
sudo apt install -y redsocks iptables curl
```

### 2. 装脚本

```bash
sudo install -m 0755 transparent-proxy-daemon.sh /usr/local/bin/transparent-proxy-daemon.sh
sudo install -m 0644 transparent-proxy.service /etc/systemd/system/transparent-proxy.service
```

### 3. DNS 加固（可选，防污染）

> ⚠️ **启用前先测 853 端口连通性**（DoT 走 TCP/853，部分网络会阻断）：
> ```bash
> timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/853 && echo "853 通"'
> ```
> 若不通，把本文件里的 `DNSOverTLS=yes` 改成 `DNSOverTLS=opportunistic`
> （能用则加密，不能用则退回明文，绝不会因此断网），或直接用 `install.sh --no-dns` 跳过。

```bash
sudo install -d -m 0755 /etc/systemd/resolved.conf.d
sudo install -m 0644 resolved.conf.d/99-transparent-proxy-dns.conf /etc/systemd/resolved.conf.d/
sudo systemctl restart systemd-resolved
```

### 4. 启动

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now redsocks.service
sudo systemctl enable --now transparent-proxy.service
```

### 5. Windows 端开隧道（务必带 `-N -R`）

```powershell
ssh -N -R 7890:127.0.0.1:57777 pi@<树莓派IP>
```

- `-N` 不执行远程命令，只做转发
- `-R 7890:127.0.0.1:57777` 把 Windows 的 57777 映射成树莓派的 127.0.0.1:7890
- 代理软件必须开 **"允许局域网连接" / Allow LAN**
- 想开机自动连，用 Windows 的「任务计划程序」开机登录时静默执行（`ssh -N -R ...`）

---

## 六、验证

```bash
# 1) 实时日志
sudo journalctl -u transparent-proxy -f
# 期待看到（顺序可能略有不同）：
#   🔍 正在探测候选端口: 7890 ... （触发源: 冷启动 / 新增监听端口 [7890] / SSH 事件）
#   🎯 命中可用代理: 端口 [7890], 协议 [socks5]
#   👤 redsocks 运行身份 UID: [0]
#   🚀 系统级透明代理已激活（127.0.0.1:7890 / socks5）

# 2) 断开反向隧道，期待看到规则立刻消失、网络恢复
#   🧹 已摘除透明代理规则，直连网络已恢复
#   🔌 透明代理已关闭（隧道端口 [7890] 已消失），当前为直连

# 3) 查看当前状态（不带任何 --proxy 的 curl 仍能通 = 真透明）
curl https://ip.sb
sudo iptables -t nat -S REDSOCKS        # 规则在
sudo iptables -t nat -S | grep REDSOCKS
cat /etc/redsocks.conf                  # port = 7890 / type = socks5

# 4) 守护进程自带的诊断子命令
sudo transparent-proxy-daemon.sh status
sudo transparent-proxy-daemon.sh probe      # 列出候选端口并逐个探测
sudo transparent-proxy-daemon.sh cleanup    # 紧急恢复网络
```

---

## 七、排障手册

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 日志只出现 `冷启动` 后再无反应 | 隧道没真正起来 | `ss -tln \| grep 7890` 确认；确认 Windows 端命令带了 `-R` 且代理软件开了 Allow LAN |
| 出现 `🔴 命中` 但立刻 `链路自检失败` | 上游代理类型不对或不可用 | 看它判定的 `协议 [xxx]` 是否正确；直接用 `curl --proxy socks5h://127.0.0.1:7890 https://cp.cloudflare.com/generate_204` 验上游 |
| `redsocks 配置语法校验失败` | 生成的配置被判非法（罕见） | 手动 `sudo redsocks -t -c /etc/redsocks.conf` 看报错；脚本此时保持直连，不会断网 |
| 日志出现 `🔴 未检测到可用代理，保持直连` | 无候选端口或都不是代理 | `sudo transparent-proxy-daemon.sh probe` 看哪些端口被探测了 |
| 一直提示探测 `19387/3306/631` 等本机服务 | 正常，探测失败会自动跳过 | 不想被探测可设 `EXTRA_EXCLUDE_PORTS` 环境变量 |
| 上不了网 | 规则残留 | `sudo /usr/local/bin/transparent-proxy-daemon.sh cleanup`，`journalctl -u transparent-proxy -n 50` 看退出原因 |
| 需要临时排除某端口 | 环境变量可覆盖 | `Environment=SSH_PORTS=22 EXTRA_EXCLUDE_PORTS="53 631 3306"` 写进 service 的 `[Service]` 段 |

**紧急恢复网络（一条命令，幂等）：**

```bash
sudo /usr/local/bin/transparent-proxy-daemon.sh cleanup
```

---

## 八、自动化验证

```bash
bash tests/run-tests.sh            # 37 项断言 / 8 个场景（T1–T7、T9），秒级、不碰真实网络
sudo bash tests/real-iptables-netns.sh   # 在隔离 netns 内用真实 iptables 验证规则安装/摘除语义
sudo bash tests/real-e2e.sh        # 真机端到端：真 redsocks + 真 iptables + 真 SOCKS5 + 真公网
```

`real-e2e.sh` 完整覆盖你提的两个问题：

1. **先启动服务、后建隧道** → 隧道上线后自动探测并激活，不带 `--proxy` 的 curl 也能走代理，SOCKS 侧有真实 `CONNECT` 记录；
2. **断开反向隧道** → 规则自动摘除、nat 表干净、redsocks 停止、直连 curl 恢复 204；
3. 额外验证：**隧道重连**（无需重启服务）与 **SIGTERM 优雅退出**不残留规则。

运行 `real-e2e.sh` 时会短暂改动本机 iptables（约 20 秒），脚本内置了
「后台看门狗 150s 强制拆规则 + 退出 trap + 配置备份还原」三重保险。

---

## 九、可调参数

全部可通过环境变量覆盖（写进 service 的 `[Service]` 段，或手动 `sudo FOO=bar bash script`）：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `REDSOCKS_PORT` | `12345` | redsocks 本地端口（也是 REDIRECT 目标） |
| `REDSOCKS_CONF` | `/etc/redsocks.conf` | 配置路径 |
| `TEST_URL` | `http://cp.cloudflare.com/generate_204` | 探测上游代理用 |
| `VERIFY_URL` | `https://cp.cloudflare.com/generate_204` | 端到端 204 自检用 |
| `TICK` | `1` | 事件循环节拍（秒） |
| `HEALTH_EVERY` | `20` | 每 N 拍做一次端到端自检 |
| `HEALTH_FAIL_LIMIT` | `2` | 连续 N 次自检失败才动手 |
| `MIN_RECONCILE_GAP` | `2` | 同一状态的最小重入间隔（秒），防抖 |
| `SSH_PORTS` | `22` | 不作为隧道候选的端口 |
| `EXTRA_EXCLUDE_PORTS` | `53 139 445 631 3306 3389` | 同上 |
| `STATE_DIR` | `/run/transparent-proxy` | 状态与锁文件目录 |

**说明**：候选端口一律跳过 `< 1024` 的端口，所以反向隧道请使用 **1024 以上的端口**（7890 / 1080 / 8080 都可以）。
