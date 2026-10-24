//go:build linux

// transparent-proxy —— SSH 反向隧道 → 系统级透明代理（单文件实现）
//
// # 它解决什么问题
//
// 本机 DNS 可能被投毒（实测 google 被解析成 Facebook/Twitter 的 IP）。
// 传统 redsocks 用 SO_ORIGINAL_DST 只能拿到 IP，向上游发的是 CONNECT <IP>:443，
// 反代再强也只能把包送到那个假地址。本程序从客户端首包里的 TLS SNI / HTTP Host
// 取出真实域名，向上游发 CONNECT <域名>:443，由反代那一侧解析 —— 本机 DNS 是否
// 干净都不影响，也不需要写死任何 IP。
//
// # 为什么不会死锁
//
//  1. 状态机是**单 goroutine**跑的：所有状态迁移只在 eventLoop 里发生，
//     没有任何 mutex 保护状态，也就不存在锁顺序问题。
//  2. 外部命令（iptables）全部走 exec.CommandContext + 超时，
//     永远不可能像 V7.0 那样卡在 systemd 停止事务里（实测 61s 被 SIGKILL）。
//  3. 代理本身不依赖任何外部服务：进程内监听，stop 即 Close listener，
//     连接 goroutine 各自独立，互不等待。
//  4. 只有两处原子变量（running / runtime 指针）用于跨 goroutine 传递，
//     都是无锁读。
//
// # 为什么快
//
//  1. 监听端口表直接读 /proc/net/tcp{,6}，不 fork ss。
//  2. 数据转发用 io.Copy + *net.TCPConn.ReadFrom，Linux 上走 splice(2)，零拷贝。
//  3. 嗅探缓冲区用 sync.Pool，每连接零额外分配。
//  4. 并发探测候选端口，不串行等待。
//
// # 用法
//
//	transparent-proxy            前台运行（systemd 用这个）
//	transparent-proxy cleanup    紧急恢复网络（摘除全部规则）
//	transparent-proxy status     查看状态与最近解析记录
//	transparent-proxy probe      手动诊断：列出候选端口并逐个探测
//	transparent-proxy version    版本号
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const appVersion = "V8.0"

// ============================================================================
// 配置
// ============================================================================

type config struct {
	ProxyHost string // 嗅探代理监听地址
	ProxyPort int    // 嗅探代理监听端口（iptables REDIRECT 的目标）
	TunnelIP  string // 反向隧道在树莓派上的落地地址

	StateDir string

	TestURL   string // 探测上游用（http，才会发 CONNECT）
	VerifyURL string // 端到端自检用（https）

	Tick        time.Duration
	ProbeWait   time.Duration // 单轮探测的总预算
	ProbeConnTO time.Duration
	ProbeGap    time.Duration

	ScanEvery       time.Duration // 端口表兜底扫描的最小间隔（事件到来时立即扫）
	PortEvents      bool          // 启用内核 kprobe 端口事件（成功后不再周期扫描）
	HealthEvery     int
	HealthFailLimit int

	MinReconcileGap time.Duration
	RetryDelay      time.Duration

	SSHPorts     map[int]bool
	ExcludePorts map[int]bool

	BlockIPv6     bool
	ExemptUIDs    []int
	SniffTimeout  time.Duration
	SniffLog      bool
	SniffLogLimit int64

	Verbose bool
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

func envDur(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return time.Duration(f * float64(time.Second))
		}
	}
	return def
}

func parsePorts(list string) map[int]bool {
	m := map[int]bool{}
	for _, f := range strings.Fields(list) {
		if n, err := strconv.Atoi(f); err == nil {
			m[n] = true
		}
	}
	return m
}

func loadConfig() *config {
	c := &config{
		ProxyHost: envStr("PROXY_HOST", "127.0.0.1"),
		ProxyPort: envInt("PROXY_PORT", 12345),
		TunnelIP:  envStr("TUNNEL_IP", "127.0.0.1"),
		StateDir:  envStr("STATE_DIR", "/run/transparent-proxy"),

		TestURL:   envStr("TEST_URL", "http://cp.cloudflare.com/generate_204"),
		VerifyURL: envStr("VERIFY_URL", "https://cp.cloudflare.com/generate_204"),

		Tick:        envDur("TICK", time.Second),
		ProbeWait:   envDur("PROBE_WAIT", 4*time.Second),
		ProbeConnTO: envDur("PROBE_CONNECT_TIMEOUT", time.Second),
		ProbeGap:    envDur("PROBE_GAP", 200*time.Millisecond),

		ScanEvery:       envDur("SCAN_EVERY", 5*time.Second),
		PortEvents:      envBool("PORT_EVENTS", true),
		HealthEvery:     envInt("HEALTH_EVERY", 60),
		HealthFailLimit: envInt("HEALTH_FAIL_LIMIT", 2),
		MinReconcileGap: envDur("MIN_RECONCILE_GAP", 2*time.Second),
		RetryDelay:      envDur("RETRY_DELAY", 5*time.Second),

		SSHPorts:     parsePorts(envStr("SSH_PORTS", "22")),
		ExcludePorts: parsePorts(envStr("EXTRA_EXCLUDE_PORTS", "53 139 445 631 3306 3389")),

		BlockIPv6:     envBool("BLOCK_IPV6", true),
		SniffTimeout:  envDur("SNIFF_TIMEOUT", 800*time.Millisecond),
		SniffLog:      envBool("SNIFF_LOG", true),
		SniffLogLimit: int64(envInt("SNIFF_LOG_LIMIT", 1<<20)),
		Verbose:       envBool("TPD_VERBOSE", false),
	}
	for _, f := range strings.Fields(os.Getenv("EXEMPT_UIDS")) {
		if n, err := strconv.Atoi(f); err == nil {
			c.ExemptUIDs = append(c.ExemptUIDs, n)
		}
	}
	return c
}

func envStr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// ============================================================================
// 日志
// ============================================================================

type logger struct {
	mu sync.Mutex
	w  io.Writer
}

func newLogger() *logger { return &logger{w: os.Stdout} }

func (l *logger) printf(format string, a ...any) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	line := fmt.Sprintf("[%s] %s\n", ts, fmt.Sprintf(format, a...))
	l.mu.Lock()
	_, _ = io.WriteString(l.w, line)
	l.mu.Unlock()
}

// ============================================================================
// 外部命令：一律带超时，绝不无限等待
// ============================================================================

func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.String(), fmt.Errorf("%s 超时（8s）", name)
	}
	return out.String(), err
}

// ============================================================================
// /proc 监听端口表（不 fork，零依赖）
// ============================================================================

// parseProcNet 从 /proc/net/tcp{,6} 的内容里挑出 LISTEN 状态的本地端口。
//
// 这里手写扫描而不用 strings.Fields：后者每行要分配十个字符串，树莓派上实测
// 单次调用 2.17 ms；而这张表每秒要被看一次，等于白白烧掉 0.2% 的 CPU。
// 改成纯字节扫描后零分配，单次 < 50 µs。
//
// 每行的列：sl(0) local_address(1) rem_address(2) st(3) ...
func parseProcNet(data []byte, out map[int]bool) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		data = data[i+1:] // 跳过表头
	}
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}

		var local, st []byte
		field := 0
		for i := 0; i < len(line) && field < 4; {
			for i < len(line) && line[i] == ' ' {
				i++
			}
			start := i
			for i < len(line) && line[i] != ' ' {
				i++
			}
			if start == i {
				break
			}
			switch field {
			case 1:
				local = line[start:i]
			case 3:
				st = line[start:i]
			}
			field++
		}

		// 0A = TCP_LISTEN
		if len(st) != 2 || st[0] != '0' || st[1] != 'A' || len(local) < 2 {
			continue
		}
		colon := bytes.LastIndexByte(local, ':')
		if colon < 0 || colon == len(local)-1 {
			continue
		}
		port, ok := 0, true
		for _, c := range local[colon+1:] {
			port <<= 4
			switch {
			case c >= '0' && c <= '9':
				port |= int(c - '0')
			case c >= 'A' && c <= 'F':
				port |= int(c-'A') + 10
			case c >= 'a' && c <= 'f':
				port |= int(c-'a') + 10
			default:
				ok = false
			}
			if !ok {
				break
			}
		}
		if ok && port > 0 && port < 65536 {
			out[port] = true
		}
	}
}

// ---------------------------------------------------------------------------
// netlink sock_diag：内核提供监听端口的二进制接口
// ---------------------------------------------------------------------------
//
// 为什么不用 /proc/net/tcp：读它要走 seq_file，内核得把**所有** TCP socket
// 格式化成文本再拷给用户态。实测这台机器上只有 40 条记录，单次仍要 1.7 ms，
// 1 秒看一次就是 0.17% 的 CPU 白白烧掉。
// sock_diag 只回 LISTEN 状态的条目，且是二进制结构体，实测 ~0.1 ms。

const (
	netlinkSockDiag  = 4  // NETLINK_SOCK_DIAG
	sockDiagByFamily = 20 // SOCK_DIAG_BY_FAMILY
	inetDiagMsgType  = 20 // 与 SOCK_DIAG_BY_FAMILY 同值
	nlmsgDone        = 3
	nlmsgError       = 2
	nlmFRequest      = 0x1
	nlmFDump         = 0x300
	tcpListen        = 0x0A
)

// dumpListen 向内核要一份指定地址族的 LISTEN 端口表。
func dumpListen(family uint8, out map[int]bool) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK,
		syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		return err
	}
	// 内核偶尔会慢，但不能让事件循环被它拖住
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO,
		&syscall.Timeval{Sec: 1})

	// nlmsghdr(16) + inet_diag_req_v2(56)
	req := make([]byte, 16+56)
	binary.LittleEndian.PutUint32(req[0:], uint32(len(req)))
	binary.LittleEndian.PutUint16(req[4:], sockDiagByFamily)
	binary.LittleEndian.PutUint16(req[6:], nlmFRequest|nlmFDump)
	binary.LittleEndian.PutUint32(req[8:], 1) // seq
	req[16] = family                          // sdiag_family
	req[17] = syscall.IPPROTO_TCP
	binary.LittleEndian.PutUint32(req[20:], 1<<tcpListen) // idiag_states

	if err := syscall.Sendto(fd, req, 0, sa); err != nil {
		return err
	}

	buf := make([]byte, 256*1024)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		for off := 0; off+16 <= n; {
			msgLen := int(binary.LittleEndian.Uint32(buf[off:]))
			msgType := binary.LittleEndian.Uint16(buf[off+4:])
			if msgLen < 16 || off+msgLen > n {
				return nil
			}
			switch msgType {
			case nlmsgDone:
				return nil
			case nlmsgError:
				return errors.New("netlink 返回错误")
			case inetDiagMsgType:
				body := buf[off+16 : off+msgLen]
				// inet_diag_msg: family(1) state(1) timer(1) retrans(1) sport(2,大端) ...
				if len(body) >= 6 && body[1] == tcpListen {
					if p := int(binary.BigEndian.Uint16(body[4:6])); p > 0 {
						out[p] = true
					}
				}
			}
			off += (msgLen + 3) &^ 3 // NLMSG_ALIGN
		}
	}
}

// listenPortsNetlink 同时查 IPv4 与 IPv6 的监听端口。
func listenPortsNetlink() (map[int]bool, error) {
	ports := make(map[int]bool, 64)
	for _, fam := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		if err := dumpListen(fam, ports); err != nil {
			return nil, err
		}
	}
	return ports, nil
}

// listenPorts 返回所有 LISTEN 状态的本地端口。
// 优先 netlink；权限或内核不支持时退回 /proc（正确但慢，只是兜底）。
func listenPorts() map[int]bool {
	if ports, err := listenPortsNetlink(); err == nil {
		return ports
	}
	return listenPortsProc()
}

// listenPortsProc 读取 /proc/net/tcp 与 tcp6。
// 注意：单次约 1.7 ms（内核要把所有 socket 格式化成文本），只作兜底。
func listenPortsProc() map[int]bool {
	ports := make(map[int]bool, 64)
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		parseProcNet(data, ports)
	}
	return ports
}

func portListening(port int) bool {
	ports := listenPorts()
	return ports[port]
}

// findListenerPIDs 找出正在监听某端口的进程号（用于接管残留实例）。
func findListenerPIDs(port int) []int {
	inodes := map[string]bool{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(data), "\n") {
			if i == 0 || line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "0A" {
				continue
			}
			idx := strings.LastIndexByte(fields[1], ':')
			if idx < 0 {
				continue
			}
			p, err := strconv.ParseUint(fields[1][idx+1:], 16, 16)
			if err != nil || int(p) != port {
				continue
			}
			inodes[fields[9]] = true // inode 列
		}
	}
	if len(inodes) == 0 {
		return nil
	}
	seen := map[int]bool{}
	var pids []int
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		fds, err := os.ReadDir("/proc/" + e.Name() + "/fd")
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink("/proc/" + e.Name() + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			ino := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			if inodes[ino] && !seen[pid] {
				seen[pid] = true
				pids = append(pids, pid)
			}
		}
	}
	return pids
}

// ============================================================================
// iptables 规则
// ============================================================================

const (
	chain4     = "TRANSPROXY"
	chain6     = "TRANSPROXY6_BLOCK"
	legacy4    = "REDSOCKS"        // V7.0 及更早
	legacy6    = "REDSOCKS6_BLOCK" // V7.0 及更早
	redirectCh = "REDIRECT"
)

var reservedNets = []string{
	"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
}

type rules struct {
	cfg *config
	log *logger
}

// xt 调 iptables，统一加 -w（等 xtables 锁，避免并发时 "Resource temporarily unavailable"）。
func (r *rules) xt(ctx context.Context, bin string, args ...string) error {
	full := append([]string{"-w", "3"}, args...)
	_, err := runCmd(ctx, bin, full...)
	return err
}

func (r *rules) present() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := runCmd(ctx, "iptables", "-w", "3", "-t", "nat", "-C", "OUTPUT", "-p", "tcp", "-j", chain4)
	return err == nil
}

// cleanup 先摘 OUTPUT 跳转（这一刻流量立刻回直连），再清空并删除自定义链。
// 幂等：可重复执行，任何一步失败都不阻止后续步骤。
func (r *rules) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	removed := false
	for _, ch := range []string{chain4, legacy4} {
		for i := 0; i < 8; i++ { // 防御性上限，避免畸形状态下无限循环
			if err := r.xt(ctx, "iptables", "-t", "nat", "-C", "OUTPUT", "-p", "tcp", "-j", ch); err != nil {
				break
			}
			if err := r.xt(ctx, "iptables", "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "-j", ch); err != nil {
				break
			}
			removed = true
		}
		_ = r.xt(ctx, "iptables", "-t", "nat", "-F", ch)
		_ = r.xt(ctx, "iptables", "-t", "nat", "-X", ch)
	}

	for _, ch := range []string{chain6, legacy6} {
		if err := r.xt(ctx, "ip6tables", "-C", "OUTPUT", "-p", "tcp", "-j", ch); err == nil {
			_ = r.xt(ctx, "ip6tables", "-D", "OUTPUT", "-p", "tcp", "-j", ch)
			removed = true
		}
		if err := r.xt(ctx, "ip6tables", "-t", "nat", "-C", "OUTPUT", "-p", "tcp", "-j", ch); err == nil {
			_ = r.xt(ctx, "ip6tables", "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "-j", ch)
			removed = true
		}
		_ = r.xt(ctx, "ip6tables", "-F", ch)
		_ = r.xt(ctx, "ip6tables", "-X", ch)
		_ = r.xt(ctx, "ip6tables", "-t", "nat", "-F", ch)
		_ = r.xt(ctx, "ip6tables", "-t", "nat", "-X", ch)
	}

	if removed {
		r.log.printf("🧹 已摘除透明代理规则，直连网络已恢复")
	}
}

func (r *rules) setup(tunnelPort int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	r.cleanup()

	if err := r.xt(ctx, "iptables", "-t", "nat", "-N", chain4); err != nil {
		return fmt.Errorf("创建链 %s 失败: %w", chain4, err)
	}
	add := func(args ...string) error {
		full := append([]string{"-t", "nat", "-A", chain4}, args...)
		if err := r.xt(ctx, "iptables", full...); err != nil {
			return fmt.Errorf("iptables %v 失败: %w", args, err)
		}
		return nil
	}
	// 1) 已建立的连接一律放行：切换规则时不打断正在传输的数据流
	if err := add("-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"); err != nil {
		return err
	}
	// 2) 保留地址 / 内网 / 回环 不劫持
	for _, n := range reservedNets {
		if err := add("-d", n, "-j", "RETURN"); err != nil {
			return err
		}
	}
	// 3) 代理自己连上游端点的连接绝不重定向（防回环）
	if err := add("-p", "tcp", "-d", r.cfg.TunnelIP, "--dport",
		strconv.Itoa(tunnelPort), "-j", "RETURN"); err != nil {
		return err
	}
	// 4) 代理本地监听端口本身
	if err := add("-p", "tcp", "--dport", strconv.Itoa(r.cfg.ProxyPort), "-j", "RETURN"); err != nil {
		return err
	}
	// 5) 显式豁免的 UID
	for _, uid := range r.cfg.ExemptUIDs {
		if err := add("-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", "RETURN"); err != nil {
			return err
		}
	}
	// 6) 其余 TCP 全部重定向到代理
	if err := add("-p", "tcp", "-j", redirectCh, "--to-ports", strconv.Itoa(r.cfg.ProxyPort)); err != nil {
		return err
	}
	// 7) 最后一步才挂到 OUTPUT —— 链构建完整后才生效，断流窗口最小
	if err := r.xt(ctx, "iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-j", chain4); err != nil {
		return fmt.Errorf("挂载 OUTPUT 失败: %w", err)
	}

	// ---------------------------------------------------------------- IPv6
	// 隧道只走 IPv4，不阻断的话 IPv6 会绕过代理直连。
	// 必须走 filter 表：nat 表不允许 REJECT，规则会静默装不上（V7.0 实测）。
	if r.cfg.BlockIPv6 {
		if _, err := exec.LookPath("ip6tables"); err == nil {
			_ = r.xt(ctx, "ip6tables", "-N", chain6)
			_ = r.xt(ctx, "ip6tables", "-F", chain6)
			_ = r.xt(ctx, "ip6tables", "-A", chain6, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN")
			for _, cidr := range []string{"::1/128", "fe80::/10", "fc00::/7"} {
				_ = r.xt(ctx, "ip6tables", "-A", chain6, "-d", cidr, "-j", "RETURN")
			}
			_ = r.xt(ctx, "ip6tables", "-A", chain6, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset")
			_ = r.xt(ctx, "ip6tables", "-A", "OUTPUT", "-p", "tcp", "-j", chain6)
		}
	}
	return nil
}

// ============================================================================
// 上游探测
// ============================================================================

var (
	testHost string
	testPort int
)

func initTestTarget(cfg *config) {
	u := cfg.TestURL
	u = strings.TrimPrefix(u, "http://")
	if i := strings.IndexByte(u, '/'); i >= 0 {
		u = u[:i]
	}
	host, portStr, err := net.SplitHostPort(u)
	if err != nil {
		host = u
		portStr = "80"
	}
	testHost = host
	if p, err := strconv.Atoi(portStr); err == nil {
		testPort = p
	} else {
		testPort = 80
	}
}

// probeHTTPConnect 尝试把目标当作 HTTP 代理：发 CONNECT，看是否 2xx/3xx。
// parseStatusLine 解析 "HTTP/1.1 200 Connection established"，返回状态码。
// 注意：Go 的 fmt 不支持 C 风格的 %*s，必须手工切分。
func parseStatusLine(line string) (int, bool) {
	f := strings.Fields(line)
	if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/") {
		return 0, false
	}
	code, err := strconv.Atoi(f[1])
	if err != nil || code < 100 || code > 599 {
		return 0, false
	}
	return code, true
}

func probeHTTPConnect(ctx context.Context, port int, cfg *config) bool {
	d := net.Dialer{Timeout: cfg.ProbeConnTO}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(cfg.ProbeConnTO * 2))

	req := fmt.Sprintf("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", testHost, testPort, testHost, testPort)
	if _, err := io.WriteString(conn, req); err != nil {
		return false
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return false
	}
	code, ok := parseStatusLine(line)
	return ok && code >= 200 && code < 400
}

func dialSOCKS5(conn net.Conn, target string, port int) error {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return err
	}
	if rep[0] != 5 || rep[1] != 0 {
		return errors.New("socks5 不接受无认证")
	}
	var req []byte
	if ip := net.ParseIP(target); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append([]byte{0x05, 0x01, 0x00, 0x01}, v4...)
		} else {
			req = append([]byte{0x05, 0x01, 0x00, 0x04}, ip.To16()...)
		}
	} else {
		if len(target) > 255 {
			return errors.New("域名过长")
		}
		req = append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(target))}, target...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 5 || head[1] != 0 {
		return fmt.Errorf("socks5 上游返回失败码 %d", head[1])
	}
	switch head[3] {
	case 0x01:
		_, err := io.ReadFull(conn, make([]byte, 6))
		return err
	case 0x03:
		n := make([]byte, 1)
		if _, err := io.ReadFull(conn, n); err != nil {
			return err
		}
		_, err := io.ReadFull(conn, make([]byte, int(n[0])+2))
		return err
	case 0x04:
		_, err := io.ReadFull(conn, make([]byte, 18))
		return err
	}
	return errors.New("socks5 返回未知地址类型")
}

func probeSOCKS5(ctx context.Context, port int, cfg *config) bool {
	d := net.Dialer{Timeout: cfg.ProbeConnTO}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	return dialSOCKS5(conn, testHost, testPort) == nil
}

type probeResult struct {
	port int
	kind string
}

// probePorts 并发探测候选端口，返回第一个命中的。
func (d *daemon) probePorts(ports []int) (probeResult, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), d.cfg.ProbeWait)
	defer cancel()

	type hit struct {
		res probeResult
		ok  bool
	}
	ch := make(chan hit, len(ports))
	for _, p := range ports {
		go func(port int) {
			for _, kind := range []struct {
				name string
				fn   func(context.Context, int, *config) bool
			}{
				{"http-connect", probeHTTPConnect},
				{"socks5", probeSOCKS5},
			} {
				if ctx.Err() != nil {
					ch <- hit{}
					return
				}
				if kind.fn(ctx, port, d.cfg) {
					ch <- hit{probeResult{port, kind.name}, true}
					return
				}
			}
			ch <- hit{}
		}(p)
	}

	deadline := time.After(d.cfg.ProbeWait)
	for i := 0; i < len(ports); i++ {
		select {
		case h := <-ch:
			if h.ok {
				return h.res, true
			}
		case <-deadline:
			return probeResult{}, false
		}
	}
	return probeResult{}, false
}

// ============================================================================
// 嗅探代理
// ============================================================================

type proxyRuntime struct {
	upstreamHost string
	upstreamPort int
	upstreamKind string
	logFile      *os.File
}

type proxyServer struct {
	cfg     *config
	log     *logger
	ln      net.Listener
	rt      atomic.Pointer[proxyRuntime]
	running atomic.Bool
	conns   atomic.Int64  // 自上次自检以来处理过的连接数
	done    chan struct{} // accept 循环退出时关闭
}

func newProxyServer(cfg *config, log *logger) *proxyServer {
	return &proxyServer{cfg: cfg, log: log}
}

var sniffPool = sync.Pool{
	New: func() any {
		b := make([]byte, 16*1024)
		return &b
	},
}

func (p *proxyServer) start(tunnelPort int, kind string) error {
	p.stop()

	// 接管残留实例：只杀 cmdline 确实是我们自己（或旧版 python 嗅探器）的进程
	if pids := findListenerPIDs(p.cfg.ProxyPort); len(pids) > 0 {
		self, _ := os.Executable()
		for _, pid := range pids {
			cmdline, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
			s := strings.ReplaceAll(string(cmdline), "\x00", " ")
			if strings.Contains(s, "transparent-sniffer.py") ||
				(self != "" && strings.Contains(s, filepath.Base(self))) {
				p.log.printf("🧹 接管残留监听进程 PID %d（端口 %d）", pid, p.cfg.ProxyPort)
				_ = syscall.Kill(pid, syscall.SIGTERM)
				time.Sleep(150 * time.Millisecond)
			}
		}
	}

	ln, err := net.Listen("tcp", net.JoinHostPort(p.cfg.ProxyHost, strconv.Itoa(p.cfg.ProxyPort)))
	if err != nil {
		return fmt.Errorf("监听 %s:%d 失败: %w", p.cfg.ProxyHost, p.cfg.ProxyPort, err)
	}

	rt := &proxyRuntime{
		upstreamHost: p.cfg.TunnelIP,
		upstreamPort: tunnelPort,
		upstreamKind: kind,
	}
	if p.cfg.SniffLog {
		_ = os.MkdirAll(p.cfg.StateDir, 0o755)
		path := filepath.Join(p.cfg.StateDir, "sniffer.log")
		if fi, err := os.Stat(path); err == nil && fi.Size() > p.cfg.SniffLogLimit {
			_ = os.Truncate(path, 0)
		}
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			rt.logFile = f
		}
	}

	p.ln = ln
	p.rt.Store(rt)
	p.running.Store(true)
	p.done = make(chan struct{})

	// 每条连接一个独立 goroutine，accept 循环只负责分发。
	// 不用 WaitGroup 等连接：Add 与 Wait 并发是 WaitGroup 的未定义用法
	// （会在停止瞬间 panic: Add called concurrently with Wait），
	// 连接的存活由它自己的 socket 生命周期决定。
	go func() {
		defer close(p.done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(conn)
		}
	}()

	p.log.printf("🕵 嗅探代理已就绪（%d → %s:%d / %s），域名由反代解析",
		p.cfg.ProxyPort, p.cfg.TunnelIP, tunnelPort, kind)
	return nil
}

func (p *proxyServer) stop() {
	if !p.running.Swap(false) {
		return
	}
	if p.ln != nil {
		_ = p.ln.Close()
		p.ln = nil
	}
	rt := p.rt.Swap(nil)
	if rt != nil && rt.logFile != nil {
		_ = rt.logFile.Close()
	}
	// 只等 accept 循环退出（Close 后立刻返回），不等在途连接：
	// 它们各自持有自己的 socket，会随连接关闭自然结束。
	if p.done != nil {
		select {
		case <-p.done:
		case <-time.After(time.Second):
		}
		p.done = nil
	}
}

func (p *proxyServer) logLine(rt *proxyRuntime, format string, a ...any) {
	if rt == nil || rt.logFile == nil {
		return
	}
	line := fmt.Sprintf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
	_, _ = io.WriteString(rt.logFile, line)
}

const soOriginalDst = 80

func originalDst(c net.Conn) (string, int, error) {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return "", 0, errors.New("非 TCP 连接")
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return "", 0, err
	}
	var ip string
	var port int
	var serr error
	err = raw.Control(func(fd uintptr) {
		var sa syscall.RawSockaddrInet4
		size := uint32(unsafe.Sizeof(sa))
		_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_IP,
			soOriginalDst, uintptr(unsafe.Pointer(&sa)),
			uintptr(unsafe.Pointer(&size)), 0)
		if e != 0 {
			serr = e
			return
		}
		ip = net.IPv4(sa.Addr[0], sa.Addr[1], sa.Addr[2], sa.Addr[3]).String()
		port = int(binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:]))
	})
	if err != nil {
		return "", 0, err
	}
	if serr != nil {
		return "", 0, serr
	}
	return ip, port, nil
}

func (p *proxyServer) handle(c net.Conn) {
	defer c.Close()
	rt := p.rt.Load()
	if rt == nil {
		return
	}
	p.conns.Add(1)

	dstIP, dstPort, err := originalDst(c)
	if err != nil {
		// 不是被 REDIRECT 过来的连接（例如有人直接 curl 12345）：
		// 直接关掉，避免 V6.1 那种"自己连自己直到撞满连接数"。
		return
	}

	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	bp := sniffPool.Get().(*[]byte)
	buf := *bp
	defer sniffPool.Put(bp)

	n := 0
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetReadDeadline(time.Now().Add(p.cfg.SniffTimeout))
	}
	for n < len(buf) {
		m, rerr := c.Read(buf[n:])
		if m > 0 {
			n += m
			if sniffDecided(buf[:n]) {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetReadDeadline(time.Time{})
	}

	target := dstIP
	if d := sniffDomain(buf[:n]); d != "" {
		target = d
	}

	up, err := p.dialUpstream(rt, target, dstPort)
	if err != nil {
		p.logLine(rt, "上游失败 %s:%d（原始 %s）: %v", target, dstPort, dstIP, err)
		return
	}
	defer up.Close()
	if tcp, ok := up.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	if n > 0 {
		if _, err := up.Write(buf[:n]); err != nil {
			return
		}
	}
	p.logLine(rt, "%-45s → %s:%d", fmt.Sprintf("%s:%d", target, dstPort), dstIP, dstPort)

	// 双向转发：io.Copy 在 *net.TCPConn 之间会走 splice(2)（零拷贝）
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(up, c)
		closeWrite(up)
		done <- struct{}{}
	}()
	_, _ = io.Copy(c, up)
	closeWrite(c)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func closeWrite(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.CloseWrite()
	}
}

func (p *proxyServer) dialUpstream(rt *proxyRuntime, target string, port int) (net.Conn, error) {
	d := net.Dialer{Timeout: 8 * time.Second}
	conn, err := d.Dial("tcp", net.JoinHostPort(rt.upstreamHost, strconv.Itoa(rt.upstreamPort)))
	if err != nil {
		return nil, err
	}
	if rt.upstreamKind == "socks5" {
		if err := dialSOCKS5(conn, target, port); err != nil {
			conn.Close()
			return nil, err
		}
		return conn, nil
	}
	req := fmt.Sprintf("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", target, port, target, port)
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, err
	}
	code, ok := parseStatusLine(line)
	if !ok || code < 200 || code >= 300 {
		conn.Close()
		return nil, fmt.Errorf("上游拒绝: %s", strings.TrimSpace(line))
	}
	// 读完剩余响应头（若有）
	for {
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" || l == "\n" {
			break
		}
	}
	if br.Buffered() > 0 {
		peek, _ := br.Peek(br.Buffered())
		if len(peek) > 0 {
			conn.Close()
			return nil, errors.New("上游响应头后夹带了数据")
		}
	}
	return conn, nil
}

// ============================================================================
// 域名嗅探
// ============================================================================

// parseSNI 从 TLS ClientHello 里取 SNI；不是 TLS / 没有 SNI 时返回空串。
func parseSNI(data []byte) string {
	if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+recLen {
		return ""
	}
	p := 5
	if data[p] != 0x01 { // handshake type: ClientHello
		return ""
	}
	p += 4 // handshake 头
	p += 2 // client_version
	p += 32
	if p >= len(data) {
		return ""
	}
	sidLen := int(data[p])
	p += 1 + sidLen
	if p+2 > len(data) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(data[p : p+2]))
	p += 2 + csLen
	if p >= len(data) {
		return ""
	}
	cmLen := int(data[p])
	p += 1 + cmLen
	if p+2 > len(data) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(data[p : p+2]))
	p += 2
	end := p + extTotal
	if end > len(data) {
		end = len(data)
	}
	for p+4 <= end {
		etype := binary.BigEndian.Uint16(data[p : p+2])
		elen := int(binary.BigEndian.Uint16(data[p+2 : p+4]))
		p += 4
		if etype == 0 { // server_name
			if p+5 > end {
				return ""
			}
			nameLen := int(binary.BigEndian.Uint16(data[p+3 : p+5]))
			if p+5+nameLen > end {
				return ""
			}
			name := string(data[p+5 : p+5+nameLen])
			if strings.Contains(name, ".") {
				return strings.ToLower(strings.TrimSuffix(name, "."))
			}
			return ""
		}
		p += elen
	}
	return ""
}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
	[]byte("DELETE "), []byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "),
}

// parseHTTPHost 从 HTTP 请求头里取 Host。
func parseHTTPHost(data []byte) string {
	matched := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(data, m) {
			matched = true
			break
		}
	}
	if !matched {
		return ""
	}
	head := data
	if idx := bytes.Index(data, []byte("\r\n\r\n")); idx >= 0 {
		head = data[:idx]
	}
	if len(head) > 8192 {
		head = head[:8192]
	}
	lines := bytes.Split(head, []byte("\r\n"))
	host := ""
	for _, line := range lines[1:] {
		if len(line) >= 5 && bytes.EqualFold(line[:5], []byte("host:")) {
			host = string(bytes.TrimSpace(line[5:]))
			break
		}
	}
	if host == "" && len(lines) > 0 {
		// 绝对 URI：GET http://example.com/path HTTP/1.1
		if f := bytes.Fields(lines[0]); len(f) >= 2 {
			u := strings.ToLower(string(f[1]))
			if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
				u = u[strings.Index(u, "://")+3:]
				if i := strings.IndexByte(u, '/'); i >= 0 {
					u = u[:i]
				}
				host = u
			}
		}
	}
	if host == "" {
		return ""
	}
	if strings.HasPrefix(host, "[") {
		if i := strings.IndexByte(host, ']'); i > 0 {
			return strings.ToLower(host[1:i])
		}
	}
	if strings.Count(host, ":") == 1 {
		host = host[:strings.IndexByte(host, ':')]
	}
	return strings.ToLower(host)
}

// sniffDecided 判断是否已经读够了（再读也拿不到新信息）。
func sniffDecided(b []byte) bool {
	if len(b) >= 5 && b[0] == 0x16 {
		need := 5 + int(binary.BigEndian.Uint16(b[3:5]))
		return len(b) >= need
	}
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			return bytes.Contains(b, []byte("\r\n\r\n")) || parseHTTPHost(b) != ""
		}
	}
	return false
}

func sniffDomain(b []byte) string {
	if d := parseSNI(b); d != "" {
		return d
	}
	return parseHTTPHost(b)
}

// ============================================================================
// 守护进程
// ============================================================================

type daemonState struct {
	Mode       string    `json:"mode"`
	TunnelPort int       `json:"tunnelPort"`
	TunnelType string    `json:"tunnelType"`
	PID        int       `json:"pid"`
	Updated    time.Time `json:"updated"`
}

type daemon struct {
	cfg   *config
	log   *logger
	rules *rules
	proxy *proxyServer
	http  *http.Client

	// 以下状态只在 eventLoop 的 goroutine 里读写 —— 没有锁，也就没有死锁
	mode         string
	tunnelPort   int
	tunnelType   string
	knownPorts   map[int]bool
	lastScan     time.Time
	lastReconc   time.Time
	retryAt      time.Time
	retryDelay   time.Duration
	healthTick   int
	healthFails  int
	wake         chan struct{} // 内核端口事件 → 事件循环
	portEvents   bool          // 端口事件源是否在线
	lockFile     *os.File
	shuttingDown bool
}

func newDaemon(cfg *config) *daemon {
	tr := &http.Transport{
		Proxy:             nil, // 绝不走环境变量里的代理，必须走 iptables 劫持
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second,
		}).DialContext,
	}
	return &daemon{
		cfg:        cfg,
		log:        newLogger(),
		rules:      &rules{cfg: cfg, log: newLogger()},
		proxy:      newProxyServer(cfg, newLogger()),
		http:       &http.Client{Transport: tr, Timeout: 8 * time.Second},
		mode:       "down",
		wake:       make(chan struct{}, 1),
		knownPorts: map[int]bool{},
		retryDelay: cfg.RetryDelay,
	}
}

func (d *daemon) saveState() {
	st := daemonState{
		Mode:       d.mode,
		TunnelPort: d.tunnelPort,
		TunnelType: d.tunnelType,
		PID:        os.Getpid(),
		Updated:    time.Now(),
	}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	_ = os.MkdirAll(d.cfg.StateDir, 0o755)
	tmp := filepath.Join(d.cfg.StateDir, "state.json.tmp")
	if err := os.WriteFile(tmp, b, 0o644); err == nil {
		_ = os.Rename(tmp, filepath.Join(d.cfg.StateDir, "state.json"))
	}
}

func (d *daemon) candidatePorts() []int {
	ports := listenPorts()
	out := make([]int, 0, len(ports))
	for p := range ports {
		if p < 1024 || p == d.cfg.ProxyPort {
			continue
		}
		if d.cfg.SSHPorts[p] || d.cfg.ExcludePorts[p] {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (d *daemon) reconcile(why string) {
	now := time.Now()
	if !d.lastReconc.IsZero() && now.Sub(d.lastReconc) < d.cfg.MinReconcileGap {
		return
	}
	d.lastReconc = now

	ports := d.candidatePorts()
	if len(ports) == 0 {
		d.log.printf("🔴 未检测到可用代理，保持直连")
		d.knownPorts = map[int]bool{}
		return
	}
	d.log.printf("🔍 正在探测候选端口: %v（触发源: %s）", ports, why)
	res, ok := d.probePorts(ports)
	if !ok {
		d.log.printf("🔴 未检测到可用代理，保持直连")
		return
	}
	if d.mode == "up" && res.port == d.tunnelPort && res.kind == d.tunnelType {
		d.log.printf("✅ 状态未变化（[%d] [%s]），跳过", res.port, res.kind)
		return
	}
	d.bringUp(res.port, res.kind, why)
}

func (d *daemon) bringUp(port int, kind, why string) bool {
	d.log.printf("🎯 命中可用代理: 端口 [%d], 协议 [%s]（触发源: %s）", port, kind, why)

	if err := d.proxy.start(port, kind); err != nil {
		d.log.printf("❌ 嗅探代理启动失败: %v", err)
		d.bringDown("嗅探代理启动失败")
		return false
	}
	if err := d.rules.setup(port); err != nil {
		d.log.printf("❌ iptables 规则安装失败: %v", err)
		d.bringDown("iptables 安装失败")
		return false
	}
	if !d.verify() {
		d.log.printf("❌ 透明链路自检失败（%s 未返回 2xx），立即回滚", d.cfg.VerifyURL)
		d.bringDown("链路自检失败")
		return false
	}
	d.proxy.conns.Store(0) // 激活自检产生的连接不算业务流量

	d.mode = "up"
	d.tunnelPort = port
	d.tunnelType = kind
	d.healthTick, d.healthFails = 0, 0
	d.retryAt = time.Time{}
	d.retryDelay = d.cfg.RetryDelay
	d.knownPorts = listenPorts()
	d.lastScan = time.Now()
	d.saveState()
	d.log.printf("🚀 系统级透明代理已激活（%s:%d / %s）", d.cfg.TunnelIP, port, kind)
	return true
}

func (d *daemon) bringDown(why string) {
	oldPort := d.tunnelPort
	d.rules.cleanup()
	d.proxy.stop()

	d.mode = "down"
	d.tunnelPort = 0
	d.tunnelType = ""
	d.healthTick, d.healthFails = 0, 0

	// 重建基线时必须把刚拆掉的隧道端口排除：
	// 否则"断开→立刻重连"时端口重新出现在基线里，边缘事件被吞掉，
	// 状态机永远醒不过来（V7.0 初版的真实 bug）。
	cur := listenPorts()
	if oldPort != 0 {
		delete(cur, oldPort)
	}
	d.knownPorts = cur
	d.lastScan = time.Now()
	d.saveState()
	d.log.printf("🔌 透明代理已关闭（%s），当前为直连", why)
}

func (d *daemon) repair(why string) {
	d.log.printf("🛠 尝试原地修复（%s）", why)
	if err := d.proxy.start(d.tunnelPort, d.tunnelType); err != nil {
		d.bringDown(why + "：嗅探代理无法启动")
		d.retryAt = time.Now().Add(d.retryDelay)
		return
	}
	if err := d.rules.setup(d.tunnelPort); err != nil || !d.verify() {
		d.bringDown(why + "：修复失败")
		d.retryAt = time.Now().Add(d.retryDelay)
		return
	}
	d.healthTick, d.healthFails = 0, 0
	d.retryAt = time.Time{}
	d.saveState()
	d.log.printf("✅ 原地修复成功，透明代理继续工作")
}

func (d *daemon) verify() bool {
	req, err := http.NewRequest(http.MethodGet, d.cfg.VerifyURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "transparent-proxy/"+appVersion)
	resp, err := d.http.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

func (d *daemon) tick() {
	if d.mode == "up" {
		if !d.proxy.running.Load() {
			d.repair("嗅探代理进程已退出")
			return
		}
		if d.portEvents {
			// 有心跳事件源时，ticker 的周期本身就是自检间隔，不必再数拍子
			d.healthCheck()
		} else {
			d.healthTick++
			if d.healthTick >= d.cfg.HealthEvery {
				d.healthTick = 0
				d.healthCheck()
			}
		}
	}

	// 端口表是兜底信号：内核没有"有端口开始监听"这种事件，
	// 只能隔一段时间枚举一次。默认 5 秒，单次 ~1.3 ms → 空闲约 0.026% 单核。
	// sshd 日志事件到来时会立刻触发一次扫描，不必等这个周期。
	if d.portEvents {
		return // 有内核事件，无需枚举
	}
	if !d.lastScan.IsZero() && time.Since(d.lastScan) < d.cfg.ScanEvery {
		return
	}
	d.scan()
}

// scan 枚举一次监听端口并据此推进状态。
func (d *daemon) scan() {
	if d.cfg.Verbose {
		d.log.printf("· 扫描端口表")
	}
	d.lastScan = time.Now()
	cur := listenPorts()

	if d.mode == "up" {
		if !cur[d.tunnelPort] {
			d.knownPorts = cur
			d.bringDown(fmt.Sprintf("隧道端口 [%d] 已消失", d.tunnelPort))
			return
		}
		d.knownPorts = cur
		return
	}

	for p := range cur {
		if p < 1024 || p == d.cfg.ProxyPort || d.cfg.SSHPorts[p] || d.cfg.ExcludePorts[p] {
			continue
		}
		if !d.knownPorts[p] {
			d.knownPorts = cur
			d.reconcile(fmt.Sprintf("新增监听端口 [%d]", p))
			return
		}
	}
	d.knownPorts = cur

	if !d.retryAt.IsZero() && time.Now().After(d.retryAt) {
		d.retryAt = time.Time{}
		d.reconcile("失败后重试")
	}
}

// healthCheck 只在"确实有流量"时才真的发请求：
// 闲着的机器上没人用的是哪条链路，自检只是白花一次 TLS 握手。
func (d *daemon) healthCheck() {
	if n := d.proxy.conns.Swap(0); n == 0 {
		if d.cfg.Verbose {
			d.log.printf("· 无流量，跳过自检")
		}
		return
	} else if d.cfg.Verbose {
		d.log.printf("· 自检（期间 %d 条连接）", n)
	}
	ok := d.verify()
	d.proxy.conns.Store(0) // 自检自身也会穿过代理，不能算成"有流量"
	if ok {
		d.healthFails = 0
		return
	}
	d.healthFails++
	d.log.printf("⚠ 链路自检失败（%d/%d）", d.healthFails, d.cfg.HealthFailLimit)
	if d.healthFails >= d.cfg.HealthFailLimit {
		d.repair("链路自检连续失败")
	}
}

var (
	reUp   = regexp.MustCompile(`Accepted (password|publickey|keyboard-interactive|gssapi|hostbased) for |session opened for user|remote forward success|forwarded-tcpip|Server listening on`)
	reDown = regexp.MustCompile(`Received disconnect|Disconnected from (user|port|authenticating)|session closed for user|Connection (closed|reset) by|Received signal|Received SIGHUP|Timeout before authentication`)
)

func (d *daemon) onJournalLine(line string) {
	if reUp.MatchString(line) {
		d.lastScan = time.Time{} // 允许立刻扫描，不等兜底周期
		d.scan()
		d.reconcile("SSH 事件")
		return
	}
	if reDown.MatchString(line) {
		d.lastScan = time.Time{}
		d.scan()
	}
}

// journalStream 常驻读取 sshd 日志；进程退出就 2 秒后重连，永不阻塞事件循环。
func (d *daemon) journalStream(ctx context.Context, out chan<- string) {
	useUnit := false
	for {
		if ctx.Err() != nil {
			return
		}
		args := []string{"-f", "-n", "0", "-o", "cat", "-t", "sshd"}
		if useUnit {
			args = []string{"-f", "-n", "0", "-o", "cat", "-u", "ssh", "-u", "sshd", "-u", "ssh@*"}
		}
		cmd := exec.CommandContext(ctx, "journalctl", args...)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		cmd.Stderr = io.Discard
		start := time.Now()
		if err := cmd.Start(); err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		if !useUnit {
			d.log.printf("🔍 日志事件源: journalctl -f -t sshd")
		}
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 8192), 64*1024)
		for sc.Scan() {
			select {
			case <-ctx.Done():
				_ = cmd.Wait()
				return
			case out <- sc.Text():
			}
		}
		_ = cmd.Wait()
		if ctx.Err() != nil {
			return
		}
		// 立刻退出（<1.5s）说明这个过滤方式可能不可用，换 unit 方式再试
		if time.Since(start) < 1500*time.Millisecond {
			useUnit = !useUnit
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// ---------------------------------------------------------------------------
// 端口事件源：kprobe + trace_pipe（等价于 socket 版 inotify）
// ---------------------------------------------------------------------------
//
// Linux 没有 socket 的 inotify，但有内核探针。监听端口的出现/消失只对应两个
// 内核函数：
//
//	r:inet_listen            有进程开始监听（函数返回时端口已在表里）
//	r:inet_csk_listen_stop   监听 socket 被关闭（返回时端口已消失）
//
// 用 kretprobe 而不是入口探针，避免"事件到了但端口还没出现"的竞态。
// 事件经 trace_pipe 推上来，读阻塞时不消耗 CPU；只有真的收到事件才扫一次
// 端口表（1.3 ms）。于是空闲时是 0，而不是"每秒扫一次"。
//
// 用独立的 tracefs 实例：只在自己的实例里 enable，不改全局 tracing_on，
// 也不污染其他使用者的缓冲区。

const (
	kprobeListenName = "tpx_listen"
	kprobeStopName   = "tpx_stop"
)

// tracefsRoot 找到 tracefs 挂载点；debugfs 路径是老内核的兼容位置。
func tracefsRoot() string {
	for _, p := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if _, err := os.Stat(filepath.Join(p, "kprobe_events")); err == nil {
			return p
		}
	}
	return ""
}

// writeSys 往 sysfs/tracefs 的控制文件写一条命令。
// 必须用追加方式打开：用 O_TRUNC 打开 kprobe_events 会把**上一条**注册覆盖掉，
// 表现为"注册两个探针，只剩最后一个"。
func writeSys(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(content)
	return err
}

// removePortProbes 清掉残留探针（进程被 SIGKILL 时会留在内核里）。
func removePortProbes(base string) {
	for _, n := range []string{kprobeListenName, kprobeStopName} {
		_ = writeSys(filepath.Join(base, "kprobe_events"), "-:"+n+"\n")
	}
}

type portWatcher struct {
	base string
	inst string
	file *os.File
}

// startPortWatcher 订阅内核的"开始监听/停止监听"事件，成功后通过 notify 回调。
// dead 在事件流断掉时被关闭，调用方据此退回周期扫描。
func startPortWatcher(notify func(), dead chan<- struct{}) (*portWatcher, error) {
	base := tracefsRoot()
	if base == "" {
		return nil, errors.New("找不到 tracefs")
	}
	inst := filepath.Join(base, "instances", "transproxy")
	// tracefs 里的文件删不掉，实例只能用 rmdir 移除。
	// 上一个实例可能还在退出中（它的 trace_pipe 还没放掉），这里重试几次。
	for i := 0; ; i++ {
		if _, err := os.Stat(inst); err != nil {
			break
		}
		if err := os.Remove(inst); err == nil {
			break
		} else if i >= 15 {
			return nil, fmt.Errorf("旧实例 %s 无法移除（可能仍有进程在用）: %w", inst, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	w := &portWatcher{base: base, inst: inst}
	ok := false
	defer func() {
		if !ok {
			w.stop()
		}
	}()

	removePortProbes(base)
	for _, cmd := range []string{
		"r:" + kprobeListenName + " inet_listen",
		"r:" + kprobeStopName + " inet_csk_listen_stop",
	} {
		if err := writeSys(filepath.Join(base, "kprobe_events"), cmd+"\n"); err != nil {
			return nil, fmt.Errorf("注册探针 %q: %w", cmd, err)
		}
	}
	// 实例要等探针注册好再建，这样它的事件目录里才有这两个探针
	if err := os.Mkdir(inst, 0o755); err != nil {
		return nil, fmt.Errorf("创建 tracefs 实例: %w", err)
	}
	for _, n := range []string{kprobeListenName, kprobeStopName} {
		if err := writeSys(filepath.Join(inst, "events/kprobes", n, "enable"), "1\n"); err != nil {
			return nil, fmt.Errorf("启用探针 %s: %w", n, err)
		}
	}
	f, err := os.Open(filepath.Join(inst, "trace_pipe"))
	if err != nil {
		return nil, fmt.Errorf("打开 trace_pipe: %w", err)
	}
	w.file = f
	ok = true
	go w.loop(notify, dead)
	return w, nil
}

func (w *portWatcher) loop(notify func(), dead chan<- struct{}) {
	defer close(dead)
	br := bufio.NewReaderSize(w.file, 64*1024)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if strings.Contains(line, kprobeListenName) || strings.Contains(line, kprobeStopName) {
			notify()
		}
	}
}

func (w *portWatcher) stop() {
	if w.file != nil {
		_ = w.file.Close()
	}
	for _, n := range []string{kprobeListenName, kprobeStopName} {
		_ = writeSys(filepath.Join(w.inst, "events/kprobes", n, "enable"), "0\n")
	}
	removePortProbes(w.base)
	// 只清我们自己的实例；rmdir 失败（读端还没放掉）不影响正确性
	_ = os.Remove(w.inst)
}

// watchCmd 只启动端口事件源并打印收到的事件，用于诊断 kprobe 是否可用。
func watchCmd() {
	dead := make(chan struct{})
	start := time.Now()
	w, err := startPortWatcher(func() {
		fmt.Printf("[%6.3fs] 📡 端口事件\n", time.Since(start).Seconds())
	}, dead)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ %v\n", err)
		os.Exit(1)
	}
	fmt.Println("✅ 端口事件源已就绪，监听 10 秒…")
	select {
	case <-dead:
		fmt.Println("⚠ 事件流结束")
	case <-time.After(10 * time.Second):
	}
	w.stop()
	fmt.Println("已清理")
}

func (d *daemon) eventLoop(ctx context.Context) {
	jlines := make(chan string, 64)
	go d.journalStream(ctx, jlines)

	portDead := make(chan struct{})
	if d.cfg.PortEvents {
		w, err := startPortWatcher(func() {
			select {
			case d.wake <- struct{}{}:
			default: // 已经有一个待处理事件，合并掉
			}
		}, portDead)
		if err != nil {
			d.log.printf("⚠ 内核端口事件不可用（%v），退回 %s 周期扫描", err, d.cfg.ScanEvery)
		} else {
			d.portEvents = true
			defer w.stop()
			d.log.printf("📡 端口事件源: kprobe inet_listen / inet_csk_listen_stop（无轮询，空闲 0 CPU）")
		}
	} else {
		d.log.printf("📡 端口事件源已禁用，使用 %s 周期扫描", d.cfg.ScanEvery)
	}

	// 有内核端口事件时，事件循环只在自检间隔上醒来（默认 60 秒）；
	// 否则要靠 1 秒心跳去轮询端口表。
	tickDur := d.cfg.Tick
	if d.portEvents {
		tickDur = time.Duration(d.cfg.HealthEvery) * d.cfg.Tick
	}
	healthTicker := time.NewTicker(tickDur)
	defer healthTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case line := <-jlines:
			d.onJournalLine(line)
		case <-d.wake: // 内核说"有监听端口变化"，扫一次
			d.lastScan = time.Time{}
			d.scan()
		case <-portDead: // 事件流断了 → 退回周期扫描
			if d.portEvents {
				d.portEvents = false
				d.log.printf("⚠ 端口事件流中断，改回 %s 周期扫描", d.cfg.ScanEvery)
			}
		case <-healthTicker.C:
			d.tick()
		}
	}
}

func (d *daemon) shutdown() {
	if d.shuttingDown {
		return
	}
	d.shuttingDown = true
	d.log.printf("收到退出信号，正在安全恢复网络...")
	d.rules.cleanup()
	d.proxy.stop()
	d.mode = "down"
	d.tunnelPort, d.tunnelType = 0, ""
	d.saveState()
	if d.lockFile != nil {
		_ = d.lockFile.Close()
	}
}

func (d *daemon) acquireLock() error {
	if err := os.MkdirAll(d.cfg.StateDir, 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(d.cfg.StateDir, "daemon.lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return errors.New("已有另一个实例在运行（daemon.lock）")
	}
	d.lockFile = f
	return nil
}

func runDaemon(cfg *config) {
	d := newDaemon(cfg)
	initTestTarget(cfg)

	if err := d.acquireLock(); err != nil {
		fmt.Fprintf(os.Stderr, "❌ %v\n", err)
		os.Exit(1)
	}

	d.log.printf("==============================================================")
	d.log.printf(" 透明代理守护进程 %s 启动 (PID %d)", appVersion, os.Getpid())
	d.log.printf(" 嗅探代理: %s:%d  上游反代: %s:<动态端口>", cfg.ProxyHost, cfg.ProxyPort, cfg.TunnelIP)
	d.log.printf(" 域名由上游解析（本机 DNS 仅用于兜底，污染不影响 TLS 站点）")
	d.log.printf("==============================================================")

	// 升级路径：旧版 python 嗅探器可能还占着端口
	if pids := findListenerPIDs(cfg.ProxyPort); len(pids) > 0 {
		for _, pid := range pids {
			cmdline, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
			if strings.Contains(string(cmdline), "transparent-sniffer.py") {
				d.log.printf("🔻 停用旧组件 PID %d（transparent-sniffer.py）", pid)
				_ = syscall.Kill(pid, syscall.SIGTERM)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}

	// 启动自清：上次异常退出可能残留规则
	if d.rules.present() {
		d.log.printf("⚠ 检测到上次残留的 iptables 规则，先行清理")
	}
	d.rules.cleanup()
	d.mode = "down"
	d.saveState()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	// 冷启动先校准一次：覆盖"隧道早就连好了服务才启动"
	d.knownPorts = listenPorts()
	d.log.printf("🔍 冷启动校准")
	d.reconcile("冷启动")

	d.log.printf("📡 事件监听已就绪，等待 SSH 反向隧道上线/下线事件...")

	d.eventLoop(ctx)
	d.shutdown()
}

// ============================================================================
// 子命令
// ============================================================================

func cleanupCmd(cfg *config) {
	r := &rules{cfg: cfg, log: newLogger()}
	r.cleanup()
	_ = os.MkdirAll(cfg.StateDir, 0o755)
	st := daemonState{Mode: "down", Updated: time.Now()}
	b, _ := json.Marshal(st)
	_ = os.WriteFile(filepath.Join(cfg.StateDir, "state.json"), b, 0o644)
	fmt.Println("✅ 已执行紧急清理")
}

func statusCmd(cfg *config) {
	fmt.Println("--- 状态文件 ---")
	raw, err := os.ReadFile(filepath.Join(cfg.StateDir, "state.json"))
	var st daemonState
	if err == nil && json.Unmarshal(raw, &st) == nil {
		fmt.Printf("MODE=%s\nTUNNEL_PORT=%d\nTUNNEL_TYPE=%s\nPID=%d\nUPDATED=%s\n",
			st.Mode, st.TunnelPort, st.TunnelType, st.PID, st.Updated.Format("2006-01-02 15:04:05"))
	} else {
		fmt.Println("(无状态文件，说明守护进程未运行)")
	}

	fmt.Println("--- 嗅探代理 ---")
	if portListening(cfg.ProxyPort) {
		fmt.Printf("监听中: %s:%d（上游 %s:%d）\n", cfg.ProxyHost, cfg.ProxyPort, cfg.TunnelIP, st.TunnelPort)
	} else {
		fmt.Println("未监听（直连中）")
	}
	if pids := findListenerPIDs(cfg.ProxyPort); len(pids) > 0 {
		fmt.Printf("监听进程 PID: %v\n", pids)
	}

	fmt.Println("--- 最近解析 ---")
	if f, err := os.Open(filepath.Join(cfg.StateDir, "sniffer.log")); err == nil {
		defer f.Close()
		if lines := tailLines(f, 6); len(lines) > 0 {
			for _, l := range lines {
				fmt.Println(l)
			}
		}
	}
	if fi, err := os.Stat(filepath.Join(cfg.StateDir, "sniffer.log")); err != nil || fi.Size() == 0 {
		fmt.Println("(暂无记录)")
	}

	fmt.Println("--- iptables ---")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if out, err := runCmd(ctx, "iptables", "-w", "3", "-t", "nat", "-S", chain4); err == nil {
		fmt.Print(out)
	} else {
		fmt.Println("(规则未安装 = 直连)")
	}

	fmt.Println("--- 候选端口 ---")
	d := newDaemon(cfg)
	fmt.Println(strings.Trim(fmt.Sprint(d.candidatePorts()), "[]"))
}

func tailLines(r io.Reader, n int) []string {
	var all []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		all = append(all, sc.Text())
	}
	if len(all) > n {
		all = all[len(all)-n:]
	}
	return all
}

func probeCmd(cfg *config) {
	initTestTarget(cfg)
	d := newDaemon(cfg)
	ports := d.candidatePorts()
	fmt.Printf("候选端口: %v\n", ports)
	if len(ports) == 0 {
		fmt.Println("无候选端口")
		os.Exit(1)
	}
	res, ok := d.probePorts(ports)
	if !ok {
		fmt.Println("❌ 未探测到可用代理")
		os.Exit(1)
	}
	fmt.Printf("✅ 探测命中: %d|%s\n", res.port, res.kind)
}

func usage() {
	fmt.Fprintf(os.Stderr, `transparent-proxy %s —— SSH 反向隧道 → 系统级透明代理

用法:
  transparent-proxy            前台运行（systemd 用这个）
  transparent-proxy cleanup    紧急恢复网络（摘除全部规则）
  transparent-proxy status     查看状态与最近解析记录
  transparent-proxy probe      手动诊断：列出候选端口并逐个探测
  transparent-proxy watch      手动诊断：只监听内核端口事件（10 秒）
  transparent-proxy version    版本号
`, appVersion)
}

func main() {
	cfg := loadConfig()
	sub := "run"
	if len(os.Args) > 1 {
		sub = os.Args[1]
	}

	switch sub {
	case "version", "-v", "--version":
		fmt.Println(appVersion)
		return
	case "status":
		statusCmd(cfg)
		return
	case "cleanup", "probe", "run", "watch":
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "⚡ 需要 root 权限：sudo transparent-proxy "+sub)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}

	switch sub {
	case "cleanup":
		if base := tracefsRoot(); base != "" {
			removePortProbes(base)
		}
		cleanupCmd(cfg)
	case "probe":
		probeCmd(cfg)
	case "watch":
		watchCmd()
	default:
		runDaemon(cfg)
	}
}
