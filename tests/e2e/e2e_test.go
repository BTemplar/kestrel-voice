package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/blake2b"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "AGENTS.md")); err != nil {
		t.Fatalf("could not locate repo root from %s: %v", wd, err)
	}
	return root
}

func resolvePaths(t *testing.T, useRaceServer, useAsanBot bool) (serverBin, botBin, envPath string) {
	t.Helper()
	root := repoRoot(t)

	if useRaceServer {
		serverBin = os.Getenv("KVP_SERVER_RACE_BIN")
		if serverBin == "" {
			serverBin = filepath.Join(root, "build-asan", "kvp-server-race.exe")
		}
	} else {
		serverBin = os.Getenv("KVP_SERVER_BIN")
		if serverBin == "" {
			serverBin = filepath.Join(root, "build-release", "kvp-server.exe")
		}
	}
	if _, err := os.Stat(serverBin); err != nil {
		t.Fatalf("server binary not found at %s: %v", serverBin, err)
	}

	if useAsanBot {
		botBin = os.Getenv("KVP_BOT_ASAN_BIN")
		if botBin == "" {
			botBin = filepath.Join(root, "build-asan", "load", "kvp_bot.exe")
		}
	} else {
		botBin = os.Getenv("KVP_BOT_BIN")
		if botBin == "" {
			botBin = filepath.Join(root, "build-release", "load", "kvp_bot.exe")
		}
	}
	if _, err := os.Stat(botBin); err != nil {
		t.Fatalf("bot binary not found at %s: %v", botBin, err)
	}

	pathParts := []string{
		filepath.Dir(botBin),
		filepath.Join(root, "build-release", "vcpkg_installed", "x64-windows", "bin"),
	}
	if matches, err := filepath.Glob(`C:\Program Files (x86)\Microsoft Visual Studio\*\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64`); err == nil {
		pathParts = append(pathParts, matches...)
	}
	pathParts = append(pathParts, os.Getenv("PATH"))
	envPath = strings.Join(pathParts, string(os.PathListSeparator))
	return serverBin, botBin, envPath
}

type runningServer struct {
	cmd       *exec.Cmd
	dataDir   string
	dbPath    string
	keyPath   string
	port      int
	pkBase64  string
	cancel    context.CancelFunc
	logBuf    bytes.Buffer
	stdoutBuf bytes.Buffer
	stderrBuf bytes.Buffer
	logMu     sync.Mutex
	pipeWg    sync.WaitGroup
	waitDone  chan error
	serverBin string
}

var listenLineRe = regexp.MustCompile(`Kestrel Voice Server .*?listening on .*?:(\d+) .*pk=([A-Za-z0-9_-]+)`)
var recoveryKeyRe = regexp.MustCompile(`^([A-Z2-7]{4}-){13}[A-Z2-7]{4}$`)

func startServer(t *testing.T, serverBin string, extraArgs ...string) *runningServer {
	t.Helper()
	return startServerInDir(t, serverBin, t.TempDir(), "127.0.0.1:0", nil, false, extraArgs...)
}

func startServerInDir(t *testing.T, serverBin, dataDir, listenAddr string, extraEnv []string, omitPublicHostFlag bool, extraArgs ...string) *runningServer {
	t.Helper()
	dbPath := filepath.Join(dataDir, "kvp_server.db")
	keyPath := filepath.Join(dataDir, "kvp_server.key.json")

	ctx, cancel := context.WithCancel(context.Background())
	args := []string{
		"-listen", listenAddr,
		"-db", dbPath,
		"-key", keyPath,
	}
	if !omitPublicHostFlag {
		args = append(args, "-public-host", "127.0.0.1")
	}
	args = append(args, extraArgs...)

	cmd := exec.CommandContext(ctx, serverBin, args...)
	if len(extraEnv) > 0 {
		baseEnv := os.Environ()
		filtered := make([]string, 0, len(baseEnv)+len(extraEnv))
		for _, entry := range baseEnv {
			if !strings.HasPrefix(strings.ToUpper(entry), "KVP_PUBLIC_HOST=") {
				filtered = append(filtered, entry)
			}
		}
		cmd.Env = append(filtered, extraEnv...)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		t.Fatalf("stderr pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatalf("stdout pipe: %v", err)
	}

	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start server: %v", err)
	}

	rs := &runningServer{
		cmd:       cmd,
		dataDir:   dataDir,
		dbPath:    dbPath,
		keyPath:   keyPath,
		cancel:    cancel,
		waitDone:  make(chan error, 1),
		serverBin: serverBin,
	}

	readyCh := make(chan struct{})
	var once sync.Once

	readPipe := func(r io.Reader, sideBuf *bytes.Buffer) {
		defer rs.pipeWg.Done()
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := sc.Text()
			rs.logMu.Lock()
			rs.logBuf.WriteString(line)
			rs.logBuf.WriteByte('\n')
			sideBuf.WriteString(line)
			sideBuf.WriteByte('\n')
			rs.logMu.Unlock()
			if m := listenLineRe.FindStringSubmatch(line); len(m) == 3 {
				if p, err := strconv.Atoi(m[1]); err == nil {
					rs.port = p
					rs.pkBase64 = m[2]
					once.Do(func() { close(readyCh) })
				}
			}
		}
	}
	rs.pipeWg.Add(2)
	go readPipe(stderr, &rs.stderrBuf)
	go readPipe(stdout, &rs.stdoutBuf)
	go func() {
		rs.pipeWg.Wait()
		rs.waitDone <- cmd.Wait()
	}()

	select {
	case <-readyCh:
	case <-time.After(10 * time.Second):
		rs.stop(t)
		t.Fatalf("server failed to become ready; logs:\n%s", rs.logs())
	}

	t.Cleanup(func() {
		rs.stop(t)
	})
	return rs
}

func (rs *runningServer) stop(t *testing.T) {
	t.Helper()
	if rs.cmd.Process != nil {
		_ = rs.cmd.Process.Signal(os.Interrupt)
	}
	select {
	case <-rs.waitDone:
	case <-time.After(1500 * time.Millisecond):
		rs.cancel()
		select {
		case <-rs.waitDone:
		case <-time.After(2 * time.Second):
		}
	}
}

func (rs *runningServer) logs() string {
	rs.logMu.Lock()
	defer rs.logMu.Unlock()
	return rs.logBuf.String()
}

func (rs *runningServer) stdoutLogs() string {
	rs.logMu.Lock()
	defer rs.logMu.Unlock()
	return rs.stdoutBuf.String()
}

func (rs *runningServer) stderrLogs() string {
	rs.logMu.Lock()
	defer rs.logMu.Unlock()
	return rs.stderrBuf.String()
}

func (rs *runningServer) kvpURL() string {
	return fmt.Sprintf("kvp://127.0.0.1:%d?pk=%s", rs.port, rs.pkBase64)
}

func (rs *runningServer) kvpURLWithHost(host string) string {
	return fmt.Sprintf("kvp://%s:%d?pk=%s", host, rs.port, rs.pkBase64)
}

func (rs *runningServer) kvpURLWithPort(port int) string {
	return fmt.Sprintf("kvp://127.0.0.1:%d?pk=%s", port, rs.pkBase64)
}

func (rs *runningServer) createInvite(t *testing.T, role string, maxUses int) string {
	t.Helper()
	cmd := exec.Command(rs.serverBin,
		"-db", rs.dbPath,
		"-key", rs.keyPath,
		"-public-host", "127.0.0.1",
		"-public-port", strconv.Itoa(rs.port),
		"-create-invite",
		"-role", role,
		"-max-uses", strconv.Itoa(maxUses),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("create-invite failed: %v\n%s", err, string(out))
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "kvp://") {
			return line
		}
	}
	t.Fatalf("no kvp:// URL in create-invite output: %s", string(out))
	return ""
}

type botProcess struct {
	cmd     *exec.Cmd
	outBuf  bytes.Buffer
	outMu   sync.Mutex
	done    chan error
	welcome chan string
}

func startBot(t *testing.T, botBin, envPath string, args ...string) *botProcess {
	t.Helper()
	cmd := exec.Command(botBin, args...)
	env := os.Environ()
	filtered := make([]string, 0, len(env)+2)
	for _, e := range env {
		if !strings.HasPrefix(strings.ToUpper(e), "PATH=") {
			filtered = append(filtered, e)
		}
	}
	filtered = append(filtered, "PATH="+envPath)
	filtered = append(filtered, "ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:exitcode=77")
	cmd.Env = filtered

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("bot stdout: %v", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("bot stderr: %v", err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start bot: %v", err)
	}

	bp := &botProcess{
		cmd:     cmd,
		done:    make(chan error, 1),
		welcome: make(chan string, 1),
	}

	var wg sync.WaitGroup
	wg.Add(2)
	readFn := func(r io.Reader) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := sc.Text()
			bp.outMu.Lock()
			bp.outBuf.WriteString(line)
			bp.outBuf.WriteByte('\n')
			bp.outMu.Unlock()
			if strings.HasPrefix(line, "WELCOME ") {
				select {
				case bp.welcome <- line:
				default:
				}
			}
		}
	}
	go readFn(stdout)
	go readFn(stderr)
	go func() {
		wg.Wait()
		bp.done <- cmd.Wait()
	}()
	return bp
}

func (bp *botProcess) output() string {
	bp.outMu.Lock()
	defer bp.outMu.Unlock()
	return bp.outBuf.String()
}

func (bp *botProcess) waitWelcome(t *testing.T, timeout time.Duration) string {
	t.Helper()
	select {
	case line := <-bp.welcome:
		return line
	case err := <-bp.done:
		t.Fatalf("bot exited before WELCOME (err=%v):\n%s", err, bp.output())
		return ""
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for WELCOME; output:\n%s", bp.output())
		return ""
	}
}

func (bp *botProcess) waitDone(timeout time.Duration) (int, string, error) {
	select {
	case err := <-bp.done:
		exitCode := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				exitCode = ee.ExitCode()
			} else {
				exitCode = -1
			}
		}
		return exitCode, bp.output(), err
	case <-time.After(timeout):
		_ = bp.cmd.Process.Kill()
		<-bp.done
		return -2, bp.output(), fmt.Errorf("bot timed out after %v", timeout)
	}
}

func runBot(t *testing.T, botBin, envPath string, timeout time.Duration, args ...string) (int, string) {
	t.Helper()
	bp := startBot(t, botBin, envPath, args...)
	code, out, _ := bp.waitDone(timeout)
	return code, out
}

func parseKV(s, key string) (string, bool) {
	re := regexp.MustCompile(regexp.QuoteMeta(key) + `=([^\s\r\n]+)`)
	m := re.FindStringSubmatch(s)
	if len(m) != 2 {
		return "", false
	}
	return m[1], true
}

func parseKVInt(t *testing.T, s, key string) int64 {
	t.Helper()
	v, ok := parseKV(s, key)
	if !ok {
		t.Fatalf("missing key %q in:\n%s", key, s)
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		t.Fatalf("invalid int for %q=%q: %v", key, v, err)
	}
	return n
}

func parseKVFloat(t *testing.T, s, key string) float64 {
	t.Helper()
	v, ok := parseKV(s, key)
	if !ok {
		t.Fatalf("missing key %q in:\n%s", key, s)
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		t.Fatalf("invalid float for %q=%q: %v", key, v, err)
	}
	return f
}

// -----------------------------------------------------------------------------
// UDP Proxy with configurable packet loss, uniform jitter, and wire capture
// -----------------------------------------------------------------------------
type capturedPkt struct {
	c2s  bool
	data []byte
}

type udpProxy struct {
	front      *net.UDPConn
	serverAddr *net.UDPAddr
	lossRate   float64
	maxJitter  time.Duration
	chaosVoice bool // apply loss/jitter strictly to live Voice (0x20)

	stopCh chan struct{}
	wg     sync.WaitGroup

	mu        sync.Mutex
	clients   map[string]*proxyPeer
	captured  []capturedPkt
	dropped   atomic.Int64
	forwarded atomic.Int64
	piggyWire atomic.Int64
}

type proxyPeer struct {
	clientAddr *net.UDPAddr
	upstream   *net.UDPConn
}

func startUdpProxy(t *testing.T, serverPort int, lossRate float64, maxJitter time.Duration, chaosVoice bool) *udpProxy {
	t.Helper()
	srvAddr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", serverPort))
	if err != nil {
		t.Fatalf("resolve server addr: %v", err)
	}
	laddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	front, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}

	p := &udpProxy{
		front:      front,
		serverAddr: srvAddr,
		lossRate:   lossRate,
		maxJitter:  maxJitter,
		chaosVoice: chaosVoice,
		stopCh:     make(chan struct{}),
		clients:    make(map[string]*proxyPeer),
	}

	p.wg.Add(1)
	go p.readFront()

	t.Cleanup(func() { p.close() })
	return p
}

func (p *udpProxy) port() int {
	return p.front.LocalAddr().(*net.UDPAddr).Port
}

func (p *udpProxy) close() {
	select {
	case <-p.stopCh:
		return
	default:
		close(p.stopCh)
	}
	_ = p.front.Close()
	p.mu.Lock()
	for _, peer := range p.clients {
		_ = peer.upstream.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *udpProxy) shouldImpair(pkt []byte) bool {
	if !p.chaosVoice || len(pkt) == 0 {
		return false
	}
	return pkt[0] == 0x20
}

func (p *udpProxy) sendWithImpairment(rng *rand.Rand, pkt []byte, c2s bool, sendFn func([]byte)) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)

	p.mu.Lock()
	if len(p.captured) < 4000 {
		p.captured = append(p.captured, capturedPkt{c2s: c2s, data: cp})
	}
	p.mu.Unlock()

	if cp[0] == 0x20 && len(cp) >= 2 && (cp[1]&0x08) != 0 {
		p.piggyWire.Add(1)
	}

	if p.shouldImpair(cp) {
		if p.lossRate > 0 && rng.Float64() < p.lossRate {
			p.dropped.Add(1)
			return
		}
		if p.maxJitter > 0 {
			delay := time.Duration(rng.Int63n(int64(p.maxJitter) + 1))
			if delay > 0 {
				time.AfterFunc(delay, func() {
					select {
					case <-p.stopCh:
						return
					default:
						p.forwarded.Add(1)
						sendFn(cp)
					}
				})
				return
			}
		}
	}
	p.forwarded.Add(1)
	sendFn(cp)
}

func (p *udpProxy) readFront() {
	defer p.wg.Done()
	rng := rand.New(rand.NewSource(42))
	buf := make([]byte, 2048)
	for {
		n, caddr, err := p.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		key := caddr.String()
		p.mu.Lock()
		peer, ok := p.clients[key]
		if !ok {
			up, err := net.DialUDP("udp4", nil, p.serverAddr)
			if err != nil {
				p.mu.Unlock()
				continue
			}
			peer = &proxyPeer{clientAddr: caddr, upstream: up}
			p.clients[key] = peer
			p.wg.Add(1)
			go p.readUpstream(peer, rng.Int63())
		}
		p.mu.Unlock()

		p.sendWithImpairment(rng, buf[:n], true, func(b []byte) {
			_, _ = peer.upstream.Write(b)
		})
	}
}

func (p *udpProxy) readUpstream(peer *proxyPeer, seed int64) {
	defer p.wg.Done()
	rng := rand.New(rand.NewSource(seed))
	buf := make([]byte, 2048)
	for {
		n, err := peer.upstream.Read(buf)
		if err != nil {
			return
		}
		p.sendWithImpairment(rng, buf[:n], false, func(b []byte) {
			_, _ = p.front.WriteToUDP(b, peer.clientAddr)
		})
	}
}

func (p *udpProxy) snapshotCaptured() []capturedPkt {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]capturedPkt, len(p.captured))
	copy(out, p.captured)
	return out
}

// =============================================================================
// Scenario 0: First-run Admin invite bootstrap (KVP_PUBLIC_HOST + stdout + file)
//             -> headless bot gets Admin perms -> restart deletes invite file
// =============================================================================
func TestE2E_FirstRunAdminInviteBootstrapAndRestart(t *testing.T) {
	srvBin, botBin, envPath := resolvePaths(t, false, false)
	dataDir := t.TempDir()
	inviteFilePath := filepath.Join(dataDir, "first_admin_invite.txt")

	// 1. Start server on an empty data-dir with KVP_PUBLIC_HOST=localhost (no -public-host flag, dual-stack :0)
	srv1 := startServerInDir(t, srvBin, dataDir, ":0", []string{"KVP_PUBLIC_HOST=localhost"}, true, "-auth-mode", "invite_only")

	rawInviteBytes, err := os.ReadFile(inviteFilePath)
	if err != nil {
		t.Fatalf("expected %s to exist on first run: %v", inviteFilePath, err)
	}
	inviteURL := strings.TrimSpace(string(rawInviteBytes))
	expectedPrefix := fmt.Sprintf("kvp://localhost:%d?pk=%s&inv=", srv1.port, srv1.pkBase64)
	if !strings.HasPrefix(inviteURL, expectedPrefix) {
		t.Fatalf("unexpected invite URL in %s: got %q, want prefix %q", inviteFilePath, inviteURL, expectedPrefix)
	}

	// Wait briefly for stdout pipe goroutine to flush the banner written right before stderr listen line.
	deadline := time.Now().Add(2 * time.Second)
	var stdoutText string
	for time.Now().Before(deadline) {
		stdoutText = srv1.stdoutLogs()
		if strings.Contains(stdoutText, "KESTREL VOICE FIRST-RUN ADMIN INVITE") && strings.Contains(stdoutText, inviteURL) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(stdoutText, "KESTREL VOICE FIRST-RUN ADMIN INVITE") || !strings.Contains(stdoutText, inviteURL) {
		t.Fatalf("expected stdout banner containing %q, got:\n%s\nstderr:\n%s", inviteURL, stdoutText, srv1.stderrLogs())
	}

	// 2. Connect headless kvp_bot.exe using the exact URL from first_admin_invite.txt
	adminCfg := t.TempDir()
	code, out := runBot(t, botBin, envPath, 15*time.Second,
		"--url", inviteURL,
		"--config-dir", adminCfg,
		"--nick", "FirstBootstrapAdmin",
		"--duration-ms", "400",
	)
	if code != 0 {
		t.Fatalf("bootstrap admin bot failed (code=%d):\n%s", code, out)
	}
	uid := parseKVInt(t, out, "user_id")
	perms := parseKVInt(t, out, "perms")
	if perms != 0x7F {
		t.Fatalf("expected Admin permissions 0x7F (127), got %d (0x%x)\n%s", perms, perms, out)
	}

	// Single-use invite must not allow a second user to register
	codeReuse, outReuse := runBot(t, botBin, envPath, 10*time.Second,
		"--url", inviteURL,
		"--config-dir", t.TempDir(),
		"--nick", "SecondUserShouldFail",
		"--duration-ms", "300",
	)
	if codeReuse == 0 {
		t.Fatalf("expected single-use bootstrap invite reuse to fail, but succeeded:\n%s", outReuse)
	}

	// 3. Stop and restart server on the exact same data-dir
	srv1.stop(t)
	srv2 := startServerInDir(t, srvBin, dataDir, ":0", []string{"KVP_PUBLIC_HOST=localhost"}, true, "-auth-mode", "invite_only")

	// Wait briefly to ensure stdout/stderr pipes drained startup output
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(inviteFilePath); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be deleted after restart with registered admin, stat err=%v", inviteFilePath, err)
	}
	if s2Out := srv2.stdoutLogs(); strings.Contains(s2Out, "KESTREL VOICE FIRST-RUN ADMIN INVITE") || strings.Contains(s2Out, "kvp://") {
		t.Fatalf("expected no new invite banner on restart, got stdout:\n%s", s2Out)
	}
	if s2Err := srv2.stderrLogs(); strings.Contains(s2Err, "First-run Admin invite generated") {
		t.Fatalf("expected no invite generation log on restart, got stderr:\n%s", s2Err)
	}

	// Registered admin can reconnect to the restarted server without inv=
	codeRelogin, outRelogin := runBot(t, botBin, envPath, 15*time.Second,
		"--url", srv2.kvpURLWithHost("localhost"),
		"--config-dir", adminCfg,
		"--nick", "FirstBootstrapAdmin",
		"--duration-ms", "400",
	)
	if codeRelogin != 0 {
		t.Fatalf("admin relogin after restart failed (code=%d):\n%s", codeRelogin, outRelogin)
	}
	if uid2 := parseKVInt(t, outRelogin, "user_id"); uid2 != uid {
		t.Fatalf("expected same admin user_id=%d after restart, got %d", uid, uid2)
	}
	if perms2 := parseKVInt(t, outRelogin, "perms"); perms2 != 0x7F {
		t.Fatalf("expected Admin permissions 0x7F (127) after restart, got %d", perms2)
	}

	t.Logf("PASS Scenario 0: first-run Admin invite %s -> uid=%d perms=0x%x -> restart deleted %s and suppressed regeneration",
		inviteURL, uid, perms, filepath.Base(inviteFilePath))
}

// =============================================================================
// Scenario 1: kvp:// registration -> re-login without invite -> Recovery Key
// =============================================================================
func TestE2E_InviteRegistrationReloginAndRecovery(t *testing.T) {
	srvBin, botBin, envPath := resolvePaths(t, false, false)
	srv := startServer(t, srvBin, "-auth-mode", "invite_only")

	inviteURL := srv.createInvite(t, "Admin", 1)
	cfg1 := t.TempDir()

	// 1. First registration with kvp://...?inv=... + export recovery key
	code, out := runBot(t, botBin, envPath, 15*time.Second,
		"--url", inviteURL,
		"--config-dir", cfg1,
		"--nick", "AlphaPilot",
		"--export-rk",
		"--duration-ms", "400",
	)
	if code != 0 {
		t.Fatalf("registration bot failed (code=%d):\n%s", code, out)
	}
	uid1 := parseKVInt(t, out, "user_id")
	rk, ok := parseKV(out, "RECOVERY_KEY")
	if !ok || !recoveryKeyRe.MatchString(rk) {
		t.Fatalf("expected 14-group Base32 RECOVERY_KEY, got %q\n%s", rk, out)
	}

	// 2. Re-login WITHOUT inv= parameter using existing configDir
	code, out2 := runBot(t, botBin, envPath, 15*time.Second,
		"--url", srv.kvpURL(),
		"--config-dir", cfg1,
		"--nick", "AlphaPilot",
		"--duration-ms", "400",
	)
	if code != 0 {
		t.Fatalf("relogin without invite failed (code=%d):\n%s", code, out2)
	}
	uid2 := parseKVInt(t, out2, "user_id")
	if uid2 != uid1 {
		t.Fatalf("expected same user_id=%d on relogin, got %d", uid1, uid2)
	}

	// 3. Profile recovery via Recovery Key in a brand-new configDir, still without inv=
	cfgRecovered := t.TempDir()
	code, out3 := runBot(t, botBin, envPath, 15*time.Second,
		"--url", srv.kvpURL(),
		"--config-dir", cfgRecovered,
		"--nick", "AlphaPilotRestored",
		"--recovery-key", rk,
		"--duration-ms", "400",
	)
	if code != 0 {
		t.Fatalf("recovery login failed (code=%d):\n%s", code, out3)
	}
	uid3 := parseKVInt(t, out3, "user_id")
	if uid3 != uid1 {
		t.Fatalf("expected restored user_id=%d, got %d", uid1, uid3)
	}
	t.Logf("PASS Scenario 1: uid=%d registered via kvp://, relogged without inv, recovered via %s...", uid1, rk[:19])
}

// =============================================================================
// Scenario 2: ERR_SESSION_REPLACED on duplicate login with same Ed25519 key
// =============================================================================
func TestE2E_SessionReplaced(t *testing.T) {
	srvBin, botBin, envPath := resolvePaths(t, false, false)
	srv := startServer(t, srvBin, "-auth-mode", "open")

	cfgA := t.TempDir()
	cfgB := t.TempDir()

	// Pre-register cfgA and export its Recovery Key (32-byte Ed25519 seed)
	code, outInit := runBot(t, botBin, envPath, 15*time.Second,
		"--url", srv.kvpURL(),
		"--config-dir", cfgA,
		"--nick", "CloneUser",
		"--export-rk",
		"--duration-ms", "300",
	)
	if code != 0 {
		t.Fatalf("initial login failed (code=%d):\n%s", code, outInit)
	}
	rk, ok := parseKV(outInit, "RECOVERY_KEY")
	if !ok || !recoveryKeyRe.MatchString(rk) {
		t.Fatalf("missing RECOVERY_KEY:\n%s", outInit)
	}

	// Start Bot A (keeps session open up to 5s unless replaced)
	botA := startBot(t, botBin, envPath,
		"--url", srv.kvpURL(),
		"--config-dir", cfgA,
		"--nick", "CloneUser",
		"--duration-ms", "5000",
	)
	wA := botA.waitWelcome(t, 10*time.Second)
	uidA := parseKVInt(t, wA, "user_id")

	// Start Bot B using the exact same Ed25519 identity restored from Recovery Key
	codeB, outB := runBot(t, botBin, envPath, 15*time.Second,
		"--url", srv.kvpURL(),
		"--config-dir", cfgB,
		"--nick", "CloneUser",
		"--recovery-key", rk,
		"--duration-ms", "600",
	)
	if codeB != 0 {
		t.Fatalf("bot B login failed (code=%d):\n%s", codeB, outB)
	}
	uidB := parseKVInt(t, outB, "user_id")
	if uidB != uidA {
		t.Fatalf("expected same user_id=%d, got %d", uidA, uidB)
	}

	codeA, outA, _ := botA.waitDone(10 * time.Second)
	// kvp_bot returns 10 specifically when ErrorCode::SessionReplaced (code 7) was observed
	if codeA != 10 {
		t.Fatalf("expected bot A exit code 10 (ERR_SESSION_REPLACED), got %d:\n%s", codeA, outA)
	}
	if !strings.Contains(outA, "ERROR code=7 ") {
		t.Fatalf("expected ERROR code=7 in bot A output:\n%s", outA)
	}
	t.Logf("PASS Scenario 2: uid=%d old session evicted with ERR_SESSION_REPLACED (code=7)", uidA)
}

// =============================================================================
// Scenario 3: 10 bots + UDP proxy (15% loss, 60ms jitter) -> Piggyback + Race + ASan
// =============================================================================
func TestE2E_10BotsChaosProxyPiggyback_RaceAndASan(t *testing.T) {
	srvRaceBin, botAsanBin, envPath := resolvePaths(t, true, true)
	srv := startServer(t, srvRaceBin, "-auth-mode", "open")

	proxy := startUdpProxy(t, srv.port, 0.15, 60*time.Millisecond, true)
	proxyURL := srv.kvpURLWithPort(proxy.port())

	const numBots = 10
	bots := make([]*botProcess, numBots)
	for i := 0; i < numBots; i++ {
		cfg := t.TempDir()
		bots[i] = startBot(t, botAsanBin, envPath,
			"--url", proxyURL,
			"--config-dir", cfg,
			"--nick", fmt.Sprintf("ChaosBot%02d", i+1),
			"--talk",
			"--preset", strconv.Itoa(i%4),
			"--tone-hz", fmt.Sprintf("%.1f", 300.0+float64(i)*35.0),
			"--duration-ms", "5500",
		)
	}

	var piggybackBots int
	var totalRxVoice, totalRxPiggyback int64
	for i, bp := range bots {
		code, out, err := bp.waitDone(25 * time.Second)
		if code != 0 || err != nil {
			t.Fatalf("bot %d failed under ASan (code=%d, err=%v):\n%s", i, code, err, out)
		}
		if strings.Contains(out, "AddressSanitizer") {
			t.Fatalf("ASan violation detected in bot %d:\n%s", i, out)
		}
		rxV := parseKVInt(t, out, "rx_voice")
		rxP := parseKVInt(t, out, "rx_piggyback")
		maxAL := parseKVInt(t, out, "max_antiloss")
		maxLoss := parseKVFloat(t, out, "max_rx_loss_pct")
		totalRxVoice += rxV
		totalRxPiggyback += rxP
		if maxAL >= 2 && rxP > 0 {
			piggybackBots++
		}
		t.Logf("bot[%02d]: rx_voice=%d rx_piggyback=%d max_rx_loss=%.1f%% max_antiloss=%d",
			i+1, rxV, rxP, maxLoss, maxAL)
	}

	if piggybackBots < 8 {
		t.Fatalf("expected >=8/10 bots to transition to Piggyback (max_antiloss=2 & rx_piggyback>0), got %d", piggybackBots)
	}
	if proxy.piggyWire.Load() == 0 {
		t.Fatalf("expected Piggyback flag (0x08) on wire Voice packets, saw 0")
	}

	srv.stop(t)
	if strings.Contains(srv.logs(), "WARNING: DATA RACE") {
		t.Fatalf("Go race detector reported DATA RACE:\n%s", srv.logs())
	}
	t.Logf("PASS Scenario 3: 10 ASan bots + race server passed | dropped=%d forwarded=%d wire_piggyback=%d rx_voice=%d rx_piggyback=%d",
		proxy.dropped.Load(), proxy.forwarded.Load(), proxy.piggyWire.Load(), totalRxVoice, totalRxPiggyback)
}

// =============================================================================
// Scenario 4: Roaming with UDP port change (< 100 ms)
// =============================================================================
func TestE2E_RoamingPortChangeUnder100ms(t *testing.T) {
	srvBin, botBin, envPath := resolvePaths(t, false, false)
	srv := startServer(t, srvBin, "-auth-mode", "open")

	talker := startBot(t, botBin, envPath,
		"--url", srv.kvpURL(),
		"--config-dir", t.TempDir(),
		"--nick", "RoamTalker",
		"--talk",
		"--duration-ms", "4500",
	)
	talker.waitWelcome(t, 10*time.Second)

	code, out := runBot(t, botBin, envPath, 15*time.Second,
		"--mode", "roam-probe",
		"--url", srv.kvpURL(),
		"--config-dir", t.TempDir(),
		"--nick", "RoamProbe",
	)
	if code != 0 {
		t.Fatalf("roam-probe failed (code=%d):\n%s", code, out)
	}

	epBefore, _ := parseKV(out, "ep_before")
	epAfter, _ := parseKV(out, "ep_after")
	pongMs := parseKVFloat(t, out, "pong_ms")
	voiceRecoverMs := parseKVFloat(t, out, "voice_recover_ms")

	if epBefore == "" || epAfter == "" || epBefore == epAfter {
		t.Fatalf("expected UDP port change on rebind, got before=%q after=%q", epBefore, epAfter)
	}
	if pongMs >= 100.0 || voiceRecoverMs >= 100.0 {
		t.Fatalf("expected roam recovery < 100 ms, got pong=%.3f ms voice_recover=%.3f ms", pongMs, voiceRecoverMs)
	}

	_, _, _ = talker.waitDone(10 * time.Second)
	t.Logf("PASS Scenario 4: endpoint migrated %s -> %s | RoamPong=%.3f ms | VoiceRecover=%.3f ms",
		epBefore, epAfter, pongMs, voiceRecoverMs)
}

// =============================================================================
// Scenario 5: Kick member + ROOM_REKEY (old RoomKey fails to decrypt new Voice)
// =============================================================================
func TestE2E_KickAndRoomRekey(t *testing.T) {
	srvBin, botBin, envPath := resolvePaths(t, false, false)
	srv := startServer(t, srvBin, "-auth-mode", "invite_only")

	adminInvite := srv.createInvite(t, "Admin", 1)
	probeInvite := srv.createInvite(t, "Member", 1)
	targetInvite := srv.createInvite(t, "Member", 1)

	probe := startBot(t, botBin, envPath,
		"--mode", "rekey-probe",
		"--url", probeInvite,
		"--config-dir", t.TempDir(),
		"--nick", "RekeyObserver",
		"--duration-ms", "6000",
	)
	probe.waitWelcome(t, 10*time.Second)

	target := startBot(t, botBin, envPath,
		"--url", targetInvite,
		"--config-dir", t.TempDir(),
		"--nick", "KickTarget",
		"--talk",
		"--duration-ms", "5000",
	)
	wTarget := target.waitWelcome(t, 10*time.Second)
	targetUID := parseKVInt(t, wTarget, "user_id")

	// Admin connects, kicks targetUID, and talks on the rekeyed epoch-2 roomKey
	codeAdmin, outAdmin := runBot(t, botBin, envPath, 15*time.Second,
		"--url", adminInvite,
		"--config-dir", t.TempDir(),
		"--nick", "RoomAdmin",
		"--kick-user", strconv.FormatInt(targetUID, 10),
		"--talk",
		"--duration-ms", "2200",
	)
	if codeAdmin != 0 {
		t.Fatalf("admin bot failed (code=%d):\n%s", codeAdmin, outAdmin)
	}

	codeProbe, outProbe, errProbe := probe.waitDone(10 * time.Second)
	if codeProbe != 0 || errProbe != nil {
		t.Fatalf("rekey-probe failed (code=%d, err=%v):\n%s", codeProbe, errProbe, outProbe)
	}
	if parseKVInt(t, outProbe, "got_rekey") != 1 ||
		parseKVInt(t, outProbe, "old_key_rejected") != 1 ||
		parseKVInt(t, outProbe, "new_key_accepted") != 1 {
		t.Fatalf("rekey verification invariant failed:\n%s", outProbe)
	}
	newEpoch := parseKVInt(t, outProbe, "new_epoch")

	// Target must have been disconnected with ErrorCode::PermissionDenied (code=9) on kick
	_, outTarget, _ := target.waitDone(10 * time.Second)
	if !strings.Contains(outTarget, "ERROR code=9 ") {
		t.Fatalf("expected kicked target to receive ERROR code=9, got:\n%s", outTarget)
	}

	t.Logf("PASS Scenario 5: kicked user_id=%d -> ROOM_REKEY epoch=%d | old_key_rejected=1 new_key_accepted=1", targetUID, newEpoch)
}

// =============================================================================
// Scenario 6: Header Masking enabled packet dump verification
// =============================================================================
func TestE2E_HeaderMaskingPacketDump(t *testing.T) {
	srvBin, botBin, envPath := resolvePaths(t, false, false)
	srv := startServer(t, srvBin, "-auth-mode", "open", "-enable-header-masking=true")

	proxy := startUdpProxy(t, srv.port, 0, 0, false)
	maskedURL := srv.kvpURLWithPort(proxy.port())

	b1 := startBot(t, botBin, envPath,
		"--url", maskedURL,
		"--config-dir", t.TempDir(),
		"--nick", "MaskAlice",
		"--header-masking",
		"--talk",
		"--duration-ms", "1500",
	)
	b2 := startBot(t, botBin, envPath,
		"--url", maskedURL,
		"--config-dir", t.TempDir(),
		"--nick", "MaskBob",
		"--header-masking",
		"--talk",
		"--duration-ms", "1500",
	)

	c1, o1, _ := b1.waitDone(15 * time.Second)
	c2, o2, _ := b2.waitDone(15 * time.Second)
	if c1 != 0 || c2 != 0 {
		t.Fatalf("masked bots failed (c1=%d c2=%d):\n%s\n%s", c1, c2, o1, o2)
	}
	if parseKVInt(t, o1, "rx_voice") == 0 || parseKVInt(t, o2, "rx_voice") == 0 {
		t.Fatalf("expected bidirectional voice under header masking:\n%s\n%s", o1, o2)
	}

	// Derive k_mask = BLAKE2b-256("KVP-HDR-MASK-v1" || S_pub) per docs/protocol.md 2.1
	sPub, err := base64.RawURLEncoding.DecodeString(srv.pkBase64)
	if err != nil || len(sPub) != 32 {
		t.Fatalf("decode server static pubkey %q: %v", srv.pkBase64, err)
	}
	kMaskInput := append([]byte("KVP-HDR-MASK-v1"), sPub...)
	kMask := blake2b.Sum256(kMaskInput)

	validTypes := map[byte]bool{
		0x01: true, 0x03: true, 0x04: true,
		0x10: true, 0x11: true, 0x12: true,
		0x20: true, 0x30: true,
	}

	pkts := proxy.snapshotCaptured()
	if len(pkts) < 20 {
		t.Fatalf("expected >= 20 captured UDP packets, got %d", len(pkts))
	}

	var maskedDiffers, voiceUnmasked int
	var dumpSample []string
	for _, p := range pkts {
		if len(p.data) < 38 || len(p.data) > 1200 {
			t.Fatalf("invalid UDP packet length %d (spec: [38..1200])", len(p.data))
		}
		h, err := blake2b.New256(kMask[:])
		if err != nil {
			t.Fatalf("blake2b.New256: %v", err)
		}
		end := 34
		if len(p.data) < end {
			end = len(p.data)
		}
		h.Write(p.data[2:end])
		mask := h.Sum(nil)

		plainType := p.data[0] ^ mask[0]
		plainFlags := p.data[1] ^ mask[1]
		if !validTypes[plainType] {
			t.Fatalf("unmasked packet type 0x%02x (wire 0x%02x) is invalid!", plainType, p.data[0])
		}
		if p.data[0] != plainType {
			maskedDiffers++
		}
		if plainType == 0x20 {
			voiceUnmasked++
		}
		if len(dumpSample) < 5 {
			dir := "C2S"
			if !p.c2s {
				dir = "S2C"
			}
			dumpSample = append(dumpSample, fmt.Sprintf("%s len=%d wire[0..7]=%s -> unmasked=[0x%02x,0x%02x]",
				dir, len(p.data), hex.EncodeToString(p.data[:8]), plainType, plainFlags))
		}
	}

	if maskedDiffers == 0 || voiceUnmasked == 0 {
		t.Fatalf("header masking verification failed: maskedDiffers=%d voiceUnmasked=%d", maskedDiffers, voiceUnmasked)
	}
	t.Logf("PASS Scenario 6: %d captured packets unmasked cleanly (%d wire[0] obfuscated, %d voice);\n  %s",
		len(pkts), maskedDiffers, voiceUnmasked, strings.Join(dumpSample, "\n  "))
}
