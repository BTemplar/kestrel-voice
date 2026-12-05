package e2e_test

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type interactiveProbe struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	outBuf  bytes.Buffer
	outMu   sync.Mutex
	done    chan struct{}
	waitErr error
	welcome chan string
}

func startInteractiveProbe(t *testing.T, probeBin, envPath string, args ...string) *interactiveProbe {
	t.Helper()
	cmd := exec.Command(probeBin, args...)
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

	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("probe stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("probe stdout pipe: %v", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatalf("probe stderr pipe: %v", err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatalf("start probe: %v", err)
	}

	ip := &interactiveProbe{
		cmd:     cmd,
		stdin:   stdin,
		done:    make(chan struct{}),
		welcome: make(chan string, 1),
	}

	var wg sync.WaitGroup
	wg.Add(2)
	readFn := func(r io.Reader) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			line := sc.Text()
			ip.outMu.Lock()
			ip.outBuf.WriteString(line)
			ip.outBuf.WriteByte('\n')
			ip.outMu.Unlock()
			if strings.HasPrefix(line, "WELCOME ") {
				select {
				case ip.welcome <- line:
				default:
				}
			}
		}
	}
	go readFn(stdout)
	go readFn(stderr)
	go func() {
		wg.Wait()
		ip.waitErr = cmd.Wait()
		close(ip.done)
	}()

	t.Cleanup(func() {
		_ = ip.stdin.Close()
		select {
		case <-ip.done:
		case <-time.After(1500 * time.Millisecond):
			if ip.cmd.Process != nil {
				_ = ip.cmd.Process.Kill()
			}
			<-ip.done
		}
	})

	return ip
}

func (ip *interactiveProbe) output() string {
	ip.outMu.Lock()
	defer ip.outMu.Unlock()
	return ip.outBuf.String()
}

func (ip *interactiveProbe) outputLen() int {
	ip.outMu.Lock()
	defer ip.outMu.Unlock()
	return ip.outBuf.Len()
}

func (ip *interactiveProbe) waitWelcome(t *testing.T, timeout time.Duration) string {
	t.Helper()
	select {
	case line := <-ip.welcome:
		return line
	case <-ip.done:
		t.Fatalf("probe exited before WELCOME (err=%v):\n%s", ip.waitErr, ip.output())
		return ""
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for WELCOME; output:\n%s", ip.output())
		return ""
	}
}

func (ip *interactiveProbe) sendCmd(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(ip.stdin, line+"\n"); err != nil {
		t.Fatalf("write stdin cmd %q: %v", line, err)
	}
}

func (ip *interactiveProbe) waitOutputSince(t *testing.T, since int, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out := ip.output()
		if len(out) > since {
			delta := out[since:]
			if strings.Contains(delta, substr) {
				return out
			}
		}
		select {
		case <-ip.done:
			t.Fatalf("probe exited (err=%v) while waiting for %q; output:\n%s", ip.waitErr, substr, ip.output())
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q since offset %d; output:\n%s", substr, since, ip.output())
	return ""
}

func (ip *interactiveProbe) waitPatternSince(t *testing.T, since int, re *regexp.Regexp, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out := ip.output()
		if len(out) > since {
			delta := out[since:]
			if m := re.FindString(delta); m != "" {
				return m
			}
		}
		select {
		case <-ip.done:
			t.Fatalf("probe exited (err=%v) while waiting for %s; output:\n%s", ip.waitErr, re.String(), ip.output())
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s since offset %d; output:\n%s", re.String(), since, ip.output())
	return ""
}

func (ip *interactiveProbe) quitAndWait(t *testing.T, timeout time.Duration) (int, string) {
	t.Helper()
	_, _ = io.WriteString(ip.stdin, "QUIT\n")
	_ = ip.stdin.Close()
	select {
	case <-ip.done:
		code := 0
		if ip.waitErr != nil {
			if ee, ok := ip.waitErr.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		return code, ip.output()
	case <-time.After(timeout):
		if ip.cmd.Process != nil {
			_ = ip.cmd.Process.Kill()
		}
		<-ip.done
		t.Fatalf("probe timed out on QUIT; output:\n%s", ip.output())
		return -2, ip.output()
	}
}

// =============================================================================
// CR-003 (Part 1): Unique nicknames (Cyrillic case-insensitive),
//   single-use invite preservation on NicknameTaken (13),
//   and 5-nickname limit per Ed25519 key (NicknameLimitReached = 14).
// =============================================================================
func TestE2E_CR003_UniqueNicknamesInvitePreservationAndLimit5(t *testing.T) {
	_, probeBin, probeEnvPath := resolveProbeBinary(t)
	serverBin, _, _ := resolvePaths(t, false, false)

	dataDir := t.TempDir()
	inviteFilePath := filepath.Join(dataDir, "first_admin_invite.txt")
	srv := startServerInDir(t, serverBin, dataDir, "127.0.0.1:0", nil, false, "-auth-mode", "invite_only")

	userACfg := t.TempDir()
	userBCfg := t.TempDir()

	// 1. User A registers with Cyrillic nickname "Командир" (slot #1 for A).
	codeA, outA := runBot(t, probeBin, probeEnvPath, 15*time.Second,
		"--config-dir", userACfg,
		"--nick", "Командир",
		"--restart-after-wizard",
		"--invite-file", inviteFilePath,
		"--dump-rooms",
		"--stay-ms", "200",
		"--timeout-ms", "6000",
	)
	if codeA != 0 || !strings.Contains(outA, "WELCOME user_id=1 ") {
		t.Fatalf("User A registration failed (code=%d):\n%s", codeA, outA)
	}

	// 2. User B with a DIFFERENT Ed25519 key attempts registration using a single-use invite
	//    and colliding Cyrillic nickname in lowercase ("командир").
	//    Must fail with NicknameTaken (13), and the single-use invite MUST NOT be consumed!
	singleUseInvite := srv.createInvite(t, "Member", 1)

	codeB1, outB1 := runBot(t, probeBin, probeEnvPath, 15*time.Second,
		"--config-dir", userBCfg,
		"--nick", "командир",
		"--url", singleUseInvite,
		"--timeout-ms", "6000",
	)
	if codeB1 != 5 || !strings.Contains(outB1, "ERROR code=13 ") {
		t.Fatalf("expected NicknameTaken (ERROR code=13, exit=5) for User B with 'командир', got code=%d:\n%s",
			codeB1, outB1)
	}
	if strings.Contains(outB1, "WELCOME ") {
		t.Fatalf("User B must not receive WELCOME on NicknameTaken:\n%s", outB1)
	}

	// 3. User B retries with the EXACT SAME single-use invite and a free nickname "Сокол" -> succeeds!
	codeB2, outB2 := runBot(t, probeBin, probeEnvPath, 15*time.Second,
		"--config-dir", userBCfg,
		"--nick", "Сокол",
		"--apply-nick",
		"--url", singleUseInvite,
		"--dump-rooms",
		"--stay-ms", "200",
		"--timeout-ms", "6000",
	)
	if codeB2 != 0 || !strings.Contains(outB2, "WELCOME user_id=2 ") {
		t.Fatalf("expected User B retry with preserved single-use invite and nick 'Сокол' to succeed, got code=%d:\n%s",
			codeB2, outB2)
	}

	// Confirm the single-use invite is now consumed after the successful registration.
	codeB3, outB3 := runBot(t, probeBin, probeEnvPath, 10*time.Second,
		"--config-dir", t.TempDir(),
		"--nick", "Лишний",
		"--url", singleUseInvite,
		"--timeout-ms", "5000",
	)
	if codeB3 != 5 || !strings.Contains(outB3, "ERROR code=5 ") {
		t.Fatalf("expected InviteExpiredOrUsed (ERROR code=5) on exhausted invite, got code=%d:\n%s", codeB3, outB3)
	}

	// 4. User A reconnects interactively and changes nickname 4 times (5 claimed nicknames total).
	probeA := startInteractiveProbe(t, probeBin, probeEnvPath,
		"--config-dir", userACfg,
		"--nick", "Командир",
		"--url", srv.kvpURL(),
		"--dump-rooms",
		"--stdin-cmds",
		"--timeout-ms", "6000",
	)
	probeA.waitWelcome(t, 8*time.Second)

	extraNicks := []string{"Снайпер", "Медик", "Штурм", "Сапёр"}
	for _, nick := range extraNicks {
		since := probeA.outputLen()
		probeA.sendCmd(t, "SET_NICK "+nick)
		re := regexp.MustCompile(fmt.Sprintf(`USER_UPDATED id=1 room=\d+ is_self=1 priority=[01] nick=%s\r?\n`, regexp.QuoteMeta(nick)))
		probeA.waitPatternSince(t, since, re, 5*time.Second)
	}

	// 5. Attempting a 6th new nickname must be rejected with NicknameLimitReached (14).
	sinceLimit := probeA.outputLen()
	probeA.sendCmd(t, "SET_NICK Разведчик")
	probeA.waitOutputSince(t, sinceLimit, "ERROR code=14 ", 5*time.Second)

	// Also verify live rename to User B's claimed nickname ("сокол") fails with NicknameTaken (13).
	sinceTaken := probeA.outputLen()
	probeA.sendCmd(t, "SET_NICK сокол")
	probeA.waitOutputSince(t, sinceTaken, "ERROR code=13 ", 5*time.Second)

	// 6. Switching back to any of the first 5 previously claimed nicknames succeeds.
	for _, oldNick := range []string{"Командир", "медик"} {
		sinceBack := probeA.outputLen()
		probeA.sendCmd(t, "SET_NICK "+oldNick)
		re := regexp.MustCompile(fmt.Sprintf(`USER_UPDATED id=1 room=\d+ is_self=1 priority=[01] nick=%s\r?\n`, regexp.QuoteMeta(oldNick)))
		probeA.waitPatternSince(t, sinceBack, re, 5*time.Second)
	}

	exitA, finalOutA := probeA.quitAndWait(t, 5*time.Second)
	if exitA != 0 {
		t.Fatalf("probeA exited with code %d:\n%s", exitA, finalOutA)
	}
	t.Logf("PASS CR-003 Nicknames: Cyrillic uniqueness (ERROR 13), invite preserved, 5-nick limit (ERROR 14), switch-back verified")
}

// =============================================================================
// CR-003 (Part 2): Priority Speaker
//   - Member gets PermissionDenied (9)
//   - Admin/Moderator sets isPrioritySpeaker=true -> USER_UPDATED broadcast
//   - Moving to another room resets isPrioritySpeaker=false automatically
// =============================================================================
func TestE2E_CR003_PrioritySpeakerAndRoomReset(t *testing.T) {
	_, probeBin, probeEnvPath := resolveProbeBinary(t)
	serverBin, _, _ := resolvePaths(t, false, false)

	dataDir := t.TempDir()
	inviteFilePath := filepath.Join(dataDir, "first_admin_invite.txt")
	srv := startServerInDir(t, serverBin, dataDir, "127.0.0.1:0", nil, false, "-auth-mode", "invite_only")

	adminCfg := t.TempDir()
	modCfg := t.TempDir()
	memberCfg := t.TempDir()

	// 1. Bootstrap Admin & create second room "Briefing".
	rawAdminInv, err := os.ReadFile(inviteFilePath)
	if err != nil {
		t.Fatalf("read first_admin_invite.txt: %v", err)
	}
	adminProbe := startInteractiveProbe(t, probeBin, probeEnvPath,
		"--config-dir", adminCfg,
		"--nick", "PSAdmin",
		"--url", strings.TrimSpace(string(rawAdminInv)),
		"--dump-rooms",
		"--stdin-cmds",
		"--timeout-ms", "6000",
	)
	welcomeAdm := adminProbe.waitWelcome(t, 8*time.Second)
	adminID := parseKVInt(t, welcomeAdm, "user_id")

	sinceRoom := adminProbe.outputLen()
	adminProbe.sendCmd(t, "CREATE_PERM_ROOM Briefing")
	adminProbe.waitOutputSince(t, sinceRoom, "name=Briefing", 5*time.Second)
	rooms := parseLastRoomSnapshot(adminProbe.output())
	var briefingRoomID int
	for _, r := range rooms {
		if r.name == "Briefing" {
			briefingRoomID = r.id
		}
	}
	if briefingRoomID <= 1 {
		t.Fatalf("expected Briefing room id > 1, got %+v", rooms)
	}

	// 2. Connect Moderator and Member into Lobby (room=1).
	modInvite := srv.createInvite(t, "Moderator", 1)
	memberInvite := srv.createInvite(t, "Member", 1)

	modProbe := startInteractiveProbe(t, probeBin, probeEnvPath,
		"--config-dir", modCfg,
		"--nick", "PSModerator",
		"--url", modInvite,
		"--dump-rooms",
		"--stdin-cmds",
		"--timeout-ms", "6000",
	)
	welcomeMod := modProbe.waitWelcome(t, 8*time.Second)
	modID := parseKVInt(t, welcomeMod, "user_id")

	memberProbe := startInteractiveProbe(t, probeBin, probeEnvPath,
		"--config-dir", memberCfg,
		"--nick", "PSMember",
		"--url", memberInvite,
		"--dump-rooms",
		"--stdin-cmds",
		"--timeout-ms", "6000",
	)
	welcomeMem := memberProbe.waitWelcome(t, 8*time.Second)
	memberID := parseKVInt(t, welcomeMem, "user_id")

	// Ensure Admin and Moderator see Member in Lobby before moderation actions.
	adminProbe.waitOutputSince(t, 0, fmt.Sprintf("id=%d room=1", memberID), 5*time.Second)
	modProbe.waitOutputSince(t, 0, fmt.Sprintf("id=%d room=1", memberID), 5*time.Second)

	// 3. Member gets PermissionDenied (code=9) when trying to set Priority Speaker on self or Moderator.
	sinceMemErr1 := memberProbe.outputLen()
	memberProbe.sendCmd(t, fmt.Sprintf("PRIORITY_ON %d", memberID))
	memberProbe.waitOutputSince(t, sinceMemErr1, "ERROR code=9 ", 5*time.Second)

	sinceMemErr2 := memberProbe.outputLen()
	memberProbe.sendCmd(t, fmt.Sprintf("PRIORITY_ON %d", modID))
	memberProbe.waitOutputSince(t, sinceMemErr2, "ERROR code=9 ", 5*time.Second)

	// Moderator cannot set Priority Speaker on higher-priority Admin (code=9).
	sinceModErr := modProbe.outputLen()
	modProbe.sendCmd(t, fmt.Sprintf("PRIORITY_ON %d", adminID))
	modProbe.waitOutputSince(t, sinceModErr, "ERROR code=9 ", 5*time.Second)

	// 4. Moderator grants Priority Speaker to Member -> all room participants receive USER_UPDATED priority=1.
	sinceAdmPrioOn := adminProbe.outputLen()
	sinceModPrioOn := modProbe.outputLen()
	sinceMemPrioOn := memberProbe.outputLen()
	modProbe.sendCmd(t, fmt.Sprintf("PRIORITY_ON %d", memberID))

	reMemPrioOnSelf := regexp.MustCompile(fmt.Sprintf(`USER_UPDATED id=%d room=1 is_self=1 priority=1 `, memberID))
	reMemPrioOnOther := regexp.MustCompile(fmt.Sprintf(`USER_UPDATED id=%d room=1 is_self=0 priority=1 `, memberID))
	memberProbe.waitPatternSince(t, sinceMemPrioOn, reMemPrioOnSelf, 5*time.Second)
	adminProbe.waitPatternSince(t, sinceAdmPrioOn, reMemPrioOnOther, 5*time.Second)
	modProbe.waitPatternSince(t, sinceModPrioOn, reMemPrioOnOther, 5*time.Second)

	// 5. Admin grants Priority Speaker to self -> Moderator & Member receive USER_UPDATED priority=1.
	sinceModAdmOn := modProbe.outputLen()
	sinceMemAdmOn := memberProbe.outputLen()
	adminProbe.sendCmd(t, fmt.Sprintf("PRIORITY_ON %d", adminID))

	reAdmPrioOn := regexp.MustCompile(fmt.Sprintf(`USER_UPDATED id=%d room=1 is_self=0 priority=1 `, adminID))
	modProbe.waitPatternSince(t, sinceModAdmOn, reAdmPrioOn, 5*time.Second)
	memberProbe.waitPatternSince(t, sinceMemAdmOn, reAdmPrioOn, 5*time.Second)

	// 6. Member moves to Briefing room -> isPrioritySpeaker MUST automatically reset to false (priority=0).
	sinceAdmReset := adminProbe.outputLen()
	sinceModReset := modProbe.outputLen()
	sinceMemReset := memberProbe.outputLen()
	memberProbe.sendCmd(t, fmt.Sprintf("JOIN_ROOM %d", briefingRoomID))

	reMemResetSelf := regexp.MustCompile(fmt.Sprintf(`USER_UPDATED id=%d room=%d is_self=1 priority=0 `, memberID, briefingRoomID))
	reMemResetOther := regexp.MustCompile(fmt.Sprintf(`USER_UPDATED id=%d room=%d is_self=0 priority=0 `, memberID, briefingRoomID))
	memberProbe.waitPatternSince(t, sinceMemReset, reMemResetSelf, 5*time.Second)
	adminProbe.waitPatternSince(t, sinceAdmReset, reMemResetOther, 5*time.Second)
	modProbe.waitPatternSince(t, sinceModReset, reMemResetOther, 5*time.Second)

	// 7. Admin disables Priority Speaker on self -> Moderator receives USER_UPDATED priority=0.
	sinceModAdmOff := modProbe.outputLen()
	adminProbe.sendCmd(t, fmt.Sprintf("PRIORITY_OFF %d", adminID))
	reAdmPrioOff := regexp.MustCompile(fmt.Sprintf(`USER_UPDATED id=%d room=1 is_self=0 priority=0 `, adminID))
	modProbe.waitPatternSince(t, sinceModAdmOff, reAdmPrioOff, 5*time.Second)

	for name, p := range map[string]*interactiveProbe{
		"admin":  adminProbe,
		"mod":    modProbe,
		"member": memberProbe,
	} {
		code, out := p.quitAndWait(t, 5*time.Second)
		if code != 0 {
			t.Fatalf("%s exited with code %d:\n%s", name, code, out)
		}
	}

	t.Logf("PASS CR-003 PrioritySpeaker: Member/Mod-on-Admin denied (code=9), Mod/Admin grant broadcast USER_UPDATED(priority=1), room move to Briefing(id=%d) reset priority=0",
		briefingRoomID)
}
