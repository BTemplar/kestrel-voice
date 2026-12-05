package e2e_test

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resolveProbeBinary(t *testing.T) (serverBin, probeBin, envPath string) {
	t.Helper()
	serverBin, _, envPath = resolvePaths(t, false, false)
	root := repoRoot(t)

	probeBin = os.Getenv("KVP_FACADE_PROBE_BIN")
	if probeBin == "" {
		probeBin = filepath.Join(root, "build-release", "load", "kvp_facade_probe.exe")
	}
	if _, err := os.Stat(probeBin); err != nil {
		t.Fatalf("facade probe binary not found at %s: %v", probeBin, err)
	}
	envPath = filepath.Dir(probeBin) + string(os.PathListSeparator) + envPath
	return serverBin, probeBin, envPath
}

func waitForNewLogSubstring(t *testing.T, srv *runningServer, beforeLen int, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		all := srv.logs()
		if len(all) > beforeLen {
			delta := all[beforeLen:]
			if strings.Contains(delta, substr) {
				return delta
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	all := srv.logs()
	if len(all) > beforeLen {
		return all[beforeLen:]
	}
	return ""
}

// =============================================================================
// Verification A (BUG-C4, CR-004): Public facade createVoiceCoreEngine() +
//   first_admin_invite.txt with spaces / CRLF / wrapped / quoted / banner-prefixed
//   kvp:// links + rejection of legacy vc:// links + wizard restart persistence.
// =============================================================================
func TestRepro_Facade_FirstAdminInviteAndWhitespace(t *testing.T) {
	serverBin, probeBin, envPath := resolveProbeBinary(t)
	dataDir := t.TempDir()
	inviteFilePath := filepath.Join(dataDir, "first_admin_invite.txt")

	srv := startServerInDir(t, serverBin, dataDir, "127.0.0.1:0", nil, false, "-auth-mode", "invite_only")

	rawBytes, err := os.ReadFile(inviteFilePath)
	if err != nil {
		t.Fatalf("read first_admin_invite.txt: %v", err)
	}
	cleanURL := strings.TrimSpace(string(rawBytes))

	t.Run("FirstAdminInviteWithSpacesAndCRLF_AndRestartPersistence", func(t *testing.T) {
		dirtyFile := filepath.Join(t.TempDir(), "pasted_invite.txt")
		// Simulate copying from stdout banner ("  kvp://...\r\n")
		if err := os.WriteFile(dirtyFile, []byte("  "+cleanURL+"  \r\n"), 0o600); err != nil {
			t.Fatalf("write dirty invite file: %v", err)
		}

		cfgDir := t.TempDir()
		code, out := runBot(t, probeBin, envPath, 15*time.Second,
			"--config-dir", cfgDir,
			"--nick", "GuiWizardUser",
			"--restart-after-wizard",
			"--invite-file", dirtyFile,
			"--timeout-ms", "6000",
		)
		if code != 0 {
			t.Fatalf("expected public facade connection with outer spaces+CRLF to succeed, got code=%d:\n%s", code, out)
		}
		if !strings.Contains(out, "WELCOME user_id=1 perms=127") {
			t.Fatalf("expected Admin WELCOME perms=127, got:\n%s", out)
		}
		t.Logf("PASS: createVoiceCoreEngine() wizard->restart->parseInviteLink(spaces+CRLF)->WELCOME:\n%s", strings.TrimSpace(out))
	})

	t.Run("WrappedQuotedAndBannerPrefixedLinks_ParseAndHandshakeSucceed", func(t *testing.T) {
		type variant struct {
			name string
			wrap func(url string) string
		}
		variants := []variant{
			{
				name: "wrapped_crlf",
				wrap: func(u string) string {
					mid := len(u) / 2
					return u[:mid] + "\r\n" + u[mid:]
				},
			},
			{
				name: "quoted",
				wrap: func(u string) string {
					return `"` + u + `"`
				},
			},
			{
				name: "angle_quoted",
				wrap: func(u string) string {
					return "<" + u + ">"
				},
			},
			{
				name: "banner_prefix",
				wrap: func(u string) string {
					return "Invite URL:\r\n  " + u + "\r\n"
				},
			},
		}

		for i, v := range variants {
			freshInvite := srv.createInvite(t, "Member", 1)
			candidate := v.wrap(freshInvite)
			code, out := runBot(t, probeBin, envPath, 10*time.Second,
				"--config-dir", t.TempDir(),
				"--nick", fmt.Sprintf("PastedUser%d", i+1),
				"--url", candidate,
				"--timeout-ms", "5000",
			)
			if code != 0 || !strings.Contains(out, "WELCOME user_id=") {
				t.Fatalf("%s: expected parsed kvp:// link to complete handshake (WELCOME), got code=%d:\n%s", v.name, code, out)
			}
			t.Logf("PASS BUG-C4 (%s): parsed & welcomed:\n%s", v.name, strings.TrimSpace(out))
		}
	})

	t.Run("LegacyVcScheme_RejectedByFacade", func(t *testing.T) {
		legacyInvite := strings.Replace(srv.createInvite(t, "Member", 1), "kvp://", "vc://", 1)
		code, out := runBot(t, probeBin, envPath, 8*time.Second,
			"--config-dir", t.TempDir(),
			"--nick", "LegacyVcRejected",
			"--url", legacyInvite,
			"--timeout-ms", "4000",
		)
		if code != 2 || !strings.Contains(out, "PARSE_INVITE_FAILED") {
			t.Fatalf("expected legacy vc:// invite to be rejected with PARSE_INVITE_FAILED (exit=2), got code=%d:\n%s", code, out)
		}
		t.Logf("PASS CR-004: legacy vc:// rejected cleanly by public facade (%s)", strings.TrimSpace(out))
	})
}

// =============================================================================
// Verification B (BUG-C2): 127.0.0.1 vs localhost resolution in Windows
//   UdpSocket::open() — fallback ::1 -> 127.0.0.1 without 10s timeout.
// =============================================================================
func TestRepro_Facade_Host127vsLocalhost(t *testing.T) {
	serverBin, probeBin, envPath := resolveProbeBinary(t)

	t.Run("ServerIPv4Only_127Passes_AndLocalhostFallbackSucceedsFast", func(t *testing.T) {
		srv := startServerInDir(t, serverBin, t.TempDir(), "127.0.0.1:0", nil, false, "-auth-mode", "open")

		// 1. Connecting explicitly to 127.0.0.1 works.
		code127, out127 := runBot(t, probeBin, envPath, 10*time.Second,
			"--config-dir", t.TempDir(),
			"--nick", "User127",
			"--host", "127.0.0.1",
			"--port", fmt.Sprintf("%d", srv.port),
			"--pk", srv.pkBase64,
			"--timeout-ms", "4000",
		)
		if code127 != 0 || !strings.Contains(out127, "WELCOME user_id=") {
			t.Fatalf("expected 127.0.0.1 connection to succeed, got code=%d:\n%s", code127, out127)
		}

		// 2. Connecting to "localhost" when server listens only on 127.0.0.1:<port>
		//    must fall back from ::1 to 127.0.0.1 well under the old 10s timeout.
		start := time.Now()
		codeLocal, outLocal := runBot(t, probeBin, envPath, 8*time.Second,
			"--config-dir", t.TempDir(),
			"--nick", "UserLocalhost",
			"--host", "localhost",
			"--port", fmt.Sprintf("%d", srv.port),
			"--pk", srv.pkBase64,
			"--timeout-ms", "5000",
		)
		elapsed := time.Since(start)
		if codeLocal != 0 || !strings.Contains(outLocal, "WELCOME user_id=") {
			t.Fatalf("expected localhost against IPv4-only 127.0.0.1:%d server to succeed via fallback, got exit=%d in %v:\n%s",
				srv.port, codeLocal, elapsed, outLocal)
		}
		if elapsed >= 5*time.Second {
			t.Fatalf("localhost fallback took too long (%v >= 5s), expected fast ::1 -> 127.0.0.1 fallback", elapsed)
		}
		t.Logf("PASS BUG-C2: localhost against IPv4-only 127.0.0.1:%d succeeded in %v:\n%s",
			srv.port, elapsed, strings.TrimSpace(outLocal))
	})

	t.Run("ServerDualStackWildcard_LocalhostSucceedsViaIPv6", func(t *testing.T) {
		srv := startServerInDir(t, serverBin, t.TempDir(), ":0", []string{"KVP_PUBLIC_HOST=localhost"}, true, "-auth-mode", "open")

		code, out := runBot(t, probeBin, envPath, 10*time.Second,
			"--config-dir", t.TempDir(),
			"--nick", "UserDualStack",
			"--host", "localhost",
			"--port", fmt.Sprintf("%d", srv.port),
			"--pk", srv.pkBase64,
			"--timeout-ms", "4000",
		)
		if code != 0 || !strings.Contains(out, "WELCOME user_id=") {
			t.Fatalf("expected localhost against dual-stack :%d to succeed, got code=%d:\n%s", srv.port, code, out)
		}
		t.Logf("PASS dual-stack :%d with localhost:\n%s", srv.port, strings.TrimSpace(out))
	})
}

// =============================================================================
// Verification C (BUG-C1, BUG-S1, BUG-C3):
//   - All-zero pk rejected locally with ErrorCode::InvalidInviteLink (not "Failed to initiate handshake")
//   - HeaderMasking mismatch & wrong pk emit diagnostic logs on Go server
//   - Cyrillic UTF-8 configDir creates & reloads identity.dat at real UTF-16 path
// =============================================================================
func TestRepro_Facade_DefaultAppSettingsAndSilentRejects(t *testing.T) {
	serverBin, probeBin, envPath := resolveProbeBinary(t)
	dataDir := t.TempDir()
	inviteFilePath := filepath.Join(dataDir, "first_admin_invite.txt")

	srv := startServerInDir(t, serverBin, dataDir, "127.0.0.1:0", nil, false, "-auth-mode", "invite_only")

	rawInvite, err := os.ReadFile(inviteFilePath)
	if err != nil {
		t.Fatalf("read first_admin_invite.txt: %v", err)
	}
	inviteURL := strings.TrimSpace(string(rawInvite))

	t.Run("AllZeroPK_RejectedLocallyWithInvalidInviteLink", func(t *testing.T) {
		// ErrorCode::InvalidInviteLink == 1
		start := time.Now()
		code, out := runBot(t, probeBin, envPath, 8*time.Second,
			"--config-dir", t.TempDir(),
			"--nick", "ZeroPkUser",
			"--host", "127.0.0.1",
			"--port", fmt.Sprintf("%d", srv.port),
			"--pk", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			"--header-masking", "0",
			"--timeout-ms", "5000",
		)
		elapsed := time.Since(start)
		if code != 5 {
			t.Fatalf("expected error callback exit=5, got code=%d:\n%s", code, out)
		}
		if !strings.Contains(out, "ERROR code=1 ") {
			t.Fatalf("expected ErrorCode::InvalidInviteLink (code=1), got:\n%s", out)
		}
		if strings.Contains(out, "Failed to initiate handshake") {
			t.Fatalf("unexpected blind legacy error message 'Failed to initiate handshake':\n%s", out)
		}
		if !strings.Contains(out, "all-zero") && !strings.Contains(out, "low-order") {
			t.Fatalf("expected descriptive all-zero/low-order key error message, got:\n%s", out)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("expected instant local rejection (< 2s), took %v", elapsed)
		}
		t.Logf("PASS BUG-C1: all-zero pk rejected locally in %v:\n%s", elapsed, strings.TrimSpace(out))
	})

	t.Run("HeaderMaskingMismatch_LogsDiagnosticOnServer", func(t *testing.T) {
		// In ~1/170 cases, random eClientPub can XOR masked pkt[0] to 0x20 (Voice) or 0x01 (ClientHello);
		// retrying up to 3 attempts with fresh ephemeral keys eliminates random byte collision flakiness.
		var lastOut, lastDelta string
		matched := false
		for attempt := 0; attempt < 3; attempt++ {
			beforeLen := len(srv.logs())
			code, out := runBot(t, probeBin, envPath, 10*time.Second,
				"--config-dir", t.TempDir(),
				"--nick", "MaskedClientUser",
				"--url", inviteURL,
				"--header-masking", "1",
				"--timeout-ms", "2000",
			)
			if code == 0 {
				t.Fatalf("expected masked client against unmasked server to fail, got exit=0:\n%s", out)
			}
			delta := waitForNewLogSubstring(t, srv, beforeLen, "enable_header_masking", 1500*time.Millisecond)
			lastOut = out
			lastDelta = delta
			if strings.Contains(delta, "drop from ") && strings.Contains(delta, "enable_header_masking") {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("expected server diagnostic log mentioning drop and enable_header_masking, got:\n%s\nclient:\n%s",
				lastDelta, lastOut)
		}
		t.Logf("PASS BUG-S1 (header masking mismatch):\nclient: %s\nserver log: %s",
			strings.TrimSpace(lastOut), strings.TrimSpace(lastDelta))
	})

	t.Run("WrongServerPK_LogsDiagnosticOnServer", func(t *testing.T) {
		beforeLen := len(srv.logs())
		var wrongBytes [32]byte
		if _, err := rand.Read(wrongBytes[:]); err != nil {
			t.Fatalf("rand: %v", err)
		}
		wrongPK := base64.RawURLEncoding.EncodeToString(wrongBytes[:])
		code, out := runBot(t, probeBin, envPath, 10*time.Second,
			"--config-dir", t.TempDir(),
			"--nick", "WrongPkUser",
			"--host", "127.0.0.1",
			"--port", fmt.Sprintf("%d", srv.port),
			"--pk", wrongPK,
			"--timeout-ms", "2500",
		)
		if code == 0 {
			t.Fatalf("expected wrong server PK to fail, got exit=0:\n%s", out)
		}
		delta := waitForNewLogSubstring(t, srv, beforeLen, "wrong server pk", 2*time.Second)
		if !strings.Contains(delta, "handshake drop from ") || !strings.Contains(delta, "DecodeClientHello failed") {
			t.Fatalf("expected server diagnostic log for wrong server pk, got:\n%s\nclient:\n%s", delta, out)
		}
		t.Logf("PASS BUG-S1 (wrong server pk):\nclient: %s\nserver log: %s",
			strings.TrimSpace(out), strings.TrimSpace(delta))
	})

	t.Run("Utf8CyrillicConfigDir_CreatesAndReloadsIdentityDat", func(t *testing.T) {
		baseDir := t.TempDir()
		freshInvite := srv.createInvite(t, "Member", 1)

		// 1. First run: create identity in UTF-8 Cyrillic subdir, restart engine, and connect
		code1, out1 := runBot(t, probeBin, envPath, 12*time.Second,
			"--config-dir", baseDir,
			"--utf8-cyrillic-subdir",
			"--restart-after-wizard",
			"--nick", "CyrillicPathUser",
			"--url", freshInvite,
			"--timeout-ms", "6000",
		)
		if code1 != 0 || !strings.Contains(out1, "WELCOME user_id=") {
			t.Fatalf("expected Cyrillic UTF-8 configDir first run + restart to succeed, got code=%d:\n%s", code1, out1)
		}
		fp1, ok := parseKV(out1, "fp")
		if !ok || fp1 == "" {
			t.Fatalf("missing fp in probe output:\n%s", out1)
		}

		realCyrillicDir := filepath.Join(baseDir, "Профиль_Тест")
		idDatPath := filepath.Join(realCyrillicDir, "identity.dat")
		st, statErr := os.Stat(idDatPath)
		if statErr != nil || st.Size() == 0 {
			t.Fatalf("expected non-empty identity.dat at real UTF-16 path %s, stat=%v", idDatPath, statErr)
		}

		// 2. Second fresh process: must load the exact same identity.dat (no inv=, same fp)
		code2, out2 := runBot(t, probeBin, envPath, 12*time.Second,
			"--config-dir", baseDir,
			"--utf8-cyrillic-subdir",
			"--nick", "CyrillicPathUser",
			"--url", srv.kvpURL(),
			"--timeout-ms", "6000",
		)
		if code2 != 0 || !strings.Contains(out2, "WELCOME user_id=") {
			t.Fatalf("expected Cyrillic UTF-8 configDir reload without inv= to succeed, got code=%d:\n%s", code2, out2)
		}
		if strings.Contains(out2, "IDENTITY_CREATED") {
			t.Fatalf("expected existing identity.dat to be loaded on restart, but a new identity was created:\n%s", out2)
		}
		fp2, ok := parseKV(out2, "fp")
		if !ok || fp2 != fp1 {
			t.Fatalf("expected reloaded fingerprint %q, got %q:\n%s", fp1, fp2, out2)
		}
		t.Logf("PASS BUG-C3: identity.dat (%d bytes) created & reloaded at UTF-16 path %s (fp=%s)",
			st.Size(), idDatPath, fp2)
	})
}
