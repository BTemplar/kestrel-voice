package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"kvp-server/internal/proto"
	"kvp-server/internal/store"
)

func TestFirstRunAdminInviteBootstrapAndHandshake(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "kvp_server.db")
	inviteFilePath := filepath.Join(dir, FirstAdminInviteFilename)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PublicHost: "voice.example.com",
		AuthMode:   AuthInviteOnly,
	}, st)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-errCh
	})

	sPub := srv.StaticPub()
	var out bytes.Buffer
	res, err := EnsureFirstAdminInvite(st, FirstAdminInviteOptions{
		PublicHost:     srv.PublicHost(),
		PublicPort:     srv.PublicPort(),
		StaticPub:      sPub,
		InviteFilePath: inviteFilePath,
		Out:            &out,
	})
	if err != nil {
		t.Fatalf("EnsureFirstAdminInvite #1: %v", err)
	}
	if !res.Created || res.HasAdmin || res.Invite == nil {
		t.Fatalf("expected first-run invite created, got %+v", res)
	}

	// Verify URL format and stdout banner.
	expectedPK := base64.RawURLEncoding.EncodeToString(sPub[:])
	if !strings.Contains(res.URL, "kvp://voice.example.com:") ||
		!strings.Contains(res.URL, "?pk="+expectedPK+"&inv="+res.Invite.Code) {
		t.Fatalf("unexpected invite URL format: %q", res.URL)
	}
	if !strings.Contains(out.String(), "KESTREL VOICE FIRST-RUN ADMIN INVITE") || !strings.Contains(out.String(), res.URL) {
		t.Fatalf("expected stdout banner to contain Kestrel Voice header and %q, got:\n%s", res.URL, out.String())
	}

	parsed, err := proto.ParseInviteURL(res.URL)
	if err != nil {
		t.Fatalf("ParseInviteURL(%q): %v", res.URL, err)
	}
	if parsed.Host != "voice.example.com" || parsed.Port != srv.PublicPort() ||
		parsed.ServerPubKey != sPub || parsed.InviteCode != res.Invite.Code {
		t.Fatalf("parsed invite mismatch: %+v", parsed)
	}

	// Verify first_admin_invite.txt exists with exact URL and 0600 permissions.
	fileBytes, err := os.ReadFile(inviteFilePath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", inviteFilePath, err)
	}
	if strings.TrimSpace(string(fileBytes)) != res.URL {
		t.Fatalf("invite file mismatch: got %q, want %q", string(fileBytes), res.URL)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(inviteFilePath)
		if err != nil {
			t.Fatalf("Stat(%s): %v", inviteFilePath, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected file mode 0600, got %#o", perm)
		}
	}

	// Restart before admin connects: must NOT generate a new invite or overwrite file.
	var out2 bytes.Buffer
	res2, err := EnsureFirstAdminInvite(st, FirstAdminInviteOptions{
		PublicHost:     srv.PublicHost(),
		PublicPort:     srv.PublicPort(),
		StaticPub:      sPub,
		InviteFilePath: inviteFilePath,
		Out:            &out2,
	})
	if err != nil {
		t.Fatalf("EnsureFirstAdminInvite #2: %v", err)
	}
	if res2.Created || res2.HasAdmin || out2.Len() != 0 {
		t.Fatalf("expected no-op when active admin invite already exists, got res=%+v out=%q", res2, out2.String())
	}
	fileBytes2, err := os.ReadFile(inviteFilePath)
	if err != nil || strings.TrimSpace(string(fileBytes2)) != res.URL {
		t.Fatalf("expected invite file preserved, err=%v content=%q", err, string(fileBytes2))
	}

	// First admin connects via UDP using the generated kvp:// invite link!
	admin := newTestClient(t, srv.AddrPort(), parsed.ServerPubKey, false)
	ok, code := admin.handshake(t, srv.AddrPort(), proto.AuthModeInvite, "FirstAdmin", parsed.InviteCode)
	if !ok || code != proto.ErrNone {
		t.Fatalf("admin handshake failed: ok=%v code=%d", ok, code)
	}
	if admin.perms != 0x7F {
		t.Fatalf("expected Admin permissions 0x7F, got 0x%x", admin.perms)
	}
	_ = admin.recvControlUntil(t, srv.AddrPort(), proto.CmdRoomList, 2*time.Second)
	_ = admin.recvControlUntil(t, srv.AddrPort(), proto.CmdUserList, 2*time.Second)

	// Single-use invite cannot be reused by another user.
	stranger := newTestClient(t, srv.AddrPort(), parsed.ServerPubKey, false)
	if ok, code := stranger.handshake(t, srv.AddrPort(), proto.AuthModeInvite, "Intruder", parsed.InviteCode); ok || code != proto.ErrInviteExpiredOrUsed {
		t.Fatalf("expected ErrInviteExpiredOrUsed on invite reuse, got ok=%v code=%d", ok, code)
	}

	// Restart after Admin is registered: must NOT generate a new invite and MUST remove first_admin_invite.txt.
	var out3 bytes.Buffer
	res3, err := EnsureFirstAdminInvite(st, FirstAdminInviteOptions{
		PublicHost:     srv.PublicHost(),
		PublicPort:     srv.PublicPort(),
		StaticPub:      sPub,
		InviteFilePath: inviteFilePath,
		Out:            &out3,
	})
	if err != nil {
		t.Fatalf("EnsureFirstAdminInvite #3 (post-registration): %v", err)
	}
	if res3.Created || !res3.HasAdmin || out3.Len() != 0 {
		t.Fatalf("expected Created=false, HasAdmin=true, empty output; got res=%+v out=%q", res3, out3.String())
	}
	if _, err := os.Stat(inviteFilePath); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed after admin registration, stat err=%v", inviteFilePath, err)
	}

	// Subsequent restart when file is already gone must also succeed cleanly.
	res4, err := EnsureFirstAdminInvite(st, FirstAdminInviteOptions{
		PublicHost:     srv.PublicHost(),
		PublicPort:     srv.PublicPort(),
		StaticPub:      sPub,
		InviteFilePath: inviteFilePath,
		Out:            &out3,
	})
	if err != nil {
		t.Fatalf("EnsureFirstAdminInvite #4: %v", err)
	}
	if res4.Created || !res4.HasAdmin {
		t.Fatalf("expected Created=false, HasAdmin=true on subsequent restart, got %+v", res4)
	}
}
