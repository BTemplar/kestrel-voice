package server

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kvp-server/internal/arq"
	"kvp-server/internal/proto"
	"kvp-server/internal/store"
)

type testClient struct {
	conn       *net.UDPConn
	sPub       [32]byte
	kMask      [32]byte
	maskHeader bool

	cSeed    [32]byte
	cSignPub [32]byte
	ecPriv   [32]byte
	ecPub    [32]byte

	sessionID uint32
	userID    uint32
	perms     uint64
	roomKey   [32]byte
	keyEpoch  uint32

	aeadC2S cipher.AEAD
	aeadS2C cipher.AEAD
	arq     *arq.Endpoint
	wireSeq uint64
}

func newTestClient(t *testing.T, serverAddr netip.AddrPort, sPub [32]byte, maskHeader bool) *testClient {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	var cSeed [32]byte
	_, _ = rand.Read(cSeed[:])
	priv := ed25519.NewKeyFromSeed(cSeed[:])
	var cPub [32]byte
	copy(cPub[:], priv.Public().(ed25519.PublicKey))

	ecPriv, ecPub, err := proto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair: %v", err)
	}
	return &testClient{
		conn:       pc,
		sPub:       sPub,
		kMask:      proto.DeriveHeaderMaskKey(sPub),
		maskHeader: maskHeader,
		cSeed:      cSeed,
		cSignPub:   cPub,
		ecPriv:     ecPriv,
		ecPub:      ecPub,
		wireSeq:    1,
	}
}

func (c *testClient) send(t *testing.T, dst netip.AddrPort, pkt []byte) {
	t.Helper()
	out := append([]byte(nil), pkt...)
	if c.maskHeader {
		proto.ApplyHeaderMask(c.kMask, out)
	}
	if _, err := c.conn.WriteToUDPAddrPort(out, dst); err != nil {
		t.Fatalf("WriteToUDPAddrPort: %v", err)
	}
}

func (c *testClient) recvRaw(t *testing.T, timeout time.Duration) ([]byte, netip.AddrPort) {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, proto.MaxUDPDatagramBytes)
	n, src, err := c.conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("ReadFromUDPAddrPort: %v", err)
	}
	pkt := buf[:n]
	if c.maskHeader {
		proto.ApplyHeaderMask(c.kMask, pkt)
	}
	return pkt, src
}

func (c *testClient) expectNoVoicePacket(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_ = c.conn.SetReadDeadline(deadline)
		buf := make([]byte, proto.MaxUDPDatagramBytes)
		n, _, err := c.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]
		if c.maskHeader {
			proto.ApplyHeaderMask(c.kMask, pkt)
		}
		if pkt[0] == proto.PktVoice {
			t.Fatalf("expected no voice packet, got %d bytes", n)
		}
	}
}

func (c *testClient) handshake(t *testing.T, dst netip.AddrPort, authMode byte, nick, secret string) (accepted bool, statusCode uint16) {
	t.Helper()
	return c.handshakeAt(t, dst, authMode, nick, secret, uint64(time.Now().UnixMilli()))
}

func (c *testClient) handshakeAt(t *testing.T, dst netip.AddrPort, authMode byte, nick, secret string, tsMs uint64) (accepted bool, statusCode uint16) {
	t.Helper()
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	var zeroCookie [32]byte

	ch1, _, _, err := proto.EncodeClientHello(0, zeroCookie, c.ecPriv, c.ecPub, c.sPub, c.cSeed, tsMs, nonce, authMode, nick, secret)
	if err != nil {
		t.Fatalf("EncodeClientHello 1: %v", err)
	}
	c.send(t, dst, ch1)

	resp, _ := c.recvRaw(t, 2*time.Second)
	if resp[0] == proto.PktCookieChallenge {
		if len(resp) != proto.CookieChallengePacketLen {
			t.Fatalf("bad CookieChallenge length %d", len(resp))
		}
		var cookie [32]byte
		copy(cookie[:], resp[36:68])
		ch2, _, _, err := proto.EncodeClientHello(proto.FlagClientHelloHasCookie, cookie, c.ecPriv, c.ecPub, c.sPub, c.cSeed, tsMs, nonce, authMode, nick, secret)
		if err != nil {
			t.Fatalf("EncodeClientHello 2: %v", err)
		}
		c.send(t, dst, ch2)
		resp, _ = c.recvRaw(t, 2*time.Second)
	}

	if resp[0] != proto.PktServerHello {
		t.Fatalf("expected ServerHello (0x04), got 0x%02x", resp[0])
	}
	acc, sid, _, inner, kC2S, kS2C, err := proto.DecodeServerHello(resp, c.ecPriv, c.sPub, c.cSignPub)
	if err != nil {
		t.Fatalf("DecodeServerHello: %v", err)
	}
	if !acc {
		return false, inner.StatusCode
	}
	c.sessionID = sid
	c.userID = inner.SelfUserID
	c.perms = inner.SelfPermissions
	c.roomKey = inner.RoomKey
	c.keyEpoch = inner.KeyEpoch
	c.aeadC2S, _ = proto.NewAEAD(kC2S)
	c.aeadS2C, _ = proto.NewAEAD(kS2C)
	c.arq = arq.NewEndpoint(sid)
	return true, inner.StatusCode
}

func (c *testClient) sendControl(t *testing.T, dst netip.AddrPort, cmdType byte, payload []byte) {
	t.Helper()
	frames := c.arq.Enqueue(cmdType, payload, time.Now().UnixMilli())
	for _, f := range frames {
		pkt, err := proto.EncodeControlWithAEAD(c.aeadC2S, proto.DirC2S, f)
		if err != nil {
			t.Fatalf("EncodeControlWithAEAD: %v", err)
		}
		c.send(t, dst, pkt)
	}
}

func (c *testClient) recvControlUntil(t *testing.T, dst netip.AddrPort, wantCmd byte, timeout time.Duration) arq.DeliveredCmd {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		pkt, _ := c.recvRaw(t, time.Until(deadline))
		if pkt[0] != proto.PktControl {
			continue
		}
		f, err := proto.DecodeControlWithAEAD(c.aeadS2C, proto.DirS2C, pkt)
		if err != nil {
			t.Fatalf("DecodeControlWithAEAD: %v", err)
		}
		deliv, acks := c.arq.HandleIncoming(f, time.Now().UnixMilli())
		for _, a := range acks {
			apkt, _ := proto.EncodeControlWithAEAD(c.aeadC2S, proto.DirC2S, a)
			c.send(t, dst, apkt)
		}
		for _, d := range deliv {
			if d.CmdType == wantCmd {
				return d
			}
		}
	}
	t.Fatalf("timed out waiting for CmdType 0x%02x", wantCmd)
	return arq.DeliveredCmd{}
}

func (c *testClient) recvVoiceUntil(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		pkt, _ := c.recvRaw(t, time.Until(deadline))
		if pkt[0] == proto.PktVoice {
			return pkt
		}
		if pkt[0] == proto.PktControl {
			f, err := proto.DecodeControlWithAEAD(c.aeadS2C, proto.DirS2C, pkt)
			if err == nil {
				_, _ = c.arq.HandleIncoming(f, time.Now().UnixMilli())
			}
		}
	}
	t.Fatalf("timed out waiting for Voice packet")
	return nil
}

func startTestServer(t *testing.T, authMode, password string, maskHeader bool, ghostTimeout time.Duration) (*Server, *store.Store, context.CancelFunc) {
	t.Helper()
	return startTestServerWithLogger(t, authMode, password, maskHeader, ghostTimeout, nil)
}

func startTestServerWithLogger(t *testing.T, authMode, password string, maskHeader bool, ghostTimeout time.Duration, logger *log.Logger) (*Server, *store.Store, context.CancelFunc) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	srv, err := New(Config{
		ListenAddr:          "127.0.0.1:0",
		PublicHost:          "127.0.0.1",
		AuthMode:            authMode,
		ServerPassword:      password,
		EnableHeaderMasking: maskHeader,
		GhostTimeout:        ghostTimeout,
		TickInterval:        20 * time.Millisecond,
		Logger:              logger,
	}, st)
	if err != nil {
		_ = st.Close()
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
		_ = st.Close()
	})
	return srv, st, cancel
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncLogBuffer) Lines() []string {
	s := strings.TrimSpace(b.String())
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func waitForLogContains(t *testing.T, buf *syncLogBuffer, substr string) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s := buf.String()
		if strings.Contains(s, substr) {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for log substring %q; got:\n%s", substr, buf.String())
	return ""
}

func TestHandshakeAuthModesAndSessionReplaced(t *testing.T) {
	srv, st, _ := startTestServer(t, AuthInviteOnly, "", true, 30*time.Second)
	addr := srv.AddrPort()
	sPub := srv.StaticPub()

	inv, err := st.CreateInvite(1, nil, 1, 600, "ADMIN-INV", time.Now().Unix())
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	// Bad invite rejected.
	cBad := newTestClient(t, addr, sPub, true)
	ok, code := cBad.handshake(t, addr, proto.AuthModeInvite, "BadGuy", "NOPE")
	if ok || code != proto.ErrInviteExpiredOrUsed {
		t.Fatalf("expected ErrInviteExpiredOrUsed, got ok=%v code=%d", ok, code)
	}

	// Valid invite succeeds (with header masking enabled!).
	c1 := newTestClient(t, addr, sPub, true)
	ok, code = c1.handshake(t, addr, proto.AuthModeInvite, "AdminOne", inv.Code)
	if !ok || code != proto.ErrNone {
		t.Fatalf("expected handshake success, got ok=%v code=%d", ok, code)
	}
	_ = c1.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	_ = c1.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)

	// Second login with the same Ed25519 identity triggers ERR_SESSION_REPLACED on c1!
	c2 := newTestClient(t, addr, sPub, true)
	c2.cSeed = c1.cSeed
	c2.cSignPub = c1.cSignPub
	ok, code = c2.handshake(t, addr, proto.AuthModeOpen, "AdminOne", "")
	if !ok || code != proto.ErrNone {
		t.Fatalf("expected duplicate login to succeed, got ok=%v code=%d", ok, code)
	}

	errCmd := c1.recvControlUntil(t, addr, proto.CmdError, 2*time.Second)
	errCode := binary.BigEndian.Uint16(errCmd.CmdPayload[0:2])
	if errCode != proto.ErrSessionReplaced {
		t.Fatalf("expected ErrSessionReplaced (7), got %d", errCode)
	}
	if srv.ActiveSessionCount() != 1 {
		t.Fatalf("expected 1 active session after replacement, got %d", srv.ActiveSessionCount())
	}
}

func TestPasswordAndOpenModes(t *testing.T) {
	srvPwd, _, _ := startTestServer(t, AuthPassword, "secret-kvp", false, 30*time.Second)
	cBad := newTestClient(t, srvPwd.AddrPort(), srvPwd.StaticPub(), false)
	if ok, code := cBad.handshake(t, srvPwd.AddrPort(), proto.AuthModePassword, "Bob", "wrong"); ok || code != proto.ErrAuthFailed {
		t.Fatalf("expected ErrAuthFailed, got ok=%v code=%d", ok, code)
	}
	cOk := newTestClient(t, srvPwd.AddrPort(), srvPwd.StaticPub(), false)
	if ok, code := cOk.handshake(t, srvPwd.AddrPort(), proto.AuthModePassword, "Bob", "secret-kvp"); !ok || code != proto.ErrNone {
		t.Fatalf("expected password auth ok, got ok=%v code=%d", ok, code)
	}

	srvOpen, _, _ := startTestServer(t, AuthOpen, "", false, 30*time.Second)
	cOpen := newTestClient(t, srvOpen.AddrPort(), srvOpen.StaticPub(), false)
	if ok, code := cOpen.handshake(t, srvOpen.AddrPort(), proto.AuthModeOpen, "Alice", ""); !ok || code != proto.ErrNone {
		t.Fatalf("expected open auth ok, got ok=%v code=%d", ok, code)
	}
}

func TestRoamingVoiceRelayAndRekey(t *testing.T) {
	srv, _, _ := startTestServer(t, AuthOpen, "", false, 30*time.Second)
	addr := srv.AddrPort()
	sPub := srv.StaticPub()

	c1 := newTestClient(t, addr, sPub, false)
	c2 := newTestClient(t, addr, sPub, false)
	if ok, _ := c1.handshake(t, addr, proto.AuthModeOpen, "Alpha", ""); !ok {
		t.Fatal("c1 handshake failed")
	}
	_ = c1.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	_ = c1.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)

	if ok, _ := c2.handshake(t, addr, proto.AuthModeOpen, "Bravo", ""); !ok {
		t.Fatal("c2 handshake failed")
	}
	_ = c2.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	_ = c2.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)

	// Migrate c2 to a brand-new UDP socket via RoamPing!
	newPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP roam: %v", err)
	}
	_ = c2.conn.Close()
	c2.conn = newPC

	pingPkt := proto.EncodeRoam(c2.aeadC2S, proto.PktRoamPing, proto.DirC2S, c2.sessionID, 1, 1234567, 0xdeadbeef)
	c2.send(t, addr, pingPkt)

	pongPkt, _ := c2.recvRaw(t, 2*time.Second)
	if pongPkt[0] != proto.PktRoamPong {
		t.Fatalf("expected RoamPong, got 0x%02x", pongPkt[0])
	}
	_, _, sendUs, tok, err := proto.DecodeRoam(c2.aeadS2C, proto.PktRoamPong, proto.DirS2C, pongPkt)
	if err != nil || sendUs != 1234567 || tok != 0xdeadbeef {
		t.Fatalf("RoamPong mismatch: err=%v sendUs=%d tok=%x", err, sendUs, tok)
	}

	// Now c1 sends a Voice packet -> must be relayed unchanged to c2's NEW socket!
	voicePkt, err := proto.EncodeVoice(1, false, false, false, c1.sessionID, c1.userID, 1, c1.keyEpoch, 1, c1.roomKey, []byte{0xf8, 1, 2, 3}, nil)
	if err != nil {
		t.Fatalf("EncodeVoice: %v", err)
	}
	c1.send(t, addr, voicePkt)
	relayed, _ := c2.recvRaw(t, 2*time.Second)
	if !bytes.Equal(relayed, voicePkt) {
		t.Fatal("relayed voice packet did not match original bytes on roamed address")
	}

	// c2 creates a temp room and joins it -> c1 receives CMD_ROOM_REKEY for Lobby (epoch 2)!
	createPayload, err := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    1,
		MaxUsers:    4,
		IsPermanent: false,
		Name:        "Bravo",
	})
	if err != nil {
		t.Fatalf("EncodeRoomCreateC2S: %v", err)
	}
	c2.sendControl(t, addr, proto.CmdRoomCreate, createPayload)
	createdCmd := c2.recvControlUntil(t, addr, proto.CmdRoomCreate, 2*time.Second)
	newRoomID := binary.BigEndian.Uint32(createdCmd.CmdPayload[0:4])

	var joinPayload [4]byte
	binary.BigEndian.PutUint32(joinPayload[:], newRoomID)
	c2.sendControl(t, addr, proto.CmdRoomJoin, joinPayload[:])

	rekeyCmd := c1.recvControlUntil(t, addr, proto.CmdRoomRekey, 2*time.Second)
	rekeyRoomID := binary.BigEndian.Uint32(rekeyCmd.CmdPayload[0:4])
	rekeyEpoch := binary.BigEndian.Uint32(rekeyCmd.CmdPayload[4:8])
	if rekeyRoomID != 1 || rekeyEpoch != 2 {
		t.Fatalf("expected Lobby rekey epoch 2, got room=%d epoch=%d", rekeyRoomID, rekeyEpoch)
	}
}

func TestPermanentRoomCreatePersistenceAndRoomDelete(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "perm_server.db")
	sPriv, sPub, err := proto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair: %v", err)
	}

	startSrv := func() (*Server, *store.Store, func()) {
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		srv, err := New(Config{
			ListenAddr:   "127.0.0.1:0",
			PublicHost:   "127.0.0.1",
			AuthMode:     AuthInviteOnly,
			StaticPriv:   sPriv,
			StaticPub:    sPub,
			GhostTimeout: 30 * time.Second,
			TickInterval: 20 * time.Millisecond,
		}, st)
		if err != nil {
			_ = st.Close()
			t.Fatalf("server.New: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- srv.Serve(ctx) }()
		var stopOnce sync.Once
		stop := func() {
			stopOnce.Do(func() {
				cancel()
				_ = srv.Close()
				<-errCh
				_ = st.Close()
			})
		}
		return srv, st, stop
	}

	srv1, st1, stop1 := startSrv()
	defer stop1()
	addr1 := srv1.AddrPort()

	now := time.Now().Unix()
	adminInv, err := st1.CreateInvite(1, nil, 1, 600, "ADM-PERM", now)
	if err != nil {
		t.Fatalf("CreateInvite admin: %v", err)
	}
	memberInv, err := st1.CreateInvite(3, nil, 1, 600, "MEM-PERM", now)
	if err != nil {
		t.Fatalf("CreateInvite member: %v", err)
	}

	admin := newTestClient(t, addr1, sPub, false)
	if ok, code := admin.handshake(t, addr1, proto.AuthModeInvite, "Admin", adminInv.Code); !ok || code != proto.ErrNone {
		t.Fatalf("admin handshake failed: ok=%v code=%d", ok, code)
	}
	_ = admin.recvControlUntil(t, addr1, proto.CmdRoomList, 2*time.Second)
	_ = admin.recvControlUntil(t, addr1, proto.CmdUserList, 2*time.Second)

	member := newTestClient(t, addr1, sPub, false)
	if ok, code := member.handshake(t, addr1, proto.AuthModeInvite, "Member", memberInv.Code); !ok || code != proto.ErrNone {
		t.Fatalf("member handshake failed: ok=%v code=%d", ok, code)
	}
	_ = member.recvControlUntil(t, addr1, proto.CmdRoomList, 2*time.Second)
	_ = member.recvControlUntil(t, addr1, proto.CmdUserList, 2*time.Second)
	_ = admin.recvControlUntil(t, addr1, proto.CmdUserState, 2*time.Second)

	// 1. Member trying to create permanent room (is_permanent=1) -> ErrPermissionDenied.
	permReqPayload, _ := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    0,
		MaxUsers:    10,
		IsPermanent: true,
		Name:        "MemberPermDenied",
	})
	member.sendControl(t, addr1, proto.CmdRoomCreate, permReqPayload)
	errCmd := member.recvControlUntil(t, addr1, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(errCmd.CmdPayload[0:2]); got != proto.ErrPermissionDenied {
		t.Fatalf("expected ErrPermissionDenied for member creating permanent room, got %d", got)
	}

	// 2. Member creating temp room (is_permanent=0) succeeds and broadcasts CmdRoomList.
	tempReqPayload, _ := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    1,
		MaxUsers:    5,
		IsPermanent: false,
		Name:        "MemberTemp",
	})
	member.sendControl(t, addr1, proto.CmdRoomCreate, tempReqPayload)
	tempCreated := member.recvControlUntil(t, addr1, proto.CmdRoomCreate, 2*time.Second)
	tempRoomID := binary.BigEndian.Uint32(tempCreated.CmdPayload[0:4])
	_ = member.recvControlUntil(t, addr1, proto.CmdRoomList, 2*time.Second)
	_ = admin.recvControlUntil(t, addr1, proto.CmdRoomList, 2*time.Second)

	// 3. Admin creates permanent room Command + permanent child room Alpha.
	cmdCreatePayload, _ := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    0,
		MaxUsers:    12,
		IsPermanent: true,
		Name:        "Command",
	})
	admin.sendControl(t, addr1, proto.CmdRoomCreate, cmdCreatePayload)
	cmdCreated := admin.recvControlUntil(t, addr1, proto.CmdRoomCreate, 2*time.Second)
	cmdRoomID := binary.BigEndian.Uint32(cmdCreated.CmdPayload[0:4])
	rlAdmin := admin.recvControlUntil(t, addr1, proto.CmdRoomList, 2*time.Second)
	_, _, roomsList, err := proto.DecodeRoomList(rlAdmin.CmdPayload)
	if err != nil {
		t.Fatalf("DecodeRoomList: %v", err)
	}
	foundPerm := false
	for _, r := range roomsList {
		if r.RoomID == cmdRoomID && r.IsPermanent && r.Name == "Command" {
			foundPerm = true
		}
	}
	if !foundPerm {
		t.Fatalf("expected permanent room Command in broadcast list, got %+v", roomsList)
	}
	_ = member.recvControlUntil(t, addr1, proto.CmdRoomList, 2*time.Second)

	childCreatePayload, _ := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    cmdRoomID,
		MaxUsers:    6,
		IsPermanent: true,
		Name:        "Alpha",
	})
	admin.sendControl(t, addr1, proto.CmdRoomCreate, childCreatePayload)
	childCreated := admin.recvControlUntil(t, addr1, proto.CmdRoomCreate, 2*time.Second)
	childRoomID := binary.BigEndian.Uint32(childCreated.CmdPayload[0:4])
	_ = admin.recvControlUntil(t, addr1, proto.CmdRoomList, 2*time.Second)
	_ = member.recvControlUntil(t, addr1, proto.CmdRoomList, 2*time.Second)

	// 4. Restart server on the same DB -> permanent rooms Command & Alpha survive, MemberTemp is purged!
	stop1()

	srv2, _, stop2 := startSrv()
	defer stop2()
	addr2 := srv2.AddrPort()

	admin2 := newTestClient(t, addr2, sPub, false)
	admin2.cSeed = admin.cSeed
	admin2.cSignPub = admin.cSignPub
	if ok, code := admin2.handshake(t, addr2, proto.AuthModeOpen, "Admin", ""); !ok || code != proto.ErrNone {
		t.Fatalf("admin2 reconnect failed: ok=%v code=%d", ok, code)
	}
	rlAfterRestart := admin2.recvControlUntil(t, addr2, proto.CmdRoomList, 2*time.Second)
	_, _, restartedRooms, err := proto.DecodeRoomList(rlAfterRestart.CmdPayload)
	if err != nil {
		t.Fatalf("DecodeRoomList after restart: %v", err)
	}
	_ = admin2.recvControlUntil(t, addr2, proto.CmdUserList, 2*time.Second)
	if len(restartedRooms) != 3 {
		t.Fatalf("expected 3 rooms after restart (Lobby, Command, Alpha), got %+v", restartedRooms)
	}
	for _, r := range restartedRooms {
		if r.RoomID == tempRoomID {
			t.Fatalf("temp room %d should not survive restart", tempRoomID)
		}
	}

	member2 := newTestClient(t, addr2, sPub, false)
	member2.cSeed = member.cSeed
	member2.cSignPub = member.cSignPub
	if ok, code := member2.handshake(t, addr2, proto.AuthModeOpen, "Member", ""); !ok || code != proto.ErrNone {
		t.Fatalf("member2 reconnect failed: ok=%v code=%d", ok, code)
	}
	_ = member2.recvControlUntil(t, addr2, proto.CmdRoomList, 2*time.Second)
	_ = member2.recvControlUntil(t, addr2, proto.CmdUserList, 2*time.Second)
	_ = admin2.recvControlUntil(t, addr2, proto.CmdUserState, 2*time.Second)

	// 5. Member2 joins Command; Admin2 receives Lobby rekey.
	var joinCmd [4]byte
	binary.BigEndian.PutUint32(joinCmd[:], cmdRoomID)
	member2.sendControl(t, addr2, proto.CmdRoomJoin, joinCmd[:])
	_ = member2.recvControlUntil(t, addr2, proto.CmdRoomRekey, 2*time.Second)
	_ = member2.recvControlUntil(t, addr2, proto.CmdRoomJoin, 2*time.Second)
	_ = admin2.recvControlUntil(t, addr2, proto.CmdRoomJoin, 2*time.Second)
	lobbyRekey := admin2.recvControlUntil(t, addr2, proto.CmdRoomRekey, 2*time.Second)
	var latestLobbyKey [32]byte
	copy(latestLobbyKey[:], lobbyRekey.CmdPayload[8:40])
	latestLobbyEpoch := binary.BigEndian.Uint32(lobbyRekey.CmdPayload[4:8])

	// 6. Permission & root-room checks on CMD_ROOM_DELETE:
	// Member cannot delete Command.
	member2.sendControl(t, addr2, proto.CmdRoomDelete, proto.EncodeRoomDelete(cmdRoomID))
	memDelErr := member2.recvControlUntil(t, addr2, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(memDelErr.CmdPayload[0:2]); got != proto.ErrPermissionDenied {
		t.Fatalf("expected ErrPermissionDenied when member deletes room, got %d", got)
	}

	// Admin cannot delete Lobby (RoomID=1).
	admin2.sendControl(t, addr2, proto.CmdRoomDelete, proto.EncodeRoomDelete(1))
	rootDelErr := admin2.recvControlUntil(t, addr2, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(rootDelErr.CmdPayload[0:2]); got != proto.ErrPermissionDenied {
		t.Fatalf("expected ErrPermissionDenied when deleting Lobby, got %d", got)
	}

	// Admin deleting unknown room -> ErrInternalError.
	admin2.sendControl(t, addr2, proto.CmdRoomDelete, proto.EncodeRoomDelete(9999))
	missingDelErr := admin2.recvControlUntil(t, addr2, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(missingDelErr.CmdPayload[0:2]); got != proto.ErrInternalError {
		t.Fatalf("expected ErrInternalError when deleting unknown room, got %d", got)
	}

	// 7. Admin deletes Command while Member2 is inside:
	// - Member2 gets CMD_ROOM_REKEY for Lobby (RoomID=1, latestLobbyEpoch, latestLobbyKey)
	// - Both get CMD_ROOM_JOIN(member2.userID, 1), updated CMD_ROOM_LIST (Alpha reparented to 0), CMD_ROOM_DELETE(cmdRoomID)
	admin2.sendControl(t, addr2, proto.CmdRoomDelete, proto.EncodeRoomDelete(cmdRoomID))

	memRekey := member2.recvControlUntil(t, addr2, proto.CmdRoomRekey, 2*time.Second)
	if gotRoom := binary.BigEndian.Uint32(memRekey.CmdPayload[0:4]); gotRoom != 1 {
		t.Fatalf("expected rekey for Lobby (1), got room %d", gotRoom)
	}
	if gotEp := binary.BigEndian.Uint32(memRekey.CmdPayload[4:8]); gotEp != latestLobbyEpoch {
		t.Fatalf("expected Lobby epoch %d, got %d", latestLobbyEpoch, gotEp)
	}
	if !bytes.Equal(memRekey.CmdPayload[8:40], latestLobbyKey[:]) {
		t.Fatalf("expected Lobby RoomKey in CMD_ROOM_REKEY after room deletion")
	}

	memJoinLobby := member2.recvControlUntil(t, addr2, proto.CmdRoomJoin, 2*time.Second)
	if uid := binary.BigEndian.Uint32(memJoinLobby.CmdPayload[0:4]); uid != member2.userID {
		t.Fatalf("expected CmdRoomJoin for member2 (%d), got %d", member2.userID, uid)
	}
	if rid := binary.BigEndian.Uint32(memJoinLobby.CmdPayload[4:8]); rid != 1 {
		t.Fatalf("expected CmdRoomJoin target Lobby (1), got %d", rid)
	}

	rlPostDelete := admin2.recvControlUntil(t, addr2, proto.CmdRoomList, 2*time.Second)
	_, _, postDeleteRooms, err := proto.DecodeRoomList(rlPostDelete.CmdPayload)
	if err != nil {
		t.Fatalf("DecodeRoomList post-delete: %v", err)
	}
	if len(postDeleteRooms) != 2 {
		t.Fatalf("expected 2 rooms (Lobby + Alpha) after deleting Command, got %+v", postDeleteRooms)
	}
	if postDeleteRooms[1].RoomID != childRoomID || postDeleteRooms[1].ParentID != 0 {
		t.Fatalf("expected Alpha reparented to 0, got %+v", postDeleteRooms[1])
	}

	delNoticeAdmin := admin2.recvControlUntil(t, addr2, proto.CmdRoomDelete, 2*time.Second)
	if got := binary.BigEndian.Uint32(delNoticeAdmin.CmdPayload[0:4]); got != cmdRoomID {
		t.Fatalf("expected CmdRoomDelete(%d) on admin, got %d", cmdRoomID, got)
	}
	delNoticeMember := member2.recvControlUntil(t, addr2, proto.CmdRoomDelete, 2*time.Second)
	if got := binary.BigEndian.Uint32(delNoticeMember.CmdPayload[0:4]); got != cmdRoomID {
		t.Fatalf("expected CmdRoomDelete(%d) on member, got %d", cmdRoomID, got)
	}

	// Verify Member2 can now send Voice in Lobby using the received Lobby key and Admin2 receives it!
	var newLobbyKey [32]byte
	copy(newLobbyKey[:], memRekey.CmdPayload[8:40])
	voiceInLobby, err := proto.EncodeVoice(0, false, false, false, member2.sessionID, member2.userID, 1, latestLobbyEpoch, 1, newLobbyKey, []byte{0xf8, 7, 7}, nil)
	if err != nil {
		t.Fatalf("EncodeVoice in Lobby: %v", err)
	}
	member2.send(t, addr2, voiceInLobby)
	relayedVoice := admin2.recvVoiceUntil(t, 2*time.Second)
	if !bytes.Equal(relayedVoice, voiceInLobby) {
		t.Fatal("voice packet from moved member in Lobby did not match")
	}

	// 8. Final server restart check: Command stays deleted, Alpha stays reparented to 0!
	stop2()
	srv3, _, stop3 := startSrv()
	defer stop3()
	addr3 := srv3.AddrPort()

	admin3 := newTestClient(t, addr3, sPub, false)
	admin3.cSeed = admin.cSeed
	admin3.cSignPub = admin.cSignPub
	if ok, code := admin3.handshake(t, addr3, proto.AuthModeOpen, "Admin", ""); !ok || code != proto.ErrNone {
		t.Fatalf("admin3 reconnect failed: ok=%v code=%d", ok, code)
	}
	rl3 := admin3.recvControlUntil(t, addr3, proto.CmdRoomList, 2*time.Second)
	_, _, rooms3, err := proto.DecodeRoomList(rl3.CmdPayload)
	if err != nil {
		t.Fatalf("DecodeRoomList srv3: %v", err)
	}
	if len(rooms3) != 2 || rooms3[0].RoomID != 1 || rooms3[1].RoomID != childRoomID || rooms3[1].ParentID != 0 {
		t.Fatalf("unexpected rooms after final restart: %+v", rooms3)
	}
}

func TestControlInviteModerationAndTelemetryWithMasking(t *testing.T) {
	srv, st, _ := startTestServer(t, AuthInviteOnly, "", true, 30*time.Second)
	addr := srv.AddrPort()
	sPub := srv.StaticPub()

	adminInv, err := st.CreateInvite(1, nil, 1, 600, "ADM-1", time.Now().Unix())
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	admin := newTestClient(t, addr, sPub, true)
	if ok, _ := admin.handshake(t, addr, proto.AuthModeInvite, "Commander", adminInv.Code); !ok {
		t.Fatal("admin handshake failed")
	}
	_ = admin.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	_ = admin.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)

	// Admin requests CMD_INVITE_CREATE for Guest (roleID=4) over encrypted Control channel.
	var invReq [12]byte
	binary.BigEndian.PutUint32(invReq[0:4], 4)
	binary.BigEndian.PutUint32(invReq[4:8], 1)
	binary.BigEndian.PutUint32(invReq[8:12], 300)
	admin.sendControl(t, addr, proto.CmdInviteCreate, invReq[:])

	invResp := admin.recvControlUntil(t, addr, proto.CmdInviteCreate, 2*time.Second)
	urlLen := int(binary.BigEndian.Uint16(invResp.CmdPayload[0:2]))
	invURL := string(invResp.CmdPayload[2 : 2+urlLen])
	parsed, err := proto.ParseInviteURL(invURL)
	if err != nil {
		t.Fatalf("ParseInviteURL(%q): %v", invURL, err)
	}

	// Guest joins using the created kvp:// invite link!
	guest := newTestClient(t, addr, parsed.ServerPubKey, true)
	if ok, _ := guest.handshake(t, addr, proto.AuthModeInvite, "Rookie", parsed.InviteCode); !ok {
		t.Fatal("guest handshake failed")
	}
	_ = guest.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	_ = guest.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)
	// Admin receives Joined event for Guest.
	_ = admin.recvControlUntil(t, addr, proto.CmdUserState, 2*time.Second)

	// Telemetry ping/pong.
	var telReq [10]byte
	binary.BigEndian.PutUint16(telReq[0:2], 25)
	binary.BigEndian.PutUint64(telReq[2:10], 987654321)
	guest.sendControl(t, addr, proto.CmdTelemetry, telReq[:])
	telResp := guest.recvControlUntil(t, addr, proto.CmdTelemetry, 2*time.Second)
	if binary.BigEndian.Uint64(telResp.CmdPayload[2:10]) != 987654321 {
		t.Fatalf("telemetry echo mismatch")
	}

	// Admin server-mutes Guest.
	var muteReq [10]byte
	muteReq[0] = proto.ModActionServerMute
	binary.BigEndian.PutUint32(muteReq[1:5], guest.userID)
	admin.sendControl(t, addr, proto.CmdModAction, muteReq[:])
	_ = guest.recvControlUntil(t, addr, proto.CmdUserState, 2*time.Second)
	_ = admin.recvControlUntil(t, addr, proto.CmdUserState, 2*time.Second)

	// Muted Guest's voice packet must NOT be relayed to Admin (header masking active!).
	mutedVoice, err := proto.EncodeVoice(1, false, false, false, guest.sessionID, guest.userID, 1, guest.keyEpoch, 1, guest.roomKey, []byte{0xf8, 9, 9}, nil)
	if err != nil {
		t.Fatalf("EncodeVoice muted: %v", err)
	}
	guest.send(t, addr, mutedVoice)
	admin.expectNoVoicePacket(t, 80*time.Millisecond)

	// Admin bans Guest -> Guest gets CmdDisconnect(ErrUserBanned) and cannot reconnect!
	reason := "toxic"
	banReq := make([]byte, 10+len(reason))
	banReq[0] = proto.ModActionBan
	binary.BigEndian.PutUint32(banReq[1:5], guest.userID)
	banReq[9] = byte(len(reason))
	copy(banReq[10:], reason)
	admin.sendControl(t, addr, proto.CmdModAction, banReq)

	disc := guest.recvControlUntil(t, addr, proto.CmdDisconnect, 2*time.Second)
	if binary.BigEndian.Uint16(disc.CmdPayload[0:2]) != proto.ErrUserBanned {
		t.Fatalf("expected ErrUserBanned on disconnect, got %d", binary.BigEndian.Uint16(disc.CmdPayload[0:2]))
	}
	rekey := admin.recvControlUntil(t, addr, proto.CmdRoomRekey, 2*time.Second)
	if binary.BigEndian.Uint32(rekey.CmdPayload[4:8]) != 2 {
		t.Fatalf("expected rekey epoch 2 after ban")
	}

	// Reconnect attempt by banned Guest must fail with ErrUserBanned.
	guestRetry := newTestClient(t, addr, sPub, true)
	guestRetry.cSeed = guest.cSeed
	guestRetry.cSignPub = guest.cSignPub
	if ok, code := guestRetry.handshake(t, addr, proto.AuthModeOpen, "Rookie", ""); ok || code != proto.ErrUserBanned {
		t.Fatalf("expected ErrUserBanned on reconnect, got ok=%v code=%d", ok, code)
	}
}

func TestGhostTimeoutAndRekey(t *testing.T) {
	srv, _, _ := startTestServer(t, AuthOpen, "", false, 150*time.Millisecond)
	addr := srv.AddrPort()
	sPub := srv.StaticPub()

	c1 := newTestClient(t, addr, sPub, false)
	c2 := newTestClient(t, addr, sPub, false)
	if ok, _ := c1.handshake(t, addr, proto.AuthModeOpen, "KeepAliveUser", ""); !ok {
		t.Fatal("c1 handshake failed")
	}
	if ok, _ := c2.handshake(t, addr, proto.AuthModeOpen, "GhostUser", ""); !ok {
		t.Fatal("c2 handshake failed")
	}

	// c1 keeps alive every 40ms while c2 goes silent and triggers Ghost timeout (~150ms).
	done := make(chan struct{})
	go func() {
		defer close(done)
		var seq uint64 = 1
		for i := 0; i < 6; i++ {
			time.Sleep(40 * time.Millisecond)
			ka := proto.EncodeKeepAlive(c1.aeadC2S, proto.DirC2S, c1.sessionID, seq, uint64(time.Now().UnixMilli()))
			seq++
			_, _ = c1.conn.WriteToUDPAddrPort(ka, addr)
		}
	}()

	rekey := c1.recvControlUntil(t, addr, proto.CmdRoomRekey, 2*time.Second)
	<-done
	if binary.BigEndian.Uint32(rekey.CmdPayload[4:8]) != 2 {
		t.Fatalf("expected epoch 2 rekey after ghost disconnect")
	}
	if srv.ActiveSessionCount() != 1 {
		t.Fatalf("expected 1 active session after ghost timeout, got %d", srv.ActiveSessionCount())
	}
}

func TestHandshakeDropAndRejectLogging(t *testing.T) {
	logBuf := &syncLogBuffer{}
	logger := log.New(logBuf, "", 0)

	srv, st, _ := startTestServerWithLogger(t, AuthInviteOnly, "", false, 30*time.Second, logger)
	addr := srv.AddrPort()
	sPub := srv.StaticPub()

	// 1. Unknown pkt[0] (simulates enable_header_masking mismatch) -> logs src and hint.
	cUnknown := newTestClient(t, addr, sPub, false)
	cUnknownAddr := cUnknown.conn.LocalAddr().(*net.UDPAddr).AddrPort().String()
	cUnknown.send(t, addr, []byte{0x7f, 0x00, proto.ProtoVersion, 0x00})
	out := waitForLogContains(t, logBuf, "unknown packet type pkt[0]=0x7f")
	if !strings.Contains(out, cUnknownAddr) || !strings.Contains(out, "enable_header_masking") {
		t.Fatalf("expected src %s and enable_header_masking hint in log:\n%s", cUnknownAddr, out)
	}

	// 2. DecodeClientHelloHeader error (short packet and bad version).
	cBadHdr := newTestClient(t, addr, sPub, false)
	cBadHdrAddr := cBadHdr.conn.LocalAddr().(*net.UDPAddr).AddrPort().String()
	cBadHdr.send(t, addr, []byte{proto.PktClientHello, 0x00, proto.ProtoVersion, 0x00, 0x01, 0x02})
	out = waitForLogContains(t, logBuf, "DecodeClientHelloHeader failed")
	if !strings.Contains(out, cBadHdrAddr) {
		t.Fatalf("expected src %s in DecodeClientHelloHeader log:\n%s", cBadHdrAddr, out)
	}

	// 3. DecodeClientHello AEAD error (wrong server pk -> completes CookieChallenge, fails OpenAEAD).
	_, wrongPub, err := proto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateX25519KeyPair: %v", err)
	}
	cWrongPK := newTestClient(t, addr, wrongPub, false)
	cWrongPKAddr := cWrongPK.conn.LocalAddr().(*net.UDPAddr).AddrPort().String()
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	var zeroCookie [32]byte
	tsMs := uint64(time.Now().UnixMilli())
	ch1, _, _, err := proto.EncodeClientHello(0, zeroCookie, cWrongPK.ecPriv, cWrongPK.ecPub, wrongPub, cWrongPK.cSeed, tsMs, nonce, proto.AuthModeOpen, "WrongPK", "")
	if err != nil {
		t.Fatalf("EncodeClientHello wrong pk 1: %v", err)
	}
	cWrongPK.send(t, addr, ch1)
	resp, _ := cWrongPK.recvRaw(t, 2*time.Second)
	var cookie [32]byte
	copy(cookie[:], resp[36:68])
	ch2, _, _, err := proto.EncodeClientHello(proto.FlagClientHelloHasCookie, cookie, cWrongPK.ecPriv, cWrongPK.ecPub, wrongPub, cWrongPK.cSeed, tsMs, nonce, proto.AuthModeOpen, "WrongPK", "")
	if err != nil {
		t.Fatalf("EncodeClientHello wrong pk 2: %v", err)
	}
	cWrongPK.send(t, addr, ch2)
	out = waitForLogContains(t, logBuf, "AEAD decryption failed")
	if !strings.Contains(out, cWrongPKAddr) || !strings.Contains(out, "wrong server pk") {
		t.Fatalf("expected src %s and wrong server pk hint in log:\n%s", cWrongPKAddr, out)
	}

	// 4. DecodeClientHello Ed25519 signature error (valid kInit AEAD, tampered signature).
	cBadSig := newTestClient(t, addr, sPub, false)
	cBadSigAddr := cBadSig.conn.LocalAddr().(*net.UDPAddr).AddrPort().String()
	chSig1, _, _, err := proto.EncodeClientHello(0, zeroCookie, cBadSig.ecPriv, cBadSig.ecPub, sPub, cBadSig.cSeed, tsMs, nonce, proto.AuthModeOpen, "BadSig", "")
	if err != nil {
		t.Fatalf("EncodeClientHello sig 1: %v", err)
	}
	cBadSig.send(t, addr, chSig1)
	respSig, _ := cBadSig.recvRaw(t, 2*time.Second)
	copy(cookie[:], respSig[36:68])
	// Build a valid ClientHello with cookie, decrypt with kInit, flip a byte in Ed25519 signature, re-seal.
	chSig2, _, kInit, err := proto.EncodeClientHello(proto.FlagClientHelloHasCookie, cookie, cBadSig.ecPriv, cBadSig.ecPub, sPub, cBadSig.cSeed, tsMs, nonce, proto.AuthModeOpen, "BadSig", "")
	if err != nil {
		t.Fatalf("EncodeClientHello sig 2: %v", err)
	}
	pt, err := proto.OpenAEAD(kInit, proto.ClientHelloNonce(), chSig2[:proto.ClientHelloHeaderLen], chSig2[proto.ClientHelloHeaderLen:])
	if err != nil {
		t.Fatalf("OpenAEAD test setup: %v", err)
	}
	pt[len(pt)-1] ^= 0xff
	ctTampered, err := proto.SealAEAD(kInit, proto.ClientHelloNonce(), chSig2[:proto.ClientHelloHeaderLen], pt)
	if err != nil {
		t.Fatalf("SealAEAD test setup: %v", err)
	}
	tamperedPkt := append(append([]byte(nil), chSig2[:proto.ClientHelloHeaderLen]...), ctTampered...)
	cBadSig.send(t, addr, tamperedPkt)
	out = waitForLogContains(t, logBuf, "Ed25519 signature verification failed")
	if !strings.Contains(out, cBadSigAddr) {
		t.Fatalf("expected src %s in signature log:\n%s", cBadSigAddr, out)
	}

	// 5. sendRejectedServerHello reasons: clock skew, missing invite, unknown/used invite, banned user.
	cSkew := newTestClient(t, addr, sPub, false)
	if ok, code := cSkew.handshakeAt(t, addr, proto.AuthModeOpen, "SkewUser", "", uint64(time.Now().Add(-5*time.Minute).UnixMilli())); ok || code != proto.ErrAuthFailed {
		t.Fatalf("expected ErrAuthFailed on clock skew, got ok=%v code=%d", ok, code)
	}
	waitForLogContains(t, logBuf, "client clock skew too large")

	cNoInv := newTestClient(t, addr, sPub, false)
	if ok, code := cNoInv.handshake(t, addr, proto.AuthModeOpen, "NoInvite", ""); ok || code != proto.ErrAuthFailed {
		t.Fatalf("expected ErrAuthFailed on missing invite, got ok=%v code=%d", ok, code)
	}
	waitForLogContains(t, logBuf, "invite code required")

	cBadInv := newTestClient(t, addr, sPub, false)
	if ok, code := cBadInv.handshake(t, addr, proto.AuthModeInvite, "BadInvite", "KVP-XXXX-YYYY-ZZZZ"); ok || code != proto.ErrInviteExpiredOrUsed {
		t.Fatalf("expected ErrInviteExpiredOrUsed, got ok=%v code=%d", ok, code)
	}
	waitForLogContains(t, logBuf, "invite expired or already used")

	// Register and ban a user, then verify ban rejection is logged.
	cBan := newTestClient(t, addr, sPub, false)
	u, err := st.RegisterUser(cBan.cSignPub, "BanTarget", 3, time.Now().Unix())
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	if err := st.BanUser(u.ID, "ban-test-reason"); err != nil {
		t.Fatalf("BanUser: %v", err)
	}
	if ok, code := cBan.handshake(t, addr, proto.AuthModeOpen, "BanTarget", ""); ok || code != proto.ErrUserBanned {
		t.Fatalf("expected ErrUserBanned, got ok=%v code=%d", ok, code)
	}
	out = waitForLogContains(t, logBuf, "ban-test-reason")
	if !strings.Contains(out, "ErrUserBanned") {
		t.Fatalf("expected ErrUserBanned label in log:\n%s", out)
	}

	// 6. Password rejection on AuthPassword server.
	logPwdBuf := &syncLogBuffer{}
	srvPwd, _, _ := startTestServerWithLogger(t, AuthPassword, "correct-horse", false, 30*time.Second, log.New(logPwdBuf, "", 0))
	cPwd := newTestClient(t, srvPwd.AddrPort(), srvPwd.StaticPub(), false)
	if ok, code := cPwd.handshake(t, srvPwd.AddrPort(), proto.AuthModePassword, "PwdUser", "wrong-pass"); ok || code != proto.ErrAuthFailed {
		t.Fatalf("expected ErrAuthFailed on bad password, got ok=%v code=%d", ok, code)
	}
	waitForLogContains(t, logPwdBuf, "invalid server password")
}

func TestHandshakeDropLoggingRateLimit(t *testing.T) {
	logBuf := &syncLogBuffer{}
	st, err := store.Open(filepath.Join(t.TempDir(), "ratelimit.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		PublicHost: "127.0.0.1",
		AuthMode:   AuthOpen,
		Logger:     log.New(logBuf, "", 0),
	}, st)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer func() { _ = srv.Close() }()

	src := netip.MustParseAddrPort("198.51.100.77:54321")
	t0 := time.Unix(1700000000, 0)
	badPkt := []byte{0x7e, 0x00, proto.ProtoVersion, 0x00}

	const totalFlood = 200
	for i := 0; i < totalFlood; i++ {
		srv.handleNonVoicePacket(badPkt, src, t0)
	}

	lines := logBuf.Lines()
	if len(lines) != defaultDropLogBurst {
		t.Fatalf("expected %d rate-limited log lines for burst of %d, got %d", defaultDropLogBurst, totalFlood, len(lines))
	}

	// After 250ms (> 1/5s = 200ms), 1 more token refills and suppressed count is reported.
	srv.handleNonVoicePacket(badPkt, src, t0.Add(250*time.Millisecond))
	linesAfter := logBuf.Lines()
	if len(linesAfter) != defaultDropLogBurst+1 {
		t.Fatalf("expected %d lines after refill, got %d", defaultDropLogBurst+1, len(linesAfter))
	}
	lastLine := linesAfter[len(linesAfter)-1]
	if !strings.Contains(lastLine, "suppressed 184 similar logs") {
		t.Fatalf("expected suppressed count in resumed log line, got: %q", lastLine)
	}
}
