package server

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"kvp-server/internal/arq"
	"kvp-server/internal/media"
	"kvp-server/internal/netutil"
	"kvp-server/internal/proto"
	"kvp-server/internal/rooms"
	"kvp-server/internal/store"
)

const (
	AuthInviteOnly = "invite_only"
	AuthPassword   = "password"
	AuthOpen       = "open"

	defaultDropLogBurst      = 16
	defaultDropLogRatePerSec = 5
	dropLogTokenUnit         = int64(time.Second)
	dropLogMaxElapsed        = int64(60 * time.Second)
)

type leaveReason struct {
	eventType byte
	actorNick string
	timedOut  bool
}

type dropLogLimiter struct {
	mu          sync.Mutex
	initialized bool
	tokens      int64
	lastNano    int64
	maxTokens   int64
	ratePerSec  int64
	suppressed  uint64
}

func newDropLogLimiter(burst, ratePerSec int64) dropLogLimiter {
	return dropLogLimiter{
		maxTokens:  burst * dropLogTokenUnit,
		ratePerSec: ratePerSec,
	}
}

func (l *dropLogLimiter) allow(now time.Time) (bool, uint64) {
	nowNano := now.UnixNano()
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.maxTokens <= 0 || l.ratePerSec <= 0 {
		l.maxTokens = defaultDropLogBurst * dropLogTokenUnit
		l.ratePerSec = defaultDropLogRatePerSec
	}
	if !l.initialized {
		l.initialized = true
		l.lastNano = nowNano
		l.tokens = l.maxTokens
	} else if nowNano > l.lastNano {
		elapsed := nowNano - l.lastNano
		if elapsed > dropLogMaxElapsed {
			elapsed = dropLogMaxElapsed
		}
		l.tokens += elapsed * l.ratePerSec
		if l.tokens > l.maxTokens {
			l.tokens = l.maxTokens
		}
		l.lastNano = nowNano
	}

	if l.tokens >= dropLogTokenUnit {
		l.tokens -= dropLogTokenUnit
		sup := l.suppressed
		l.suppressed = 0
		return true, sup
	}
	l.suppressed++
	return false, 0
}

// chatRateLimiter implements a token-bucket rate limiter per UserID:
// burst=5 messages, refill=1 message per 1000ms.
type chatRateLimiter struct {
	mu          sync.Mutex
	initialized bool
	tokens      int64
	lastNano    int64
	maxTokens   int64
	intervalNs  int64
}

func newChatRateLimiter() *chatRateLimiter {
	intervalNs := proto.ChatRateLimitIntervalMs * int64(time.Millisecond)
	return &chatRateLimiter{
		maxTokens:  int64(proto.ChatRateLimitBurst) * intervalNs,
		intervalNs: intervalNs,
	}
}

func (l *chatRateLimiter) allow(now time.Time) bool {
	nowNano := now.UnixNano()
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.intervalNs <= 0 || l.maxTokens <= 0 {
		l.intervalNs = proto.ChatRateLimitIntervalMs * int64(time.Millisecond)
		l.maxTokens = int64(proto.ChatRateLimitBurst) * l.intervalNs
	}
	if !l.initialized {
		l.initialized = true
		l.lastNano = nowNano
		l.tokens = l.maxTokens
	} else if nowNano > l.lastNano {
		elapsed := nowNano - l.lastNano
		if elapsed > l.maxTokens {
			elapsed = l.maxTokens
		}
		l.tokens += elapsed
		if l.tokens > l.maxTokens {
			l.tokens = l.maxTokens
		}
		l.lastNano = nowNano
	}

	if l.tokens >= l.intervalNs {
		l.tokens -= l.intervalNs
		return true
	}
	return false
}

type Config struct {
	ListenAddr             string
	PublicHost             string
	PublicPort             uint16
	AuthMode               string
	ServerPassword         string
	DefaultRoleID          uint32
	StaticPriv             [32]byte
	StaticPub              [32]byte
	CookieSecret           [32]byte
	EnableHeaderMasking    bool
	DisableCookieChallenge bool
	GhostTimeout           time.Duration
	TickInterval           time.Duration
	Logger                 *log.Logger
}

type Session struct {
	SessionID    uint32
	UserID       uint32
	PubKey       [32]byte
	RoleID       uint32
	RoleName     string
	RolePriority int32
	Permissions  uint64

	kC2S    [32]byte
	kS2C    [32]byte
	aeadC2S cipher.AEAD
	aeadS2C cipher.AEAD

	arq *arq.Endpoint

	mu                sync.Mutex
	addr              netip.AddrPort
	nickname          string
	roomID            uint32
	isServerMuted     bool
	isSelfMuted       bool
	isDeafened        bool
	isPrioritySpeaker bool
	activeRadioPreset byte
	lastRecvMs        int64
	ctrlReplay        arq.ReplayWindow
	roamReplay        arq.ReplayWindow
	keepReplay        arq.ReplayWindow
	keepAliveWireSeq  uint64
	closed            bool
}

func (s *Session) userRecordLocked() proto.UserRecord {
	return proto.UserRecord{
		UserID:       s.UserID,
		RoomID:       s.roomID,
		RolePriority: s.RolePriority,
		Permissions:  s.Permissions,
		StateFlags:   proto.BuildStateFlagsEx(s.isServerMuted, s.isSelfMuted, s.isDeafened, s.isPrioritySpeaker, s.activeRadioPreset),
		Nickname:     s.nickname,
		RoleName:     s.RoleName,
	}
}

type Server struct {
	cfg   Config
	store *store.Store
	rooms *rooms.Manager
	relay *media.Relay
	pool  *media.PacketPool
	kMask [32]byte

	conn    *net.UDPConn
	bound   netip.AddrPort
	log     *log.Logger
	dropLog dropLogLimiter

	mu           sync.RWMutex
	sessions     map[uint32]*Session
	byUserID     map[uint32]*Session
	byPubKey     map[[32]byte]*Session
	chatLimiters map[uint32]*chatRateLimiter
}

func New(cfg Config, st *store.Store) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = fmt.Sprintf(":%d", proto.DefaultPort)
	}
	if cfg.PublicHost == "" {
		cfg.PublicHost = "127.0.0.1"
	}
	if cfg.AuthMode == "" {
		cfg.AuthMode = AuthInviteOnly
	}
	switch cfg.AuthMode {
	case AuthInviteOnly, AuthPassword, AuthOpen:
	default:
		return nil, fmt.Errorf("unsupported auth mode %q", cfg.AuthMode)
	}
	if cfg.DefaultRoleID == 0 {
		cfg.DefaultRoleID = 3 // Member
	}
	if cfg.GhostTimeout <= 0 {
		cfg.GhostTimeout = time.Duration(proto.GhostSessionTimeoutSec) * time.Second
	}
	if cfg.TickInterval <= 0 {
		cfg.TickInterval = 50 * time.Millisecond
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}

	var zero [32]byte
	if cfg.StaticPriv == zero {
		priv, pub, err := proto.GenerateX25519KeyPair()
		if err != nil {
			return nil, err
		}
		cfg.StaticPriv = priv
		cfg.StaticPub = pub
	} else if cfg.StaticPub == zero {
		pub, err := proto.X25519PublicFromPrivate(cfg.StaticPriv)
		if err != nil {
			return nil, err
		}
		cfg.StaticPub = pub
	}
	if cfg.CookieSecret == zero {
		if _, err := rand.Read(cfg.CookieSecret[:]); err != nil {
			return nil, err
		}
	}

	rm, err := rooms.NewManager(st)
	if err != nil {
		return nil, err
	}

	kMask := proto.DeriveHeaderMaskKey(cfg.StaticPub)
	s := &Server{
		cfg:          cfg,
		store:        st,
		rooms:        rm,
		pool:         media.NewPacketPool(),
		kMask:        kMask,
		log:          cfg.Logger,
		dropLog:      newDropLogLimiter(defaultDropLogBurst, defaultDropLogRatePerSec),
		sessions:     make(map[uint32]*Session),
		byUserID:     make(map[uint32]*Session),
		byPubKey:     make(map[[32]byte]*Session),
		chatLimiters: make(map[uint32]*chatRateLimiter),
	}

	conn, err := netutil.ListenUDPWithDSCP(cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	s.conn = conn
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		s.bound = ua.AddrPort()
		if cfg.PublicPort == 0 {
			s.cfg.PublicPort = s.bound.Port()
		}
	}
	if s.cfg.PublicPort == 0 {
		s.cfg.PublicPort = proto.DefaultPort
	}

	s.relay = media.NewRelay(media.UDPSink{Conn: s.conn}, cfg.EnableHeaderMasking, kMask)
	for _, rec := range rm.SnapshotRooms() {
		s.relay.SetRoomMinPriority(rec.RoomID, rec.MinRolePriority)
	}
	return s, nil
}

func (s *Server) AddrPort() netip.AddrPort {
	return s.bound
}

func (s *Server) StaticPub() [32]byte {
	return s.cfg.StaticPub
}

func (s *Server) Relay() *media.Relay {
	return s.relay
}

func (s *Server) Rooms() *rooms.Manager {
	return s.rooms
}

func (s *Server) Close() error {
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

func (s *Server) allowChatMessage(userID uint32, now time.Time) bool {
	s.mu.RLock()
	lim, ok := s.chatLimiters[userID]
	s.mu.RUnlock()
	if !ok {
		s.mu.Lock()
		lim, ok = s.chatLimiters[userID]
		if !ok {
			lim = newChatRateLimiter()
			s.chatLimiters[userID] = lim
		}
		s.mu.Unlock()
	}
	return lim.allow(now)
}

func (s *Server) logHandshakeDrop(now time.Time, format string, args ...any) {
	if s.log == nil {
		return
	}
	allowed, suppressed := s.dropLog.allow(now)
	if !allowed {
		return
	}
	msg := fmt.Sprintf(format, args...)
	if suppressed > 0 {
		s.log.Printf("%s (suppressed %d similar logs)", msg, suppressed)
		return
	}
	s.log.Printf("%s", msg)
}

func errCodeLabel(code uint16) string {
	switch code {
	case proto.ErrNone:
		return "ErrNone"
	case proto.ErrInvalidInviteLink:
		return "ErrInvalidInviteLink"
	case proto.ErrInvalidRecoveryKey:
		return "ErrInvalidRecoveryKey"
	case proto.ErrIdentityNotInitialized:
		return "ErrIdentityNotInitialized"
	case proto.ErrAuthFailed:
		return "ErrAuthFailed"
	case proto.ErrInviteExpiredOrUsed:
		return "ErrInviteExpiredOrUsed"
	case proto.ErrUserBanned:
		return "ErrUserBanned"
	case proto.ErrSessionReplaced:
		return "ErrSessionReplaced"
	case proto.ErrRoomFull:
		return "ErrRoomFull"
	case proto.ErrPermissionDenied:
		return "ErrPermissionDenied"
	case proto.ErrNetworkTimeout:
		return "ErrNetworkTimeout"
	case proto.ErrAudioDeviceError:
		return "ErrAudioDeviceError"
	case proto.ErrInternalError:
		return "ErrInternalError"
	case proto.ErrNicknameTaken:
		return "ErrNicknameTaken"
	case proto.ErrNicknameLimitReached:
		return "ErrNicknameLimitReached"
	default:
		return "ErrUnknown"
	}
}

// Serve runs the UDP read loop and background ARQ/Ghost timer until ctx is cancelled or Close is called.
func (s *Server) Serve(ctx context.Context) error {
	ticker := time.NewTicker(s.cfg.TickInterval)
	defer ticker.Stop()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = s.conn.Close()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case now := <-ticker.C:
				s.onTick(now)
			}
		}
	}()

	for {
		buf := s.pool.Get()
		n, src, err := s.conn.ReadFromUDPAddrPort(buf.Data[:])
		if err != nil {
			s.pool.Put(buf)
			close(done)
			wg.Wait()
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if n < 2 || n > proto.MaxUDPDatagramBytes {
			s.pool.Put(buf)
			continue
		}

		now := time.Now()
		pkt := buf.Data[:n]
		if s.cfg.EnableHeaderMasking {
			proto.ApplyHeaderMask(s.kMask, pkt)
		}

		if pkt[0] == proto.PktVoice {
			s.relay.HandleVoicePacket(pkt, now.UnixNano())
			s.pool.Put(buf)
			continue
		}

		// Copy non-voice packets so the pooled 1200B buffer is immediately returned.
		cp := make([]byte, n)
		copy(cp, pkt)
		s.pool.Put(buf)

		s.handleNonVoicePacket(cp, src, now)
	}
}

func (s *Server) handleNonVoicePacket(pkt []byte, src netip.AddrPort, now time.Time) {
	if len(pkt) == 0 {
		s.logHandshakeDrop(now, "packet drop from %s: empty packet", src)
		return
	}
	switch pkt[0] {
	case proto.PktClientHello:
		s.handleClientHello(pkt, src, now)
	case proto.PktControl:
		s.handleControl(pkt, src, now)
	case proto.PktRoamPing:
		s.handleRoamPing(pkt, src, now)
	case proto.PktKeepAlive:
		s.handleKeepAlive(pkt, src, now)
	default:
		s.logHandshakeDrop(
			now,
			"packet drop from %s: unknown packet type pkt[0]=0x%02x (len=%d, server enable_header_masking=%v; likely enable_header_masking / -enable-header-masking mismatch)",
			src, pkt[0], len(pkt), s.cfg.EnableHeaderMasking,
		)
	}
}

func (s *Server) sendRawPacket(pkt []byte, dst netip.AddrPort) {
	if len(pkt) == 0 || !dst.IsValid() {
		return
	}
	if s.cfg.EnableHeaderMasking {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		proto.ApplyHeaderMask(s.kMask, cp)
		pkt = cp
	}
	_, _ = s.conn.WriteToUDPAddrPort(pkt, dst)
}

func (s *Server) sendControlFrames(sess *Session, frames []proto.ControlFrame) {
	if len(frames) == 0 {
		return
	}
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	addr := sess.addr
	sess.mu.Unlock()

	for _, f := range frames {
		pkt, err := proto.EncodeControlWithAEAD(sess.aeadS2C, proto.DirS2C, f)
		if err != nil {
			continue
		}
		s.sendRawPacket(pkt, addr)
	}
}

func (s *Server) enqueueAndSend(sess *Session, cmdType byte, payload []byte, nowMs int64) {
	frames := sess.arq.Enqueue(cmdType, payload, nowMs)
	s.sendControlFrames(sess, frames)
}

func (s *Server) allocSessionIDLocked() (uint32, error) {
	var b [4]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		sid := binary.BigEndian.Uint32(b[:])
		if sid == 0 {
			continue
		}
		if _, exists := s.sessions[sid]; !exists {
			return sid, nil
		}
	}
	return 0, errors.New("failed to allocate unique SessionID")
}

func (s *Server) handleClientHello(pkt []byte, src netip.AddrPort, now time.Time) {
	flags, ecPub, cookie, err := proto.DecodeClientHelloHeader(pkt)
	if err != nil {
		s.logHandshakeDrop(
			now,
			"handshake drop from %s: DecodeClientHelloHeader failed: %v (len=%d, server enable_header_masking=%v)",
			src, err, len(pkt), s.cfg.EnableHeaderMasking,
		)
		return
	}

	if !s.cfg.DisableCookieChallenge {
		if flags&proto.FlagClientHelloHasCookie == 0 {
			c := proto.ComputeCookie(s.cfg.CookieSecret, src.Addr(), src.Port(), uint64(now.Unix()), ecPub)
			resp := proto.EncodeCookieChallenge(ecPub, c)
			s.sendRawPacket(resp, src)
			return
		}
		if !proto.VerifyCookie(s.cfg.CookieSecret, cookie, src.Addr(), src.Port(), uint64(now.Unix()), ecPub) {
			c := proto.ComputeCookie(s.cfg.CookieSecret, src.Addr(), src.Port(), uint64(now.Unix()), ecPub)
			resp := proto.EncodeCookieChallenge(ecPub, c)
			s.sendRawPacket(resp, src)
			return
		}
	}

	ch, err := proto.DecodeClientHello(pkt, s.cfg.StaticPriv, s.cfg.StaticPub)
	if err != nil {
		hint := ""
		switch {
		case errors.Is(err, proto.ErrDecryptFailed):
			hint = " (AEAD decryption failed: wrong server pk or enable_header_masking mismatch)"
		case errors.Is(err, proto.ErrInvalidSignature):
			hint = " (Ed25519 signature verification failed)"
		case errors.Is(err, proto.ErrZeroSharedSecret):
			hint = " (invalid/low-order client ephemeral X25519 key)"
		}
		s.logHandshakeDrop(now, "handshake drop from %s: DecodeClientHello failed: %v%s", src, err, hint)
		return
	}

	nowMs := now.UnixMilli()
	skew := nowMs - int64(ch.TimestampMs)
	if skew < 0 {
		skew = -skew
	}
	if skew > proto.HandshakeTimestampSkewMs {
		s.sendRejectedServerHello(ch, src, nowMs, proto.ErrAuthFailed, "client clock skew too large")
		return
	}

	user, errCode, reason := s.authenticateClient(ch, now.Unix())
	if errCode != proto.ErrNone {
		s.sendRejectedServerHello(ch, src, nowMs, errCode, reason)
		return
	}

	esPriv, esPub, err := proto.GenerateX25519KeyPair()
	if err != nil {
		s.sendRejectedServerHello(ch, src, nowMs, proto.ErrInternalError, "keygen failed")
		return
	}
	dhEE, err := proto.X25519(esPriv, ch.ECPub)
	if err != nil {
		s.sendRejectedServerHello(ch, src, nowMs, proto.ErrAuthFailed, "invalid ephemeral key")
		return
	}

	// Replace existing active session for this identity / UserID if present.
	var oldSess *Session
	s.mu.Lock()
	if existing, ok := s.byPubKey[ch.ClientSignPub]; ok {
		oldSess = existing
	} else if existing, ok := s.byUserID[user.ID]; ok {
		oldSess = existing
	}
	if oldSess != nil {
		delete(s.sessions, oldSess.SessionID)
		delete(s.byUserID, oldSess.UserID)
		delete(s.byPubKey, oldSess.PubKey)
	}

	sessionID, err := s.allocSessionIDLocked()
	if err != nil {
		s.mu.Unlock()
		s.sendRejectedServerHello(ch, src, nowMs, proto.ErrInternalError, "session allocation failed")
		return
	}

	_, kC2S, kS2C := proto.DeriveSessionKeys(dhEE, ch.DHES, ch.ECPub, esPub, s.cfg.StaticPub, ch.ClientSignPub, sessionID)
	aeadC2S, err := proto.NewAEAD(kC2S)
	if err != nil {
		s.mu.Unlock()
		s.logHandshakeDrop(now, "handshake drop from %s: NewAEAD(kC2S) failed: %v", src, err)
		return
	}
	aeadS2C, err := proto.NewAEAD(kS2C)
	if err != nil {
		s.mu.Unlock()
		s.logHandshakeDrop(now, "handshake drop from %s: NewAEAD(kS2C) failed: %v", src, err)
		return
	}

	sess := &Session{
		SessionID:        sessionID,
		UserID:           user.ID,
		PubKey:           ch.ClientSignPub,
		RoleID:           user.RoleID,
		RoleName:         user.RoleName,
		RolePriority:     user.RolePriority,
		Permissions:      user.Permissions,
		kC2S:             kC2S,
		kS2C:             kS2C,
		aeadC2S:          aeadC2S,
		aeadS2C:          aeadS2C,
		arq:              arq.NewEndpoint(sessionID),
		addr:             src,
		nickname:         user.Nickname,
		roomID:           1,
		lastRecvMs:       nowMs,
		keepAliveWireSeq: 1,
	}

	s.sessions[sessionID] = sess
	s.byUserID[user.ID] = sess
	s.byPubKey[ch.ClientSignPub] = sess
	s.mu.Unlock()

	if oldSess != nil {
		s.closeReplacedSession(oldSess, sessionID, nowMs)
	}

	keyEpoch, roomKey, err := s.rooms.AssignInitialRoom(user.ID, 1)
	if err != nil {
		s.removeSession(sess, nowMs, false, leaveReason{})
		s.logHandshakeDrop(now, "handshake drop from %s: AssignInitialRoom failed: %v", src, err)
		return
	}
	s.relay.UpsertPeer(sess.SessionID, sess.UserID, 1, sess.RolePriority, sess.Permissions, false, false, src, now.UnixNano())

	shPkt, err := proto.EncodeServerHello(true, sessionID, esPub, ch.ECPub, kS2C, proto.ServerHelloInner{
		StatusCode:      proto.ErrNone,
		SelfUserID:      user.ID,
		SelfPermissions: user.Permissions,
		AssignedRoomID:  1,
		KeyEpoch:        keyEpoch,
		RoomKey:         roomKey,
		ServerTimeMs:    uint64(nowMs),
	})
	if err != nil {
		s.removeSession(sess, nowMs, false, leaveReason{})
		s.logHandshakeDrop(now, "handshake drop from %s: EncodeServerHello failed: %v", src, err)
		return
	}
	s.sendRawPacket(shPkt, src)

	// Send room list and user list to newly connected session.
	for _, chunk := range proto.ChunkRoomList(s.rooms.SnapshotRooms()) {
		s.enqueueAndSend(sess, proto.CmdRoomList, chunk, nowMs)
	}
	users := s.snapshotUserRecords()
	for _, chunk := range proto.ChunkUserList(users) {
		s.enqueueAndSend(sess, proto.CmdUserList, chunk, nowMs)
	}

	// Notify other connected sessions that this user joined.
	sess.mu.Lock()
	rec := sess.userRecordLocked()
	sess.mu.Unlock()
	joinedPayload := proto.EncodeUserStateEvent(proto.UserEventJoined, rec)
	s.broadcastExcept(sess.SessionID, proto.CmdUserState, joinedPayload, nowMs)

	// [CR-005] / [CR-006] Structured system chat event USER_JOINED to all active sessions in AssignedRoomID (1).
	roomName := "Lobby"
	if r, ok := s.rooms.GetRoom(1); ok && r.Name != "" {
		roomName = r.Name
	}
	s.sendSystemChatRoom(
		1,
		fmt.Sprintf("%s joined %s", user.Nickname, roomName),
		proto.SystemEventData{
			EventType:  proto.SystemEventUserJoined,
			TargetNick: user.Nickname,
			RoomName:   roomName,
		},
		nowMs,
	)
}

func (s *Server) sendRejectedServerHello(ch *proto.ClientHelloPacket, src netip.AddrPort, nowMs int64, errCode uint16, reason string) {
	s.logHandshakeDrop(
		time.UnixMilli(nowMs),
		"handshake rejected from %s (nick=%q, auth_mode=%d, code=%d/%s): %s",
		src, ch.Nickname, ch.AuthMode, errCode, errCodeLabel(errCode), reason,
	)

	esPriv, esPub, err := proto.GenerateX25519KeyPair()
	if err != nil {
		return
	}
	dhEE, err := proto.X25519(esPriv, ch.ECPub)
	if err != nil {
		return
	}
	_, _, kS2C := proto.DeriveSessionKeys(dhEE, ch.DHES, ch.ECPub, esPub, s.cfg.StaticPub, ch.ClientSignPub, 0)
	pkt, err := proto.EncodeServerHello(false, 0, esPub, ch.ECPub, kS2C, proto.ServerHelloInner{
		StatusCode:   errCode,
		ServerTimeMs: uint64(nowMs),
		Reason:       reason,
	})
	if err != nil {
		return
	}
	s.sendRawPacket(pkt, src)
}

func mapRegistrationError(err error) (uint16, string) {
	switch {
	case errors.Is(err, store.ErrInviteExpiredOrUsed):
		return proto.ErrInviteExpiredOrUsed, "invite expired or already used"
	case errors.Is(err, store.ErrNicknameTaken):
		return proto.ErrNicknameTaken, "nickname already claimed"
	case errors.Is(err, store.ErrNicknameLimitReached):
		return proto.ErrNicknameLimitReached, "nickname limit reached (max 5 per key)"
	case errors.Is(err, store.ErrInvalidNickname):
		return proto.ErrAuthFailed, "invalid nickname"
	default:
		return proto.ErrInternalError, "failed to register user"
	}
}

func (s *Server) authenticateClient(ch *proto.ClientHelloPacket, nowUnix int64) (*store.User, uint16, string) {
	user, err := s.store.GetUserByPubKey(ch.ClientSignPub)
	if err == nil {
		if user.IsBanned {
			reason := user.BanReason
			if reason == "" {
				reason = "user is banned"
			}
			return nil, proto.ErrUserBanned, reason
		}
		if s.cfg.AuthMode == AuthPassword {
			if ch.AuthMode != proto.AuthModePassword ||
				subtle.ConstantTimeCompare([]byte(ch.AuthSecret), []byte(s.cfg.ServerPassword)) != 1 {
				return nil, proto.ErrAuthFailed, "invalid server password"
			}
		}
		displayNick, err := s.store.ClaimAndUpdateUserNicknameAndSeen(user.ID, ch.Nickname, nowUnix)
		if err != nil {
			code, reason := mapRegistrationError(err)
			if code == proto.ErrInternalError {
				reason = "database error"
			}
			return nil, code, reason
		}
		user.Nickname = displayNick
		user.LastSeen = nowUnix
		return user, proto.ErrNone, ""
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, proto.ErrInternalError, "database error"
	}

	switch s.cfg.AuthMode {
	case AuthInviteOnly:
		if ch.AuthMode != proto.AuthModeInvite || ch.AuthSecret == "" {
			return nil, proto.ErrAuthFailed, "invite code required"
		}
		u, err := s.store.ConsumeInviteAndRegisterUser(ch.AuthSecret, ch.ClientSignPub, ch.Nickname, nowUnix)
		if err != nil {
			code, reason := mapRegistrationError(err)
			return nil, code, reason
		}
		return u, proto.ErrNone, ""

	case AuthPassword:
		if ch.AuthMode != proto.AuthModePassword ||
			subtle.ConstantTimeCompare([]byte(ch.AuthSecret), []byte(s.cfg.ServerPassword)) != 1 {
			return nil, proto.ErrAuthFailed, "invalid server password"
		}
		u, err := s.store.RegisterUser(ch.ClientSignPub, ch.Nickname, s.cfg.DefaultRoleID, nowUnix)
		if err != nil {
			code, reason := mapRegistrationError(err)
			return nil, code, reason
		}
		return u, proto.ErrNone, ""

	case AuthOpen:
		u, err := s.store.RegisterUser(ch.ClientSignPub, ch.Nickname, s.cfg.DefaultRoleID, nowUnix)
		if err != nil {
			code, reason := mapRegistrationError(err)
			return nil, code, reason
		}
		return u, proto.ErrNone, ""

	default:
		return nil, proto.ErrInternalError, "invalid auth mode"
	}
}

func (s *Server) closeReplacedSession(oldSess *Session, newSessionID uint32, nowMs int64) {
	s.relay.RemovePeer(oldSess.SessionID)
	// Remove from room and rekey remaining members before new session joins.
	// Note [CR-005]/[CR-006]: USER_LEFT system chat event is NOT emitted on SessionReplaced.
	if leaveRes, _ := s.rooms.RemoveUser(oldSess.UserID); leaveRes != nil {
		if leaveRes.RoomDeleted {
			s.relay.DeleteRoom(leaveRes.RoomID)
			s.broadcastRoomListExcept(newSessionID, nowMs)
			s.sendSystemChatAllExcept(
				newSessionID,
				leaveRes.RoomID,
				fmt.Sprintf("Room %q deleted", leaveRes.RoomName),
				proto.SystemEventData{
					EventType: proto.SystemEventRoomDeleted,
					Flag:      false,
					RoomName:  leaveRes.RoomName,
				},
				nowMs,
			)
		} else if leaveRes.Rekey != nil {
			s.sendRekeyNotice(leaveRes.Rekey, nowMs)
		}
	}

	oldSess.mu.Lock()
	if oldSess.closed {
		oldSess.mu.Unlock()
		return
	}
	addr := oldSess.addr
	frames := oldSess.arq.Enqueue(proto.CmdError, proto.EncodeCmdError(proto.ErrSessionReplaced, "session replaced"), nowMs)
	oldSess.isPrioritySpeaker = false
	oldSess.closed = true
	oldSess.mu.Unlock()

	for _, f := range frames {
		if pkt, err := proto.EncodeControlWithAEAD(oldSess.aeadS2C, proto.DirS2C, f); err == nil {
			s.sendRawPacket(pkt, addr)
		}
	}

	leftPayload := proto.EncodeUserStateEvent(proto.UserEventLeft, proto.UserRecord{UserID: oldSess.UserID})
	s.broadcastExcept(newSessionID, proto.CmdUserState, leftPayload, nowMs)
}

func (s *Server) handleControl(pkt []byte, _ netip.AddrPort, now time.Time) {
	if len(pkt) < proto.ControlHeaderLen+15+proto.AEADTagLen {
		return
	}
	sid := binary.BigEndian.Uint32(pkt[2:6])
	wireSeq := binary.BigEndian.Uint64(pkt[6:14])

	s.mu.RLock()
	sess, ok := s.sessions[sid]
	s.mu.RUnlock()
	if !ok {
		return
	}

	nowMs := now.UnixMilli()
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	if !sess.ctrlReplay.Check(wireSeq) {
		sess.mu.Unlock()
		return
	}
	frame, err := proto.DecodeControlWithAEAD(sess.aeadC2S, proto.DirC2S, pkt)
	if err != nil {
		sess.mu.Unlock()
		return
	}
	sess.ctrlReplay.Accept(wireSeq)
	sess.lastRecvMs = nowMs
	delivered, toSend := sess.arq.HandleIncoming(frame, nowMs)
	sess.mu.Unlock()

	s.sendControlFrames(sess, toSend)

	for _, cmd := range delivered {
		s.dispatchControlCmd(sess, cmd, now)
	}
}

func (s *Server) dispatchControlCmd(sess *Session, cmd arq.DeliveredCmd, now time.Time) {
	nowMs := now.UnixMilli()
	switch cmd.CmdType {
	case proto.CmdNOP:
		return

	case proto.CmdRoomJoin:
		if len(cmd.CmdPayload) != 4 {
			return
		}
		targetRoomID := binary.BigEndian.Uint32(cmd.CmdPayload[0:4])
		s.moveUserToRoom(sess, sess, targetRoomID, false, nowMs)

	case proto.CmdRoomCreate:
		req, err := proto.DecodeRoomCreateC2S(cmd.CmdPayload)
		if err != nil {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, err.Error()), nowMs)
			return
		}
		rec, err := s.rooms.CreateRoom(sess.Permissions, req.ParentID, req.MaxUsers, req.IsPermanent, req.Name)
		if err != nil {
			code := proto.ErrInternalError
			if errors.Is(err, rooms.ErrPermissionDenied) {
				code = proto.ErrPermissionDenied
			}
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(code, err.Error()), nowMs)
			return
		}
		s.relay.SetRoomMinPriority(rec.RoomID, rec.MinRolePriority)
		s.enqueueAndSend(sess, proto.CmdRoomCreate, rec.MarshalBinary(), nowMs)
		s.broadcastRoomList(nowMs)

		sess.mu.Lock()
		creatorNick := sess.nickname
		sess.mu.Unlock()

		roomType := "temporary"
		if rec.IsPermanent {
			roomType = "permanent"
		}
		s.sendSystemChatAll(
			rec.RoomID,
			fmt.Sprintf("Created %s room %q", roomType, rec.Name),
			proto.SystemEventData{
				EventType: proto.SystemEventRoomCreated,
				Flag:      rec.IsPermanent,
				ActorNick: creatorNick,
				RoomName:  rec.Name,
			},
			nowMs,
		)

	case proto.CmdRoomDelete:
		roomID, err := proto.DecodeRoomDelete(cmd.CmdPayload)
		if err != nil {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, err.Error()), nowMs)
			return
		}
		delRes, err := s.rooms.DeleteRoom(sess.Permissions, roomID)
		if err != nil {
			code := proto.ErrInternalError
			if errors.Is(err, rooms.ErrPermissionDenied) {
				code = proto.ErrPermissionDenied
			}
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(code, err.Error()), nowMs)
			return
		}

		sess.mu.Lock()
		actorNick := sess.nickname
		sess.mu.Unlock()

		s.mu.RLock()
		movedSessions := make([]*Session, 0, len(delRes.MovedUserIDs))
		for _, uid := range delRes.MovedUserIDs {
			if targetSess, ok := s.byUserID[uid]; ok {
				movedSessions = append(movedSessions, targetSess)
			}
		}
		s.mu.RUnlock()

		type movedInfo struct {
			sess *Session
			nick string
		}
		activeMoved := make([]movedInfo, 0, len(movedSessions))
		priorityCleared := make([]proto.UserRecord, 0)
		for _, targetSess := range movedSessions {
			targetSess.mu.Lock()
			closed := targetSess.closed
			var nick string
			if !closed {
				targetSess.roomID = delRes.DefaultRoomID
				nick = targetSess.nickname
				if targetSess.isPrioritySpeaker {
					targetSess.isPrioritySpeaker = false
					priorityCleared = append(priorityCleared, targetSess.userRecordLocked())
				}
			}
			targetSess.mu.Unlock()
			if !closed {
				s.relay.MovePeerRoom(targetSess.SessionID, delRes.DefaultRoomID)
				activeMoved = append(activeMoved, movedInfo{sess: targetSess, nick: nick})
			}
		}
		s.relay.DeleteRoom(delRes.DeletedRoomID)

		rekeyPayload := proto.EncodeRoomRekey(delRes.DefaultRoomID, delRes.DefaultKeyEpoch, delRes.DefaultRoomKey)
		for _, moved := range activeMoved {
			s.enqueueAndSend(moved.sess, proto.CmdRoomRekey, rekeyPayload, nowMs)
		}
		for _, moved := range activeMoved {
			s.broadcastAll(proto.CmdRoomJoin, proto.EncodeRoomJoinS2C(moved.sess.UserID, delRes.DefaultRoomID), nowMs)
		}
		for _, rec := range priorityCleared {
			s.broadcastAll(proto.CmdUserState, proto.EncodeUserStateEvent(proto.UserEventUpdated, rec), nowMs)
		}
		s.broadcastRoomList(nowMs)
		s.broadcastAll(proto.CmdRoomDelete, proto.EncodeRoomDelete(delRes.DeletedRoomID), nowMs)

		for _, moved := range activeMoved {
			if delRes.DeletedRoomID != delRes.DefaultRoomID {
				s.sendSystemChatRoom(
					delRes.DefaultRoomID,
					fmt.Sprintf("%s moved to %s (room %q deleted)", moved.nick, delRes.DefaultRoomName, delRes.DeletedRoomName),
					proto.SystemEventData{
						EventType:    proto.SystemEventUserMovedRoom,
						Flag:         true,
						ActorNick:    actorNick,
						TargetNick:   moved.nick,
						FromRoomName: delRes.DeletedRoomName,
						ToRoomName:   delRes.DefaultRoomName,
					},
					nowMs,
				)
			}
		}
		s.sendSystemChatAll(
			delRes.DeletedRoomID,
			fmt.Sprintf("Room %q deleted", delRes.DeletedRoomName),
			proto.SystemEventData{
				EventType: proto.SystemEventRoomDeleted,
				Flag:      true,
				ActorNick: actorNick,
				RoomName:  delRes.DeletedRoomName,
			},
			nowMs,
		)

	case proto.CmdUserState:
		if len(cmd.CmdPayload) < 3 {
			return
		}
		updateMask := cmd.CmdPayload[0]
		stateFlags := cmd.CmdPayload[1]
		nickLen := int(cmd.CmdPayload[2])
		if 3+nickLen != len(cmd.CmdPayload) {
			return
		}
		nick := string(cmd.CmdPayload[3 : 3+nickLen])

		var displayNick string
		if updateMask&proto.UpdateMaskNickname != 0 {
			var err error
			displayNick, err = s.store.ClaimAndUpdateUserNickname(sess.UserID, nick, now.Unix())
			if err != nil {
				switch {
				case errors.Is(err, store.ErrNicknameTaken):
					s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrNicknameTaken, "nickname already claimed"), nowMs)
				case errors.Is(err, store.ErrNicknameLimitReached):
					s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrNicknameLimitReached, "nickname limit reached (max 5 per key)"), nowMs)
				case errors.Is(err, store.ErrInvalidNickname):
					s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "invalid nickname"), nowMs)
				default:
					s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "failed to update nickname"), nowMs)
				}
				return
			}
		}

		sess.mu.Lock()
		if sess.closed {
			sess.mu.Unlock()
			return
		}
		oldNick := sess.nickname
		roomID := sess.roomID
		if updateMask&proto.UpdateMaskSelfMuted != 0 {
			sess.isSelfMuted = stateFlags&proto.StateFlagSelfMuted != 0
		}
		if updateMask&proto.UpdateMaskDeafened != 0 {
			sess.isDeafened = stateFlags&proto.StateFlagDeafened != 0
		}
		if updateMask&proto.UpdateMaskRadioPreset != 0 {
			sess.activeRadioPreset = (stateFlags >> 3) & 0x03
		}
		if updateMask&proto.UpdateMaskNickname != 0 {
			sess.nickname = displayNick
		}
		s.relay.UpdatePeerMuteDeafen(sess.SessionID, sess.isServerMuted, sess.isDeafened)
		rec := sess.userRecordLocked()
		sess.mu.Unlock()

		s.broadcastAll(proto.CmdUserState, proto.EncodeUserStateEvent(proto.UserEventUpdated, rec), nowMs)
		if updateMask&proto.UpdateMaskNickname != 0 && oldNick != displayNick {
			s.sendSystemChatRoom(
				roomID,
				fmt.Sprintf("%s changed nickname to %s", oldNick, displayNick),
				proto.SystemEventData{
					EventType:  proto.SystemEventUserNickChanged,
					ActorNick:  oldNick,
					TargetNick: displayNick,
				},
				nowMs,
			)
		}

	case proto.CmdTelemetry:
		if len(cmd.CmdPayload) != 10 {
			return
		}
		clientSendMs := binary.BigEndian.Uint64(cmd.CmdPayload[2:10])
		s.enqueueAndSend(sess, proto.CmdTelemetry, proto.EncodeTelemetryS2C(0, clientSendMs, uint64(nowMs)), nowMs)

	case proto.CmdModAction:
		s.handleModAction(sess, cmd.CmdPayload, nowMs)

	case proto.CmdInviteCreate:
		if len(cmd.CmdPayload) != 12 {
			return
		}
		if sess.Permissions&proto.PermIssueInvite == 0 {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrPermissionDenied, "missing IssueInvite permission"), nowMs)
			return
		}
		roleID := binary.BigEndian.Uint32(cmd.CmdPayload[0:4])
		maxUses := binary.BigEndian.Uint32(cmd.CmdPayload[4:8])
		ttlSec := binary.BigEndian.Uint32(cmd.CmdPayload[8:12])
		role, err := s.store.GetRoleByID(roleID)
		if err != nil {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "role not found"), nowMs)
			return
		}
		if role.Priority > sess.RolePriority {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrPermissionDenied, "cannot issue invite for higher role"), nowMs)
			return
		}
		creatorID := sess.UserID
		inv, err := s.store.CreateInvite(roleID, &creatorID, maxUses, ttlSec, "", now.Unix())
		if err != nil {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "create invite failed"), nowMs)
			return
		}
		url := proto.FormatInviteURL(s.cfg.PublicHost, s.cfg.PublicPort, s.cfg.StaticPub, inv.Code)
		s.enqueueAndSend(sess, proto.CmdInviteCreate, proto.EncodeInviteCreateS2C(url), nowMs)

	case proto.CmdDisconnect:
		s.removeSession(sess, nowMs, true, leaveReason{eventType: proto.SystemEventUserLeft})

	case proto.CmdChatMessage:
		text, err := proto.DecodeChatMessageC2S(cmd.CmdPayload)
		if err != nil {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "invalid or oversized chat message"), nowMs)
			return
		}
		if err := proto.ValidateChatMessageText(text); err != nil {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "invalid or oversized chat message"), nowMs)
			return
		}
		if !s.allowChatMessage(sess.UserID, now) {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "chat rate limit exceeded"), nowMs)
			return
		}

		sess.mu.Lock()
		if sess.closed {
			sess.mu.Unlock()
			return
		}
		roomID := sess.roomID
		nick := sess.nickname
		sess.mu.Unlock()

		msgPayload, err := proto.EncodeChatMessageS2C(proto.ChatMessage{
			Flags:        0,
			RoomID:       roomID,
			SenderUserID: sess.UserID,
			TimestampMs:  uint64(nowMs),
			Nickname:     nick,
			Text:         text,
		})
		if err != nil {
			s.enqueueAndSend(sess, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "invalid or oversized chat message"), nowMs)
			return
		}
		s.broadcastRoom(roomID, proto.CmdChatMessage, msgPayload, nowMs)
	}
}

func (s *Server) moveUserToRoom(actor *Session, target *Session, targetRoomID uint32, bypassLimits bool, nowMs int64) {
	var actorNick string
	if actor != nil && actor != target {
		actor.mu.Lock()
		actorNick = actor.nickname
		actor.mu.Unlock()
	}

	res, err := s.rooms.JoinRoom(target.UserID, targetRoomID, target.RolePriority, bypassLimits)
	if err != nil {
		code := proto.ErrInternalError
		switch {
		case errors.Is(err, rooms.ErrRoomFull):
			code = proto.ErrRoomFull
		case errors.Is(err, rooms.ErrPermissionDenied):
			code = proto.ErrPermissionDenied
		case errors.Is(err, rooms.ErrRoomNotFound):
			code = proto.ErrInternalError
		}
		s.enqueueAndSend(actor, proto.CmdError, proto.EncodeCmdError(code, err.Error()), nowMs)
		return
	}
	if !res.Changed {
		return
	}

	target.mu.Lock()
	wasPriority := target.isPrioritySpeaker
	nick := target.nickname
	target.roomID = targetRoomID
	target.isPrioritySpeaker = false
	var updatedRec proto.UserRecord
	if wasPriority {
		updatedRec = target.userRecordLocked()
	}
	target.mu.Unlock()
	s.relay.MovePeerRoom(target.SessionID, targetRoomID)

	// Send new room key to moving user, then notify everyone of room join.
	s.enqueueAndSend(target, proto.CmdRoomRekey, proto.EncodeRoomRekey(res.NewRoomID, res.NewKeyEpoch, res.NewRoomKey), nowMs)
	s.broadcastAll(proto.CmdRoomJoin, proto.EncodeRoomJoinS2C(target.UserID, targetRoomID), nowMs)
	if wasPriority {
		s.broadcastAll(proto.CmdUserState, proto.EncodeUserStateEvent(proto.UserEventUpdated, updatedRec), nowMs)
	}

	if res.OldRoomRekey != nil {
		s.sendRekeyNotice(res.OldRoomRekey, nowMs)
	}
	if res.OldRoomID != 0 && res.OldRoomID != res.NewRoomID && !res.OldRoomDeleted {
		s.sendSystemChatRoom(
			res.OldRoomID,
			fmt.Sprintf("%s moved to %s", nick, res.NewRoomName),
			proto.SystemEventData{
				EventType:    proto.SystemEventUserMovedRoom,
				Flag:         false,
				ActorNick:    actorNick,
				TargetNick:   nick,
				FromRoomName: res.OldRoomName,
				ToRoomName:   res.NewRoomName,
			},
			nowMs,
		)
	}
	if res.OldRoomID != res.NewRoomID {
		s.sendSystemChatRoom(
			res.NewRoomID,
			fmt.Sprintf("%s joined %s from %s", nick, res.NewRoomName, res.OldRoomName),
			proto.SystemEventData{
				EventType:    proto.SystemEventUserMovedRoom,
				Flag:         true,
				ActorNick:    actorNick,
				TargetNick:   nick,
				FromRoomName: res.OldRoomName,
				ToRoomName:   res.NewRoomName,
			},
			nowMs,
		)
	}
	if res.OldRoomDeleted {
		s.relay.DeleteRoom(res.OldRoomID)
		s.broadcastRoomList(nowMs)
		s.sendSystemChatAll(
			res.OldRoomID,
			fmt.Sprintf("Room %q deleted", res.OldRoomName),
			proto.SystemEventData{
				EventType: proto.SystemEventRoomDeleted,
				Flag:      false,
				RoomName:  res.OldRoomName,
			},
			nowMs,
		)
	}
}

func (s *Server) handleModAction(actor *Session, payload []byte, nowMs int64) {
	if len(payload) < 10 {
		return
	}
	action := payload[0]
	targetUserID := binary.BigEndian.Uint32(payload[1:5])
	targetRoomID := binary.BigEndian.Uint32(payload[5:9])
	reasonLen := int(payload[9])
	if 10+reasonLen != len(payload) {
		return
	}
	reason := string(payload[10 : 10+reasonLen])

	s.mu.RLock()
	targetSess := s.byUserID[targetUserID]
	s.mu.RUnlock()

	var targetPriority int32
	if targetSess != nil {
		targetPriority = targetSess.RolePriority
	} else if u, err := s.store.GetUserByID(targetUserID); err == nil {
		targetPriority = u.RolePriority
	} else {
		s.enqueueAndSend(actor, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "target user not found"), nowMs)
		return
	}

	if !rooms.CanModerate(actor.UserID, actor.RolePriority, actor.Permissions, targetUserID, targetPriority, action) {
		s.enqueueAndSend(actor, proto.CmdError, proto.EncodeCmdError(proto.ErrPermissionDenied, "moderation denied"), nowMs)
		return
	}

	actor.mu.Lock()
	actorNick := actor.nickname
	actor.mu.Unlock()

	switch action {
	case proto.ModActionKick:
		if targetSess == nil {
			return
		}
		s.kickSession(targetSess, proto.ErrPermissionDenied, reason, leaveReason{
			eventType: proto.SystemEventUserKicked,
			actorNick: actorNick,
		}, nowMs)

	case proto.ModActionBan:
		if err := s.store.BanUser(targetUserID, reason); err != nil {
			s.enqueueAndSend(actor, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "ban failed"), nowMs)
			return
		}
		if targetSess != nil {
			s.kickSession(targetSess, proto.ErrUserBanned, reason, leaveReason{
				eventType: proto.SystemEventUserBanned,
				actorNick: actorNick,
			}, nowMs)
		}

	case proto.ModActionServerMute, proto.ModActionServerUnmute:
		if targetSess == nil {
			return
		}
		muted := action == proto.ModActionServerMute
		targetSess.mu.Lock()
		if targetSess.closed {
			targetSess.mu.Unlock()
			return
		}
		targetSess.isServerMuted = muted
		s.relay.UpdatePeerMuteDeafen(targetSess.SessionID, targetSess.isServerMuted, targetSess.isDeafened)
		rec := targetSess.userRecordLocked()
		targetSess.mu.Unlock()
		s.broadcastAll(proto.CmdUserState, proto.EncodeUserStateEvent(proto.UserEventUpdated, rec), nowMs)

	case proto.ModActionMoveRoom:
		if targetSess == nil {
			return
		}
		s.moveUserToRoom(actor, targetSess, targetRoomID, true, nowMs)

	case proto.ModActionPrioritySpeakerOn, proto.ModActionPrioritySpeakerOff:
		if targetSess == nil {
			s.enqueueAndSend(actor, proto.CmdError, proto.EncodeCmdError(proto.ErrInternalError, "target user is offline"), nowMs)
			return
		}
		enabled := action == proto.ModActionPrioritySpeakerOn
		targetSess.mu.Lock()
		if targetSess.closed {
			targetSess.mu.Unlock()
			return
		}
		targetSess.isPrioritySpeaker = enabled
		targetRoomID := targetSess.roomID
		targetNick := targetSess.nickname
		rec := targetSess.userRecordLocked()
		targetSess.mu.Unlock()
		s.broadcastAll(proto.CmdUserState, proto.EncodeUserStateEvent(proto.UserEventUpdated, rec), nowMs)

		sysText := fmt.Sprintf("%s is now Priority Speaker", targetNick)
		if !enabled {
			sysText = fmt.Sprintf("%s is no longer Priority Speaker", targetNick)
		}
		s.sendSystemChatRoom(
			targetRoomID,
			sysText,
			proto.SystemEventData{
				EventType:  proto.SystemEventPrioritySpeakerChanged,
				Flag:       enabled,
				ActorNick:  actorNick,
				TargetNick: targetNick,
			},
			nowMs,
		)
	}
}

func (s *Server) kickSession(target *Session, errCode uint16, reason string, lr leaveReason, nowMs int64) {
	target.mu.Lock()
	if target.closed {
		target.mu.Unlock()
		return
	}
	addr := target.addr
	frames := target.arq.Enqueue(proto.CmdDisconnect, proto.EncodeCmdDisconnect(errCode, reason), nowMs)
	target.mu.Unlock()

	for _, f := range frames {
		if pkt, err := proto.EncodeControlWithAEAD(target.aeadS2C, proto.DirS2C, f); err == nil {
			s.sendRawPacket(pkt, addr)
		}
	}
	s.removeSession(target, nowMs, true, lr)
}

func (s *Server) handleRoamPing(pkt []byte, src netip.AddrPort, now time.Time) {
	if len(pkt) != proto.RoamHeaderLen+16+proto.AEADTagLen {
		return
	}
	sid := binary.BigEndian.Uint32(pkt[2:6])
	wireSeq := binary.BigEndian.Uint64(pkt[6:14])

	s.mu.RLock()
	sess, ok := s.sessions[sid]
	s.mu.RUnlock()
	if !ok {
		return
	}

	nowMs := now.UnixMilli()
	sess.mu.Lock()
	if sess.closed || !sess.roamReplay.Check(wireSeq) {
		sess.mu.Unlock()
		return
	}
	_, _, sendTimeUs, token, err := proto.DecodeRoam(sess.aeadC2S, proto.PktRoamPing, proto.DirC2S, pkt)
	if err != nil {
		sess.mu.Unlock()
		return
	}
	// Only after AEAD + replay verification succeeds do we migrate AddrPort!
	sess.roamReplay.Accept(wireSeq)
	sess.addr = src
	sess.lastRecvMs = nowMs
	sess.mu.Unlock()

	s.relay.UpdatePeerAddr(sid, src)
	pong := proto.EncodeRoam(sess.aeadS2C, proto.PktRoamPong, proto.DirS2C, sid, wireSeq, sendTimeUs, token)
	s.sendRawPacket(pong, src)
}

func (s *Server) handleKeepAlive(pkt []byte, _ netip.AddrPort, now time.Time) {
	if len(pkt) != proto.KeepAliveHeaderLen+8+proto.AEADTagLen {
		return
	}
	sid := binary.BigEndian.Uint32(pkt[2:6])
	wireSeq := binary.BigEndian.Uint64(pkt[6:14])

	s.mu.RLock()
	sess, ok := s.sessions[sid]
	s.mu.RUnlock()
	if !ok {
		return
	}

	nowMs := now.UnixMilli()
	sess.mu.Lock()
	if sess.closed || !sess.keepReplay.Check(wireSeq) {
		sess.mu.Unlock()
		return
	}
	if _, _, _, err := proto.DecodeKeepAlive(sess.aeadC2S, proto.DirC2S, pkt); err != nil {
		sess.mu.Unlock()
		return
	}
	sess.keepReplay.Accept(wireSeq)
	sess.lastRecvMs = nowMs
	addr := sess.addr
	respSeq := sess.keepAliveWireSeq
	sess.keepAliveWireSeq++
	sess.mu.Unlock()

	resp := proto.EncodeKeepAlive(sess.aeadS2C, proto.DirS2C, sid, respSeq, uint64(nowMs))
	s.sendRawPacket(resp, addr)
}

func (s *Server) onTick(now time.Time) {
	nowMs := now.UnixMilli()
	ghostMs := s.cfg.GhostTimeout.Milliseconds()

	s.mu.RLock()
	list := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		list = append(list, sess)
	}
	s.mu.RUnlock()

	for _, sess := range list {
		sess.mu.Lock()
		if sess.closed {
			sess.mu.Unlock()
			continue
		}
		lastRecv := sess.lastRecvMs
		sess.mu.Unlock()

		if relayRecv := s.relay.PeerLastRecvMs(sess.SessionID); relayRecv > lastRecv {
			lastRecv = relayRecv
		}
		if nowMs-lastRecv >= ghostMs {
			s.removeSession(sess, nowMs, true, leaveReason{
				eventType: proto.SystemEventUserLeft,
				timedOut:  true,
			})
			continue
		}

		timedOut, frames := sess.arq.PollRetransmit(nowMs)
		if timedOut {
			s.kickSession(sess, proto.ErrNetworkTimeout, "control ack timeout", leaveReason{
				eventType: proto.SystemEventUserLeft,
				timedOut:  true,
			}, nowMs)
			continue
		}
		if len(frames) > 0 {
			s.sendControlFrames(sess, frames)
		}
	}
}

func (s *Server) removeSession(sess *Session, nowMs int64, notify bool, lr leaveReason) {
	s.mu.Lock()
	cur, ok := s.sessions[sess.SessionID]
	if !ok || cur != sess {
		s.mu.Unlock()
		return
	}
	delete(s.sessions, sess.SessionID)
	if s.byUserID[sess.UserID] == sess {
		delete(s.byUserID, sess.UserID)
	}
	if s.byPubKey[sess.PubKey] == sess {
		delete(s.byPubKey, sess.PubKey)
	}
	s.mu.Unlock()

	sess.mu.Lock()
	sess.isPrioritySpeaker = false
	sess.closed = true
	nick := sess.nickname
	sess.mu.Unlock()

	s.relay.RemovePeer(sess.SessionID)

	leaveRes, _ := s.rooms.RemoveUser(sess.UserID)
	if leaveRes != nil {
		if leaveRes.RoomDeleted {
			s.relay.DeleteRoom(leaveRes.RoomID)
			if notify {
				s.broadcastRoomList(nowMs)
			}
		} else if leaveRes.Rekey != nil && notify {
			s.sendRekeyNotice(leaveRes.Rekey, nowMs)
		}
	}

	if notify {
		leftPayload := proto.EncodeUserStateEvent(proto.UserEventLeft, proto.UserRecord{UserID: sess.UserID})
		s.broadcastAll(proto.CmdUserState, leftPayload, nowMs)
		if leaveRes != nil {
			if leaveRes.RoomDeleted {
				s.sendSystemChatAll(
					leaveRes.RoomID,
					fmt.Sprintf("Room %q deleted", leaveRes.RoomName),
					proto.SystemEventData{
						EventType: proto.SystemEventRoomDeleted,
						Flag:      false,
						RoomName:  leaveRes.RoomName,
					},
					nowMs,
				)
			} else {
				switch lr.eventType {
				case proto.SystemEventUserKicked:
					s.sendSystemChatRoom(
						leaveRes.RoomID,
						fmt.Sprintf("%s was kicked from %s by %s", nick, leaveRes.RoomName, lr.actorNick),
						proto.SystemEventData{
							EventType:  proto.SystemEventUserKicked,
							ActorNick:  lr.actorNick,
							TargetNick: nick,
							RoomName:   leaveRes.RoomName,
						},
						nowMs,
					)
				case proto.SystemEventUserBanned:
					s.sendSystemChatRoom(
						leaveRes.RoomID,
						fmt.Sprintf("%s was banned from %s by %s", nick, leaveRes.RoomName, lr.actorNick),
						proto.SystemEventData{
							EventType:  proto.SystemEventUserBanned,
							ActorNick:  lr.actorNick,
							TargetNick: nick,
							RoomName:   leaveRes.RoomName,
						},
						nowMs,
					)
				default:
					text := fmt.Sprintf("%s left %s", nick, leaveRes.RoomName)
					if lr.timedOut {
						text = fmt.Sprintf("%s left %s (timed out)", nick, leaveRes.RoomName)
					}
					s.sendSystemChatRoom(
						leaveRes.RoomID,
						text,
						proto.SystemEventData{
							EventType:  proto.SystemEventUserLeft,
							Flag:       lr.timedOut,
							TargetNick: nick,
							RoomName:   leaveRes.RoomName,
						},
						nowMs,
					)
				}
			}
		}
	}
}

func (s *Server) sendRekeyNotice(rekey *rooms.RekeyNotice, nowMs int64) {
	if rekey == nil || len(rekey.RecipientUserID) == 0 {
		return
	}
	payload := proto.EncodeRoomRekey(rekey.RoomID, rekey.KeyEpoch, rekey.RoomKey)
	s.mu.RLock()
	targets := make([]*Session, 0, len(rekey.RecipientUserID))
	for _, uid := range rekey.RecipientUserID {
		if sess, ok := s.byUserID[uid]; ok {
			targets = append(targets, sess)
		}
	}
	s.mu.RUnlock()

	for _, sess := range targets {
		s.enqueueAndSend(sess, proto.CmdRoomRekey, payload, nowMs)
	}
}

func (s *Server) snapshotUserRecords() []proto.UserRecord {
	s.mu.RLock()
	list := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		list = append(list, sess)
	}
	s.mu.RUnlock()

	out := make([]proto.UserRecord, 0, len(list))
	for _, sess := range list {
		sess.mu.Lock()
		if !sess.closed {
			out = append(out, sess.userRecordLocked())
		}
		sess.mu.Unlock()
	}
	return out
}

func (s *Server) broadcastRoomList(nowMs int64) {
	for _, chunk := range proto.ChunkRoomList(s.rooms.SnapshotRooms()) {
		s.broadcastAll(proto.CmdRoomList, chunk, nowMs)
	}
}

func (s *Server) broadcastRoomListExcept(excludeSessionID uint32, nowMs int64) {
	for _, chunk := range proto.ChunkRoomList(s.rooms.SnapshotRooms()) {
		s.broadcastExcept(excludeSessionID, proto.CmdRoomList, chunk, nowMs)
	}
}

func (s *Server) broadcastRoom(roomID uint32, cmdType byte, payload []byte, nowMs int64) {
	s.mu.RLock()
	candidates := make([]*Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		candidates = append(candidates, sess)
	}
	s.mu.RUnlock()

	for _, sess := range candidates {
		sess.mu.Lock()
		inRoom := !sess.closed && sess.roomID == roomID
		sess.mu.Unlock()
		if inRoom {
			s.enqueueAndSend(sess, cmdType, payload, nowMs)
		}
	}
}

func buildSystemChatPayload(roomID uint32, text string, evt proto.SystemEventData, nowMs int64) ([]byte, error) {
	flags := byte(proto.ChatFlagSystem)
	if evt.EventType != proto.SystemEventNone {
		flags |= proto.ChatFlagHasSystemData
	}
	return proto.EncodeChatMessageS2C(proto.ChatMessage{
		Flags:        flags,
		RoomID:       roomID,
		SenderUserID: 0,
		TimestampMs:  uint64(nowMs),
		Nickname:     "",
		Text:         text,
		SystemEvent:  evt,
	})
}

func (s *Server) sendSystemChatRoom(roomID uint32, text string, evt proto.SystemEventData, nowMs int64) {
	payload, err := buildSystemChatPayload(roomID, text, evt, nowMs)
	if err != nil {
		return
	}
	s.broadcastRoom(roomID, proto.CmdChatMessage, payload, nowMs)
}

func (s *Server) sendSystemChatAll(roomID uint32, text string, evt proto.SystemEventData, nowMs int64) {
	payload, err := buildSystemChatPayload(roomID, text, evt, nowMs)
	if err != nil {
		return
	}
	s.broadcastAll(proto.CmdChatMessage, payload, nowMs)
}

func (s *Server) sendSystemChatAllExcept(excludeSessionID uint32, roomID uint32, text string, evt proto.SystemEventData, nowMs int64) {
	payload, err := buildSystemChatPayload(roomID, text, evt, nowMs)
	if err != nil {
		return
	}
	s.broadcastExcept(excludeSessionID, proto.CmdChatMessage, payload, nowMs)
}

func (s *Server) broadcastAll(cmdType byte, payload []byte, nowMs int64) {
	s.broadcastExcept(0, cmdType, payload, nowMs)
}

func (s *Server) broadcastExcept(excludeSessionID uint32, cmdType byte, payload []byte, nowMs int64) {
	s.mu.RLock()
	targets := make([]*Session, 0, len(s.sessions))
	for sid, sess := range s.sessions {
		if sid != excludeSessionID {
			targets = append(targets, sess)
		}
	}
	s.mu.RUnlock()

	for _, sess := range targets {
		s.enqueueAndSend(sess, cmdType, payload, nowMs)
	}
}

func (s *Server) ActiveSessionCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}
