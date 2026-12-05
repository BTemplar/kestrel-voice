package media

import (
	"encoding/binary"
	"hash"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/blake2b"

	"kvp-server/internal/proto"
)

const rateUnit int64 = 1_000_000_000 // 1 second in nanoseconds

// PacketBuf is a fixed-size datagram buffer managed via sync.Pool for zero-allocation relay.
type PacketBuf struct {
	Data [proto.MaxUDPDatagramBytes]byte
}

// PacketPool provides reusable 1200-byte packet buffers.
type PacketPool struct {
	pool sync.Pool
}

func NewPacketPool() *PacketPool {
	return &PacketPool{
		pool: sync.Pool{
			New: func() any {
				return new(PacketBuf)
			},
		},
	}
}

func (p *PacketPool) Get() *PacketBuf {
	return p.pool.Get().(*PacketBuf)
}

func (p *PacketPool) Put(b *PacketBuf) {
	if b != nil {
		p.pool.Put(b)
	}
}

// RateLimiter enforces max 65 packets/sec per UserID without allocations.
type RateLimiter struct {
	mu       sync.Mutex
	tokens   int64
	lastNano int64
	maxRate  int64
}

func NewRateLimiter(pps int64, nowNano int64) RateLimiter {
	return RateLimiter{
		tokens:   pps * rateUnit,
		lastNano: nowNano,
		maxRate:  pps,
	}
}

func (rl *RateLimiter) Allow(nowNano int64) bool {
	rl.mu.Lock()
	if nowNano > rl.lastNano {
		elapsed := nowNano - rl.lastNano
		if elapsed > rateUnit {
			elapsed = rateUnit
		}
		rl.tokens += elapsed * rl.maxRate
		maxTokens := rl.maxRate * rateUnit
		if rl.tokens > maxTokens {
			rl.tokens = maxTokens
		}
		rl.lastNano = nowNano
	}
	allowed := rl.tokens >= rateUnit
	if allowed {
		rl.tokens -= rateUnit
	}
	rl.mu.Unlock()
	return allowed
}

// PeerState holds hot-path voice routing metadata for an active session.
type PeerState struct {
	SessionID     uint32
	UserID        uint32
	RoomID        uint32
	RolePriority  int32
	Permissions   uint64
	IsServerMuted atomic.Bool
	IsDeafened    atomic.Bool
	LastRecvMs    atomic.Int64
	Addr          atomic.Pointer[netip.AddrPort]
	Limiter       RateLimiter
}

// PacketSink abstracts UDP datagram output while allowing 0-alloc sends.
type PacketSink interface {
	SendUDP(pkt []byte, addr netip.AddrPort)
}

// UDPSink sends packets directly through *net.UDPConn using WriteMsgUDPAddrPort (0 allocs).
type UDPSink struct {
	Conn *net.UDPConn
}

func (s UDPSink) SendUDP(pkt []byte, addr netip.AddrPort) {
	if s.Conn != nil {
		_, _, _ = s.Conn.WriteMsgUDPAddrPort(pkt, nil, addr)
	}
}

// Relay performs zero-decrypt forwarding of Voice (0x20) packets.
// It never stores RoomKey and never decrypts or modifies Opus payloads.
type Relay struct {
	sink                PacketSink
	enableHeaderMasking bool
	maskKey             [32]byte
	hashPool            sync.Pool

	mu          sync.RWMutex
	sessions    map[uint32]*PeerState
	rooms       map[uint32][]*PeerState
	roomMinPrio map[uint32]int32

	RelayedPackets atomic.Uint64
	DroppedPackets atomic.Uint64
}

func NewRelay(sink PacketSink, enableHeaderMasking bool, maskKey [32]byte) *Relay {
	r := &Relay{
		sink:                sink,
		enableHeaderMasking: enableHeaderMasking,
		maskKey:             maskKey,
		sessions:            make(map[uint32]*PeerState),
		rooms:               make(map[uint32][]*PeerState),
		roomMinPrio:         make(map[uint32]int32),
	}
	if enableHeaderMasking {
		r.hashPool = sync.Pool{
			New: func() any {
				h, _ := blake2b.New256(r.maskKey[:])
				return h
			},
		}
	}
	return r
}

func (r *Relay) SetRoomMinPriority(roomID uint32, minPrio int32) {
	r.mu.Lock()
	r.roomMinPrio[roomID] = minPrio
	r.mu.Unlock()
}

func (r *Relay) DeleteRoom(roomID uint32) {
	r.mu.Lock()
	delete(r.roomMinPrio, roomID)
	delete(r.rooms, roomID)
	r.mu.Unlock()
}

func (r *Relay) UpsertPeer(
	sessionID, userID, roomID uint32,
	rolePriority int32,
	permissions uint64,
	isServerMuted, isDeafened bool,
	addr netip.AddrPort,
	nowNano int64,
) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if old, ok := r.sessions[sessionID]; ok {
		if old.RoomID != roomID {
			r.removeFromRoomLocked(old.RoomID, sessionID)
			old.RoomID = roomID
			r.rooms[roomID] = append(r.rooms[roomID], old)
		}
		old.RolePriority = rolePriority
		old.Permissions = permissions
		old.IsServerMuted.Store(isServerMuted)
		old.IsDeafened.Store(isDeafened)
		a := addr
		old.Addr.Store(&a)
		return
	}

	p := &PeerState{
		SessionID:    sessionID,
		UserID:       userID,
		RoomID:       roomID,
		RolePriority: rolePriority,
		Permissions:  permissions,
		Limiter:      NewRateLimiter(proto.VoiceRateLimitPPS, nowNano),
	}
	p.IsServerMuted.Store(isServerMuted)
	p.IsDeafened.Store(isDeafened)
	p.LastRecvMs.Store(nowNano / 1_000_000)
	a := addr
	p.Addr.Store(&a)

	r.sessions[sessionID] = p
	r.rooms[roomID] = append(r.rooms[roomID], p)
}

func (r *Relay) MovePeerRoom(sessionID, newRoomID uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.sessions[sessionID]
	if !ok || p.RoomID == newRoomID {
		return
	}
	r.removeFromRoomLocked(p.RoomID, sessionID)
	p.RoomID = newRoomID
	r.rooms[newRoomID] = append(r.rooms[newRoomID], p)
}

func (r *Relay) UpdatePeerAddr(sessionID uint32, addr netip.AddrPort) {
	r.mu.RLock()
	p, ok := r.sessions[sessionID]
	r.mu.RUnlock()
	if ok {
		a := addr
		p.Addr.Store(&a)
	}
}

func (r *Relay) UpdatePeerMuteDeafen(sessionID uint32, isServerMuted, isDeafened bool) {
	r.mu.RLock()
	p, ok := r.sessions[sessionID]
	r.mu.RUnlock()
	if ok {
		p.IsServerMuted.Store(isServerMuted)
		p.IsDeafened.Store(isDeafened)
	}
}

func (r *Relay) PeerLastRecvMs(sessionID uint32) int64 {
	r.mu.RLock()
	p, ok := r.sessions[sessionID]
	r.mu.RUnlock()
	if !ok {
		return 0
	}
	return p.LastRecvMs.Load()
}

func (r *Relay) RemovePeer(sessionID uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.sessions[sessionID]
	if !ok {
		return
	}
	delete(r.sessions, sessionID)
	r.removeFromRoomLocked(p.RoomID, sessionID)
}

func (r *Relay) removeFromRoomLocked(roomID, sessionID uint32) {
	list := r.rooms[roomID]
	for i, peer := range list {
		if peer.SessionID == sessionID {
			list[i] = list[len(list)-1]
			list[len(list)-1] = nil
			list = list[:len(list)-1]
			if len(list) == 0 {
				delete(r.rooms, roomID)
			} else {
				r.rooms[roomID] = list
			}
			return
		}
	}
}

func (r *Relay) maskHeaderZeroAlloc(pkt []byte) {
	end := 34
	if len(pkt) < end {
		end = len(pkt)
	}
	h := r.hashPool.Get().(hash.Hash)
	h.Reset()
	_, _ = h.Write(pkt[2:end])
	var sum [32]byte
	h.Sum(sum[:0])
	r.hashPool.Put(h)
	pkt[0] ^= sum[0]
	pkt[1] ^= sum[1]
}

// HandleVoicePacket validates header metadata and forwards pkt zero-decrypt & zero-alloc
// to all eligible recipients in the target room. pkt must already be unmasked at [0..1].
func (r *Relay) HandleVoicePacket(pkt []byte, nowNano int64) bool {
	if len(pkt) < proto.MinPacketBytes || len(pkt) > proto.MaxUDPDatagramBytes {
		r.DroppedPackets.Add(1)
		return false
	}
	if pkt[0] != proto.PktVoice {
		r.DroppedPackets.Add(1)
		return false
	}

	flags := pkt[1]
	sessionID := binary.BigEndian.Uint32(pkt[2:6])
	senderUserID := binary.BigEndian.Uint32(pkt[6:10])
	roomID := binary.BigEndian.Uint32(pkt[10:14])

	r.mu.RLock()
	sender, ok := r.sessions[sessionID]
	if !ok || sender.UserID != senderUserID {
		r.mu.RUnlock()
		r.DroppedPackets.Add(1)
		return false
	}
	if sender.Permissions&proto.PermSpeak == 0 || sender.IsServerMuted.Load() {
		r.mu.RUnlock()
		r.DroppedPackets.Add(1)
		return false
	}
	if flags&proto.VoiceFlagWhisper != 0 {
		minPrio, exists := r.roomMinPrio[roomID]
		if !exists || sender.RolePriority < minPrio {
			r.mu.RUnlock()
			r.DroppedPackets.Add(1)
			return false
		}
	} else if roomID != sender.RoomID {
		r.mu.RUnlock()
		r.DroppedPackets.Add(1)
		return false
	}

	sender.LastRecvMs.Store(nowNano / 1_000_000)

	if !sender.Limiter.Allow(nowNano) {
		r.mu.RUnlock()
		r.DroppedPackets.Add(1)
		return false
	}

	targets := r.rooms[roomID]
	if len(targets) == 0 {
		r.mu.RUnlock()
		return false
	}

	if r.enableHeaderMasking {
		r.maskHeaderZeroAlloc(pkt)
	}

	var sent uint64
	for _, peer := range targets {
		if peer.UserID == senderUserID || peer.IsDeafened.Load() {
			continue
		}
		addrPtr := peer.Addr.Load()
		if addrPtr == nil {
			continue
		}
		r.sink.SendUDP(pkt, *addrPtr)
		sent++
	}
	r.mu.RUnlock()

	if sent > 0 {
		r.RelayedPackets.Add(sent)
	}
	return true
}
