package media

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"kvp-server/internal/proto"
)

type noopSink struct {
	count atomic.Uint64
}

func (n *noopSink) SendUDP(_ []byte, _ netip.AddrPort) {
	n.count.Add(1)
}

type captureSink struct {
	last []byte
	to   []netip.AddrPort
}

func (c *captureSink) SendUDP(pkt []byte, addr netip.AddrPort) {
	c.last = append([]byte(nil), pkt...)
	c.to = append(c.to, addr)
}

func makeVoicePacket(flags byte, sid, uid, rid, epoch, seq uint32, payloadLen int) []byte {
	pkt := make([]byte, proto.VoiceHeaderLen+payloadLen+proto.AEADTagLen)
	pkt[0] = proto.PktVoice
	pkt[1] = flags
	binary.BigEndian.PutUint32(pkt[2:6], sid)
	binary.BigEndian.PutUint32(pkt[6:10], uid)
	binary.BigEndian.PutUint32(pkt[10:14], rid)
	binary.BigEndian.PutUint32(pkt[14:18], epoch)
	binary.BigEndian.PutUint32(pkt[18:22], seq)
	for i := proto.VoiceHeaderLen; i < len(pkt); i++ {
		pkt[i] = byte(i)
	}
	return pkt
}

func TestRelayFilteringAndRateLimit(t *testing.T) {
	sink := &captureSink{}
	r := NewRelay(sink, false, [32]byte{})
	r.SetRoomMinPriority(1, 0)
	r.SetRoomMinPriority(2, 50)

	now := time.Now().UnixNano()
	a1 := netip.MustParseAddrPort("127.0.0.1:5001")
	a2 := netip.MustParseAddrPort("127.0.0.1:5002")
	a3 := netip.MustParseAddrPort("127.0.0.1:5003")

	r.UpsertPeer(10, 1001, 1, 10, proto.PermSpeak, false, false, a1, now)
	r.UpsertPeer(20, 1002, 1, 10, proto.PermSpeak, false, false, a2, now)
	r.UpsertPeer(30, 1003, 1, 10, proto.PermSpeak, false, true, a3, now) // deafened

	pkt := makeVoicePacket(0, 10, 1001, 1, 1, 1, 40)
	orig := append([]byte(nil), pkt...)
	if !r.HandleVoicePacket(pkt, now) {
		t.Fatal("expected valid voice packet to be relayed")
	}
	// Must relay only to user 1002 (exclude sender 1001 and deafened 1003), without modifying bytes!
	if len(sink.to) != 1 || sink.to[0] != a2 {
		t.Fatalf("unexpected relay recipients: %+v", sink.to)
	}
	if !bytes.Equal(sink.last, orig) {
		t.Fatal("relay modified packet bytes")
	}

	// Spoofed SenderUserID must be dropped.
	spoof := makeVoicePacket(0, 10, 1002, 1, 1, 2, 40)
	if r.HandleVoicePacket(spoof, now) {
		t.Fatal("spoofed senderUserID must be dropped")
	}

	// Whisper to room 2 (minPrio=50) by prio=10 must be dropped.
	whisper := makeVoicePacket(proto.VoiceFlagWhisper, 10, 1001, 2, 1, 3, 40)
	if r.HandleVoicePacket(whisper, now) {
		t.Fatal("unauthorized whisper must be dropped")
	}

	// Server-muted sender must be dropped.
	r.UpdatePeerMuteDeafen(10, true, false)
	if r.HandleVoicePacket(pkt, now) {
		t.Fatal("server-muted sender must be dropped")
	}
	r.UpdatePeerMuteDeafen(10, false, false)

	// Rate limit: 65 pkt/sec (initial burst 65, 1 already sent => 64 more allowed at same timestamp, 66th dropped).
	accepted := 0
	for i := 0; i < 80; i++ {
		if r.HandleVoicePacket(pkt, now) {
			accepted++
		}
	}
	if accepted != 64 {
		t.Fatalf("expected 64 remaining packets in 65 pps bucket, got %d", accepted)
	}
}

func BenchmarkVoiceRelay(b *testing.B) {
	sink := &noopSink{}
	r := NewRelay(sink, false, [32]byte{})
	r.SetRoomMinPriority(1, 0)

	now := time.Now().UnixNano()
	r.UpsertPeer(10, 1001, 1, 10, proto.PermSpeak, false, false, netip.MustParseAddrPort("127.0.0.1:5001"), now)
	r.UpsertPeer(20, 1002, 1, 10, proto.PermSpeak, false, false, netip.MustParseAddrPort("127.0.0.1:5002"), now)
	r.UpsertPeer(30, 1003, 1, 10, proto.PermSpeak, false, false, netip.MustParseAddrPort("127.0.0.1:5003"), now)

	pool := NewPacketPool()
	raw := makeVoicePacket(0x01, 10, 1001, 1, 1, 1, 64)
	pktLen := len(raw)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf := pool.Get()
		copy(buf.Data[:pktLen], raw)
		// Advance time by 20ms per iteration so rate limiter stays open without allocations.
		r.HandleVoicePacket(buf.Data[:pktLen], now+int64(i)*20_000_000)
		pool.Put(buf)
	}
}
