package arq

import (
	"testing"

	"kvp-server/internal/proto"
)

func TestReplayWindow(t *testing.T) {
	var rw ReplayWindow
	if rw.Check(0) {
		t.Fatal("WireSeq 0 must be rejected")
	}
	if !rw.Check(1) {
		t.Fatal("WireSeq 1 must be accepted")
	}
	rw.Accept(1)
	if rw.Check(1) {
		t.Fatal("duplicate WireSeq 1 must be rejected")
	}
	if !rw.Check(70) {
		t.Fatal("WireSeq 70 must be accepted")
	}
	rw.Accept(70)
	if rw.Check(6) {
		t.Fatal("WireSeq 6 (diff=64) must be rejected as too old")
	}
	if !rw.Check(7) {
		t.Fatal("WireSeq 7 (diff=63) must be accepted")
	}
	rw.Accept(7)
	if rw.Check(7) {
		t.Fatal("duplicate WireSeq 7 must be rejected")
	}
}

func TestARQWindow32AndSACK(t *testing.T) {
	srv := NewEndpoint(0x11223344)
	cli := NewEndpoint(0x11223344)

	// Enqueue 35 messages: first 32 go inflight, 3 stay pending.
	var frames []proto.ControlFrame
	for i := 0; i < 35; i++ {
		out := srv.Enqueue(proto.CmdRoomJoin, []byte{byte(i)}, 1000)
		frames = append(frames, out...)
	}
	if len(frames) != 32 {
		t.Fatalf("expected 32 inflight frames, got %d", len(frames))
	}
	if srv.InflightCount() != 32 {
		t.Fatalf("expected inflight=32, got %d", srv.InflightCount())
	}

	// Simulate packet #1 lost, packets #2 and #3 arrive out-of-order at client.
	deliv, _ := cli.HandleIncoming(&frames[1], 1010)
	if len(deliv) != 0 {
		t.Fatalf("expected no ordered delivery yet, got %d", len(deliv))
	}
	deliv, ackFrame := cli.HandleIncoming(&frames[2], 1015)
	if len(deliv) != 0 {
		t.Fatalf("expected no ordered delivery yet, got %d", len(deliv))
	}
	if len(ackFrame) != 1 || ackFrame[0].AckReliableSeq != 0 || ackFrame[0].AckBitmap != 0b110 {
		t.Fatalf("unexpected SACK frame: %+v", ackFrame)
	}

	// Deliver ackFrame to srv: #2 and #3 should be SACKed, freeing 2 slots and promoting #33 and #34!
	_, promoted := srv.HandleIncoming(&ackFrame[0], 1020)
	if len(promoted) != 2 {
		t.Fatalf("expected 2 promoted frames, got %d", len(promoted))
	}
	if promoted[0].ReliableSeq != 33 || promoted[1].ReliableSeq != 34 {
		t.Fatalf("unexpected promoted reliableSeqs: %d, %d", promoted[0].ReliableSeq, promoted[1].ReliableSeq)
	}

	// Retransmit #1 after RTO: must keep ReliableSeq=1 and get a new WireSeq!
	timedOut, retx := srv.PollRetransmit(1300)
	if timedOut {
		t.Fatal("unexpected timeout at 1300ms")
	}
	if len(retx) == 0 || retx[0].ReliableSeq != 1 || retx[0].WireSeq == frames[0].WireSeq {
		t.Fatalf("retransmit must keep ReliableSeq=1 and bump WireSeq: %+v", retx)
	}

	// Now packet #1 arrives at client -> delivers #1, #2, #3 in order!
	deliv, _ = cli.HandleIncoming(&retx[0], 1310)
	if len(deliv) != 3 || deliv[0].ReliableSeq != 1 || deliv[1].ReliableSeq != 2 || deliv[2].ReliableSeq != 3 {
		t.Fatalf("expected ordered delivery 1,2,3, got %+v", deliv)
	}
	ackSeq, ackMap := cli.AckState()
	if ackSeq != 3 || ackMap != 0 {
		t.Fatalf("expected ackSeq=3 ackBitmap=0, got %d %b", ackSeq, ackMap)
	}

	// Timeout check at +15000ms.
	timedOut, _ = srv.PollRetransmit(17000)
	if !timedOut {
		t.Fatal("expected ControlAckTimeout after 15s")
	}
}
