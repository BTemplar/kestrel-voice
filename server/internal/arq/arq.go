package arq

import (
	"sync"

	"kvp-server/internal/proto"
)

// ReplayWindow implements a 64-packet sliding window replay check for WireSeq >= 1.
type ReplayWindow struct {
	maxSeq uint64
	bitmap uint64
}

// Check verifies whether seq is fresh without mutating window state (call before AEAD open).
func (w *ReplayWindow) Check(seq uint64) bool {
	if seq == 0 {
		return false
	}
	if seq > w.maxSeq {
		return true
	}
	diff := w.maxSeq - seq
	if diff >= 64 {
		return false
	}
	return (w.bitmap & (uint64(1) << diff)) == 0
}

// Accept commits seq into the replay window (call only after AEAD verification succeeds).
func (w *ReplayWindow) Accept(seq uint64) {
	if seq == 0 {
		return
	}
	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= 64 {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.maxSeq = seq
		return
	}
	diff := w.maxSeq - seq
	if diff < 64 {
		w.bitmap |= uint64(1) << diff
	}
}

type rxSlot struct {
	valid      bool
	cmdType    byte
	cmdPayload []byte
}

type txItem struct {
	reliableSeq uint32
	cmdType     byte
	cmdPayload  []byte
	firstSentMs int64
	lastSentMs  int64
	rtoMs       int64
	retries     int
}

type pendingItem struct {
	cmdType    byte
	cmdPayload []byte
}

// DeliveredCmd is an in-order reliable command ready for application handling.
type DeliveredCmd struct {
	ReliableSeq uint32
	CmdType     byte
	CmdPayload  []byte
}

// Endpoint manages Control ARQ (window 32, SACK bitmap, WireSeq assignment, RTO).
// Safe for concurrent use.
type Endpoint struct {
	mu        sync.Mutex
	sessionID uint32

	// WireSeq generator (shared monotonically across outgoing Control packets).
	nextWireSeq uint64

	// Inbound reliable state.
	ackReliableSeq uint32
	ackBitmap      uint32
	rxBuf          [proto.ControlWindowSize]rxSlot
	needAck        bool

	// Outbound reliable state.
	nextReliableSeq uint32
	inflight        []*txItem
	pending         []pendingItem
	rttMs           int64
}

func NewEndpoint(sessionID uint32) *Endpoint {
	return &Endpoint{
		sessionID:       sessionID,
		nextWireSeq:     1,
		nextReliableSeq: 1,
		rttMs:           50,
	}
}

func (e *Endpoint) NextWireSeq() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.nextWireSeq
	e.nextWireSeq++
	return s
}

func (e *Endpoint) baseRTO() int64 {
	rto := 2 * e.rttMs
	if rto < proto.ControlRTOMinMs {
		rto = proto.ControlRTOMinMs
	}
	if rto > proto.ControlRTOMaxMs {
		rto = proto.ControlRTOMaxMs
	}
	return rto
}

// Enqueue adds a reliable Control command and returns any frames ready for immediate transmission.
func (e *Endpoint) Enqueue(cmdType byte, payload []byte, nowMs int64) []proto.ControlFrame {
	e.mu.Lock()
	defer e.mu.Unlock()

	cp := append([]byte(nil), payload...)
	if len(e.inflight) < proto.ControlWindowSize {
		item := &txItem{
			reliableSeq: e.nextReliableSeq,
			cmdType:     cmdType,
			cmdPayload:  cp,
			firstSentMs: nowMs,
			lastSentMs:  nowMs,
			rtoMs:       e.baseRTO(),
		}
		e.nextReliableSeq++
		e.inflight = append(e.inflight, item)
		e.needAck = false
		return []proto.ControlFrame{e.makeDataFrameLocked(item)}
	}
	e.pending = append(e.pending, pendingItem{cmdType: cmdType, cmdPayload: cp})
	return nil
}

// HandleIncoming processes an authenticated ControlFrame, returning in-order delivered commands
// and any outbound ControlFrames (promoted pending items or AckOnly frame) to send immediately.
func (e *Endpoint) HandleIncoming(f *proto.ControlFrame, nowMs int64) (delivered []DeliveredCmd, toSend []proto.ControlFrame) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// 1. Process peer's ACK + SACK bitmap.
	promoted := e.processAckLocked(f.AckReliableSeq, f.AckBitmap, nowMs)
	toSend = append(toSend, promoted...)

	// 2. Process inbound reliable message if HasMessage is set.
	if f.Flags&proto.FlagControlHasMessage != 0 && f.ReliableSeq > 0 {
		e.needAck = true
		if f.ReliableSeq > e.ackReliableSeq {
			diff := f.ReliableSeq - e.ackReliableSeq
			if diff <= proto.ControlWindowSize {
				bit := uint32(1) << (diff - 1)
				if e.ackBitmap&bit == 0 {
					idx := f.ReliableSeq % proto.ControlWindowSize
					e.rxBuf[idx] = rxSlot{
						valid:      true,
						cmdType:    f.CmdType,
						cmdPayload: append([]byte(nil), f.CmdPayload...),
					}
					e.ackBitmap |= bit
				}
				// Advance contiguous ackReliableSeq while bit 0 is set.
				for e.ackBitmap&1 != 0 {
					nextSeq := e.ackReliableSeq + 1
					idx := nextSeq % proto.ControlWindowSize
					slot := e.rxBuf[idx]
					if slot.valid {
						delivered = append(delivered, DeliveredCmd{
							ReliableSeq: nextSeq,
							CmdType:     slot.cmdType,
							CmdPayload:  slot.cmdPayload,
						})
						e.rxBuf[idx] = rxSlot{}
					}
					e.ackReliableSeq = nextSeq
					e.ackBitmap >>= 1
				}
			}
		}
	}

	// 3. If an inbound message arrived and we didn't already piggyback our ACK onto an outgoing frame, emit AckOnly.
	if e.needAck && len(toSend) == 0 {
		e.needAck = false
		toSend = append(toSend, e.makeAckOnlyFrameLocked())
	} else if len(toSend) > 0 {
		e.needAck = false
	}

	return delivered, toSend
}

// PollRetransmit returns retransmissions due at nowMs and whether any active command exceeded 15s timeout.
func (e *Endpoint) PollRetransmit(nowMs int64) (timedOut bool, toSend []proto.ControlFrame) {
	e.mu.Lock()
	defer e.mu.Unlock()

	for _, item := range e.inflight {
		if nowMs-item.firstSentMs >= proto.ControlAckTimeoutMs {
			return true, nil
		}
		if nowMs-item.lastSentMs >= item.rtoMs {
			item.retries++
			item.rtoMs *= 2
			if item.rtoMs > proto.ControlRTOMaxMs {
				item.rtoMs = proto.ControlRTOMaxMs
			}
			item.lastSentMs = nowMs
			e.needAck = false
			toSend = append(toSend, e.makeDataFrameLocked(item))
		}
	}
	if e.needAck && len(toSend) == 0 {
		e.needAck = false
		toSend = append(toSend, e.makeAckOnlyFrameLocked())
	}
	return false, toSend
}

func (e *Endpoint) AckState() (ackSeq, ackBitmap uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ackReliableSeq, e.ackBitmap
}

func (e *Endpoint) InflightCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.inflight)
}

func (e *Endpoint) RTTMs() uint32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rttMs < 0 {
		return 0
	}
	return uint32(e.rttMs)
}

func (e *Endpoint) processAckLocked(ackSeq, ackBitmap uint32, nowMs int64) []proto.ControlFrame {
	kept := e.inflight[:0]
	for _, item := range e.inflight {
		acked := false
		if item.reliableSeq <= ackSeq {
			acked = true
		} else {
			diff := item.reliableSeq - ackSeq
			if diff >= 1 && diff <= proto.ControlWindowSize {
				if ackBitmap&(uint32(1)<<(diff-1)) != 0 {
					acked = true
				}
			}
		}
		if acked {
			if item.retries == 0 && nowMs >= item.firstSentMs {
				sample := nowMs - item.firstSentMs
				e.rttMs = (7*e.rttMs + sample) / 8
			}
		} else {
			kept = append(kept, item)
		}
	}
	e.inflight = kept

	var promoted []proto.ControlFrame
	for len(e.inflight) < proto.ControlWindowSize && len(e.pending) > 0 {
		p := e.pending[0]
		e.pending = e.pending[1:]
		item := &txItem{
			reliableSeq: e.nextReliableSeq,
			cmdType:     p.cmdType,
			cmdPayload:  p.cmdPayload,
			firstSentMs: nowMs,
			lastSentMs:  nowMs,
			rtoMs:       e.baseRTO(),
		}
		e.nextReliableSeq++
		e.inflight = append(e.inflight, item)
		promoted = append(promoted, e.makeDataFrameLocked(item))
	}
	return promoted
}

func (e *Endpoint) makeDataFrameLocked(item *txItem) proto.ControlFrame {
	ws := e.nextWireSeq
	e.nextWireSeq++
	return proto.ControlFrame{
		Flags:          proto.FlagControlHasMessage,
		SessionID:      e.sessionID,
		WireSeq:        ws,
		AckReliableSeq: e.ackReliableSeq,
		AckBitmap:      e.ackBitmap,
		ReliableSeq:    item.reliableSeq,
		CmdType:        item.cmdType,
		CmdPayload:     item.cmdPayload,
	}
}

func (e *Endpoint) makeAckOnlyFrameLocked() proto.ControlFrame {
	ws := e.nextWireSeq
	e.nextWireSeq++
	return proto.ControlFrame{
		Flags:          proto.FlagControlAckOnly,
		SessionID:      e.sessionID,
		WireSeq:        ws,
		AckReliableSeq: e.ackReliableSeq,
		AckBitmap:      e.ackBitmap,
		ReliableSeq:    0,
		CmdType:        proto.CmdNOP,
	}
}
