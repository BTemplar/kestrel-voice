package server

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"kvp-server/internal/proto"
)

func decodeCmdError(payload []byte) (uint16, string, error) {
	if len(payload) < 4 {
		return 0, "", fmt.Errorf("short CmdError payload: %d", len(payload))
	}
	code := binary.BigEndian.Uint16(payload[0:2])
	dlen := int(binary.BigEndian.Uint16(payload[2:4]))
	if 4+dlen != len(payload) {
		return 0, "", fmt.Errorf("malformed CmdError payload: len=%d dlen=%d", len(payload), dlen)
	}
	return code, string(payload[4 : 4+dlen]), nil
}

func recvChatMessagesUntil(t *testing.T, c *testClient, dstServer *Server, timeout time.Duration, pred func(proto.ChatMessage) bool) proto.ChatMessage {
	t.Helper()
	dst := dstServer.AddrPort()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(rem))
		buf := make([]byte, proto.MaxUDPDatagramBytes)
		n, _, err := c.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			continue
		}
		pkt := buf[:n]
		if c.maskHeader {
			proto.ApplyHeaderMask(c.kMask, pkt)
		}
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
			if d.CmdType != proto.CmdChatMessage {
				continue
			}
			msg, err := proto.DecodeChatMessageS2C(d.CmdPayload)
			if err != nil {
				t.Fatalf("DecodeChatMessageS2C: %v", err)
			}
			if pred == nil || pred(*msg) {
				return *msg
			}
		}
	}
	t.Fatalf("timed out waiting for matching CmdChatMessage")
	return proto.ChatMessage{}
}

func expectNoChatMessageMatching(t *testing.T, c *testClient, dstServer *Server, timeout time.Duration, pred func(proto.ChatMessage) bool) {
	t.Helper()
	dst := dstServer.AddrPort()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rem := time.Until(deadline)
		if rem <= 0 {
			return
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(rem))
		buf := make([]byte, proto.MaxUDPDatagramBytes)
		n, _, err := c.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]
		if c.maskHeader {
			proto.ApplyHeaderMask(c.kMask, pkt)
		}
		if pkt[0] != proto.PktControl {
			continue
		}
		f, err := proto.DecodeControlWithAEAD(c.aeadS2C, proto.DirS2C, pkt)
		if err != nil {
			continue
		}
		deliv, acks := c.arq.HandleIncoming(f, time.Now().UnixMilli())
		for _, a := range acks {
			apkt, _ := proto.EncodeControlWithAEAD(c.aeadC2S, proto.DirC2S, a)
			c.send(t, dst, apkt)
		}
		for _, d := range deliv {
			if d.CmdType != proto.CmdChatMessage {
				continue
			}
			msg, err := proto.DecodeChatMessageS2C(d.CmdPayload)
			if err != nil {
				t.Fatalf("DecodeChatMessageS2C: %v", err)
			}
			if pred == nil || pred(*msg) {
				t.Fatalf("unexpected CmdChatMessage received: %+v", *msg)
			}
		}
	}
}

func assertStructuredSystem(t *testing.T, msg proto.ChatMessage, wantRoomID uint32, wantText string, wantEvt proto.SystemEventData) {
	t.Helper()
	if !msg.IsSystem() || !msg.HasSystemData() || msg.Flags != (proto.ChatFlagSystem|proto.ChatFlagHasSystemData) {
		t.Fatalf("expected Flags=0x03 (IsSystem|HasSystemData), got 0x%02x (%+v)", msg.Flags, msg)
	}
	if msg.RoomID != wantRoomID || msg.SenderUserID != 0 || msg.Nickname != "" || msg.TimestampMs == 0 {
		t.Fatalf("unexpected system header (wantRoomID=%d): %+v", wantRoomID, msg)
	}
	if wantText != "" && msg.Text != wantText {
		t.Fatalf("unexpected fallback Text: got %q want %q", msg.Text, wantText)
	}
	if msg.SystemEvent != wantEvt {
		t.Fatalf("SystemEvent mismatch:\ngot  %+v\nwant %+v", msg.SystemEvent, wantEvt)
	}
}

func connectAndDrainLobby(t *testing.T, srv *Server, authMode byte, nick, secret string) *testClient {
	t.Helper()
	addr := srv.AddrPort()
	c := newTestClient(t, addr, srv.StaticPub(), false)
	if ok, code := c.handshake(t, addr, authMode, nick, secret); !ok || code != proto.ErrNone {
		t.Fatalf("handshake %s failed: ok=%v code=%d", nick, ok, code)
	}
	_ = c.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	_ = c.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)
	joinMsg := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.IsSystem() && m.RoomID == 1 && m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == nick
	})
	assertStructuredSystem(t, joinMsg, 1, nick+" joined Lobby", proto.SystemEventData{
		EventType:  proto.SystemEventUserJoined,
		TargetNick: nick,
		RoomName:   "Lobby",
	})
	return c
}

func TestChatRateLimiterTokenBucket(t *testing.T) {
	lim := newChatRateLimiter()
	t0 := time.Unix(1700000100, 0)

	// Burst of 5 allowed immediately.
	for i := 0; i < proto.ChatRateLimitBurst; i++ {
		if !lim.allow(t0) {
			t.Fatalf("expected burst token %d to be allowed", i)
		}
	}
	// 6th at t0 is rejected.
	if lim.allow(t0) {
		t.Fatal("expected 6th message at t0 to be rate-limited")
	}
	// 500ms and 999ms are still rejected (< 1000ms interval).
	if lim.allow(t0.Add(500 * time.Millisecond)) {
		t.Fatal("expected message at +500ms to be rate-limited")
	}
	if lim.allow(t0.Add(999 * time.Millisecond)) {
		t.Fatal("expected message at +999ms to be rate-limited")
	}
	// Exactly +1000ms allows 1 message, then rejects again.
	if !lim.allow(t0.Add(1000 * time.Millisecond)) {
		t.Fatal("expected 1 token refilled at +1000ms")
	}
	if lim.allow(t0.Add(1000 * time.Millisecond)) {
		t.Fatal("expected immediate follow-up at +1000ms to be rate-limited")
	}
	// Idle for 10s refills at most burst=5 tokens.
	tLater := t0.Add(11 * time.Second)
	for i := 0; i < proto.ChatRateLimitBurst; i++ {
		if !lim.allow(tLater) {
			t.Fatalf("expected refilled burst token %d to be allowed", i)
		}
	}
	if lim.allow(tLater) {
		t.Fatal("expected token bucket to be capped at burst=5")
	}
}

func TestChatRoomBroadcastValidationAndRateLimit(t *testing.T) {
	srv, _, _ := startTestServer(t, AuthOpen, "", false, 30*time.Second)
	addr := srv.AddrPort()

	alice := connectAndDrainLobby(t, srv, proto.AuthModeOpen, "Alice", "")
	bob := connectAndDrainLobby(t, srv, proto.AuthModeOpen, "Bob", "")
	_ = recvChatMessagesUntil(t, alice, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == "Bob"
	})
	charlie := connectAndDrainLobby(t, srv, proto.AuthModeOpen, "Charlie", "")
	_ = recvChatMessagesUntil(t, alice, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == "Charlie"
	})
	_ = recvChatMessagesUntil(t, bob, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == "Charlie"
	})

	// Move Charlie to a separate temporary room "Bravo" so room isolation can be verified.
	createPayload, err := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    1,
		MaxUsers:    5,
		IsPermanent: false,
		Name:        "Bravo",
	})
	if err != nil {
		t.Fatalf("EncodeRoomCreateC2S: %v", err)
	}
	charlie.sendControl(t, addr, proto.CmdRoomCreate, createPayload)
	createdCmd := charlie.recvControlUntil(t, addr, proto.CmdRoomCreate, 2*time.Second)
	bravoID := binary.BigEndian.Uint32(createdCmd.CmdPayload[0:4])

	var joinPayload [4]byte
	binary.BigEndian.PutUint32(joinPayload[:], bravoID)
	charlie.sendControl(t, addr, proto.CmdRoomJoin, joinPayload[:])
	_ = charlie.recvControlUntil(t, addr, proto.CmdRoomRekey, 2*time.Second)
	_ = recvChatMessagesUntil(t, charlie, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == bravoID
	})
	_ = recvChatMessagesUntil(t, alice, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == 1
	})
	_ = recvChatMessagesUntil(t, bob, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == 1
	})

	// 1. Valid UTF-8 message with Cyrillic, emoji, tab, and newline is delivered to Alice (sender) & Bob, NOT Charlie.
	msgText := "Привет, команда! 🎙️\tline1\nline2"
	c2sPayload, err := proto.EncodeChatMessageC2S(msgText)
	if err != nil {
		t.Fatalf("EncodeChatMessageC2S: %v", err)
	}
	alice.sendControl(t, addr, proto.CmdChatMessage, c2sPayload)

	aliceEcho := recvChatMessagesUntil(t, alice, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return !m.IsSystem() && m.SenderUserID == alice.userID
	})
	bobRecv := recvChatMessagesUntil(t, bob, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return !m.IsSystem() && m.SenderUserID == alice.userID
	})
	for _, got := range []proto.ChatMessage{aliceEcho, bobRecv} {
		if got.Flags != 0 || got.HasSystemData() || got.RoomID != 1 || got.Nickname != "Alice" || got.Text != msgText || got.TimestampMs == 0 {
			t.Fatalf("unexpected delivered chat message: %+v", got)
		}
	}
	expectNoChatMessageMatching(t, charlie, srv, 120*time.Millisecond, func(m proto.ChatMessage) bool {
		return !m.IsSystem() && m.Text == msgText
	})

	// 2. Maximum valid UTF-8 length (1024 bytes) succeeds and delivers to Lobby.
	maxText := strings.Repeat("Б", 512) // 512 * 2 = 1024 bytes UTF-8
	maxPayload, err := proto.EncodeChatMessageC2S(maxText)
	if err != nil {
		t.Fatalf("EncodeChatMessageC2S(1024B): %v", err)
	}
	alice.sendControl(t, addr, proto.CmdChatMessage, maxPayload)
	gotMax := recvChatMessagesUntil(t, bob, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return !m.IsSystem() && m.SenderUserID == alice.userID && len(m.Text) == 1024
	})
	if gotMax.Text != maxText {
		t.Fatal("1024-byte UTF-8 message mismatch")
	}

	// 3. Invalid messages are rejected with CmdError(ErrInternalError, "invalid or oversized chat message"),
	// are NOT broadcast to the room, and do NOT consume Bob's rate-limit tokens.
	buildRawChatPayload := func(raw string) []byte {
		out := make([]byte, 2+len(raw))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(raw)))
		copy(out[2:], raw)
		return out
	}
	invalidPayloads := [][]byte{
		buildRawChatPayload(""),
		buildRawChatPayload("   \t\n  "),
		buildRawChatPayload("hello\x00world"),
		buildRawChatPayload("hello\r\nworld"),
		buildRawChatPayload("bell\x07"),
		buildRawChatPayload(string([]byte{0xff, 0xfe, 'a'})),
		buildRawChatPayload(strings.Repeat("x", proto.MaxChatMessageBytes+1)),
		{0x00, 0x05, 'a', 'b'}, // malformed C2S length mismatch
	}
	for i, bad := range invalidPayloads {
		bob.sendControl(t, addr, proto.CmdChatMessage, bad)
		errCmd := bob.recvControlUntil(t, addr, proto.CmdError, 2*time.Second)
		code, details, err := decodeCmdError(errCmd.CmdPayload)
		if err != nil {
			t.Fatalf("case %d decodeCmdError: %v", i, err)
		}
		if code != proto.ErrInternalError || details != "invalid or oversized chat message" {
			t.Fatalf("case %d unexpected error: code=%d details=%q", i, code, details)
		}
	}
	expectNoChatMessageMatching(t, alice, srv, 100*time.Millisecond, func(m proto.ChatMessage) bool {
		return !m.IsSystem() && m.SenderUserID == bob.userID
	})

	// 4. Token-bucket rate limit: Bob still has full burst of 5; 6th is rejected; +1050ms refills 1 token.
	for i := 1; i <= proto.ChatRateLimitBurst; i++ {
		txt := "burst-" + string(rune('0'+i))
		pl, _ := proto.EncodeChatMessageC2S(txt)
		bob.sendControl(t, addr, proto.CmdChatMessage, pl)
		got := recvChatMessagesUntil(t, alice, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return !m.IsSystem() && m.SenderUserID == bob.userID && m.Text == txt
		})
		if got.RoomID != 1 {
			t.Fatalf("expected RoomID 1, got %d", got.RoomID)
		}
	}

	overPl, _ := proto.EncodeChatMessageC2S("burst-6-should-fail")
	bob.sendControl(t, addr, proto.CmdChatMessage, overPl)
	rlErr := bob.recvControlUntil(t, addr, proto.CmdError, 2*time.Second)
	rlCode, rlDetails, err := decodeCmdError(rlErr.CmdPayload)
	if err != nil {
		t.Fatalf("decodeCmdError rate-limit: %v", err)
	}
	if rlCode != proto.ErrInternalError || rlDetails != "chat rate limit exceeded" {
		t.Fatalf("unexpected rate-limit error: code=%d details=%q", rlCode, rlDetails)
	}
	expectNoChatMessageMatching(t, alice, srv, 100*time.Millisecond, func(m proto.ChatMessage) bool {
		return !m.IsSystem() && m.Text == "burst-6-should-fail"
	})

	// Wait > 1000ms for 1 token to refill and verify next message succeeds.
	time.Sleep(1050 * time.Millisecond)
	refillPl, _ := proto.EncodeChatMessageC2S("after-refill")
	bob.sendControl(t, addr, proto.CmdChatMessage, refillPl)
	gotRefill := recvChatMessagesUntil(t, alice, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return !m.IsSystem() && m.SenderUserID == bob.userID && m.Text == "after-refill"
	})
	if gotRefill.Text != "after-refill" {
		t.Fatalf("expected after-refill message, got %+v", gotRefill)
	}
}

func TestChatSystemEventsStructuredAllNine(t *testing.T) {
	srv, st, _ := startTestServer(t, AuthInviteOnly, "", false, 30*time.Second)
	addr := srv.AddrPort()
	now := time.Now().Unix()

	invAdmin, _ := st.CreateInvite(1, nil, 1, 600, "SYS-ADMIN", now)
	invMember, _ := st.CreateInvite(3, nil, 1, 600, "SYS-MEM", now)
	invGuest, _ := st.CreateInvite(4, nil, 1, 600, "SYS-GUEST", now)
	invBan, _ := st.CreateInvite(4, nil, 1, 600, "SYS-BAN", now)

	// 1. USER_JOINED on handshake.
	admin := connectAndDrainLobby(t, srv, proto.AuthModeInvite, "Admin", invAdmin.Code)
	member := connectAndDrainLobby(t, srv, proto.AuthModeInvite, "Member", invMember.Code)
	joinMem := recvChatMessagesUntil(t, admin, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == "Member"
	})
	assertStructuredSystem(t, joinMem, 1, "Member joined Lobby", proto.SystemEventData{
		EventType:  proto.SystemEventUserJoined,
		TargetNick: "Member",
		RoomName:   "Lobby",
	})

	guest := connectAndDrainLobby(t, srv, proto.AuthModeInvite, "Guest", invGuest.Code)
	for _, c := range []*testClient{admin, member} {
		msg := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == "Guest"
		})
		assertStructuredSystem(t, msg, 1, "Guest joined Lobby", proto.SystemEventData{
			EventType:  proto.SystemEventUserJoined,
			TargetNick: "Guest",
			RoomName:   "Lobby",
		})
	}

	// 4. USER_NICK_CHANGED: self-mute and identical nick must NOT emit chat event; real rename MUST emit.
	mutePl, _ := proto.EncodeUserStateC2S(proto.UpdateMaskSelfMuted, proto.StateFlagSelfMuted, "")
	member.sendControl(t, addr, proto.CmdUserState, mutePl)
	_ = member.recvControlUntil(t, addr, proto.CmdUserState, 2*time.Second)
	sameNickPl, _ := proto.EncodeUserStateC2S(proto.UpdateMaskNickname, 0, "Member")
	member.sendControl(t, addr, proto.CmdUserState, sameNickPl)
	_ = member.recvControlUntil(t, addr, proto.CmdUserState, 2*time.Second)
	expectNoChatMessageMatching(t, admin, srv, 100*time.Millisecond, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserNickChanged
	})

	renamePl, _ := proto.EncodeUserStateC2S(proto.UpdateMaskNickname, 0, "Scout")
	member.sendControl(t, addr, proto.CmdUserState, renamePl)
	for _, c := range []*testClient{admin, guest} {
		nickEvt := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventUserNickChanged
		})
		assertStructuredSystem(t, nickEvt, 1, "Member changed nickname to Scout", proto.SystemEventData{
			EventType:  proto.SystemEventUserNickChanged,
			ActorNick:  "Member",
			TargetNick: "Scout",
		})
	}

	// 5. ROOM_CREATED (permanent and temporary) broadcast to all active sessions.
	permCreate, _ := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    0,
		MaxUsers:    10,
		IsPermanent: true,
		Name:        "Command",
	})
	admin.sendControl(t, addr, proto.CmdRoomCreate, permCreate)
	permCreated := admin.recvControlUntil(t, addr, proto.CmdRoomCreate, 2*time.Second)
	cmdRoomID := binary.BigEndian.Uint32(permCreated.CmdPayload[0:4])
	for _, c := range []*testClient{admin, member, guest} {
		msg := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventRoomCreated && m.RoomID == cmdRoomID
		})
		assertStructuredSystem(t, msg, cmdRoomID, `Created permanent room "Command"`, proto.SystemEventData{
			EventType: proto.SystemEventRoomCreated,
			Flag:      true,
			ActorNick: "Admin",
			RoomName:  "Command",
		})
	}

	tempCreate, _ := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    1,
		MaxUsers:    4,
		IsPermanent: false,
		Name:        "TempSquad",
	})
	member.sendControl(t, addr, proto.CmdRoomCreate, tempCreate)
	tempCreated := member.recvControlUntil(t, addr, proto.CmdRoomCreate, 2*time.Second)
	tempRoomID := binary.BigEndian.Uint32(tempCreated.CmdPayload[0:4])
	for _, c := range []*testClient{admin, member, guest} {
		msg := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventRoomCreated && m.RoomID == tempRoomID
		})
		assertStructuredSystem(t, msg, tempRoomID, `Created temporary room "TempSquad"`, proto.SystemEventData{
			EventType: proto.SystemEventRoomCreated,
			Flag:      false,
			ActorNick: "Scout",
			RoomName:  "TempSquad",
		})
	}

	// 3. USER_MOVED_ROOM on CmdRoomJoin (ActorNick="") and ModActionMoveRoom (ActorNick="Admin").
	var joinCmd [4]byte
	binary.BigEndian.PutUint32(joinCmd[:], cmdRoomID)
	guest.sendControl(t, addr, proto.CmdRoomJoin, joinCmd[:])
	oldJoinMsg := recvChatMessagesUntil(t, admin, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == 1 && m.SystemEvent.TargetNick == "Guest"
	})
	assertStructuredSystem(t, oldJoinMsg, 1, "Guest moved to Command", proto.SystemEventData{
		EventType:    proto.SystemEventUserMovedRoom,
		Flag:         false,
		ActorNick:    "",
		TargetNick:   "Guest",
		FromRoomName: "Lobby",
		ToRoomName:   "Command",
	})
	newJoinMsg := recvChatMessagesUntil(t, guest, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == cmdRoomID && m.SystemEvent.TargetNick == "Guest"
	})
	assertStructuredSystem(t, newJoinMsg, cmdRoomID, "Guest joined Command from Lobby", proto.SystemEventData{
		EventType:    proto.SystemEventUserMovedRoom,
		Flag:         true,
		ActorNick:    "",
		TargetNick:   "Guest",
		FromRoomName: "Lobby",
		ToRoomName:   "Command",
	})

	member.sendControl(t, addr, proto.CmdRoomJoin, joinCmd[:])
	_ = recvChatMessagesUntil(t, admin, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == 1 && m.SystemEvent.TargetNick == "Scout"
	})
	for _, c := range []*testClient{guest, member} {
		msg := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == cmdRoomID && m.SystemEvent.TargetNick == "Scout"
		})
		assertStructuredSystem(t, msg, cmdRoomID, "Scout joined Command from Lobby", proto.SystemEventData{
			EventType:    proto.SystemEventUserMovedRoom,
			Flag:         true,
			ActorNick:    "",
			TargetNick:   "Scout",
			FromRoomName: "Lobby",
			ToRoomName:   "Command",
		})
	}

	// Admin moves Scout from Command to TempSquad via ModActionMoveRoom -> ActorNick="Admin".
	moveMod, _ := proto.EncodeModActionC2S(proto.ModActionMoveRoom, member.userID, tempRoomID, "")
	admin.sendControl(t, addr, proto.CmdModAction, moveMod)
	modOldMsg := recvChatMessagesUntil(t, guest, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == cmdRoomID && m.SystemEvent.ToRoomName == "TempSquad"
	})
	assertStructuredSystem(t, modOldMsg, cmdRoomID, "Scout moved to TempSquad", proto.SystemEventData{
		EventType:    proto.SystemEventUserMovedRoom,
		Flag:         false,
		ActorNick:    "Admin",
		TargetNick:   "Scout",
		FromRoomName: "Command",
		ToRoomName:   "TempSquad",
	})
	modNewMsg := recvChatMessagesUntil(t, member, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == tempRoomID && m.SystemEvent.ToRoomName == "TempSquad"
	})
	assertStructuredSystem(t, modNewMsg, tempRoomID, "Scout joined TempSquad from Command", proto.SystemEventData{
		EventType:    proto.SystemEventUserMovedRoom,
		Flag:         true,
		ActorNick:    "Admin",
		TargetNick:   "Scout",
		FromRoomName: "Command",
		ToRoomName:   "TempSquad",
	})

	// 7. PRIORITY_SPEAKER_CHANGED (On and Off) delivered only to target's room (Command).
	psOn, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOn, guest.userID, 0, "")
	admin.sendControl(t, addr, proto.CmdModAction, psOn)
	psOnMsg := recvChatMessagesUntil(t, guest, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventPrioritySpeakerChanged && m.SystemEvent.Flag
	})
	assertStructuredSystem(t, psOnMsg, cmdRoomID, "Guest is now Priority Speaker", proto.SystemEventData{
		EventType:  proto.SystemEventPrioritySpeakerChanged,
		Flag:       true,
		ActorNick:  "Admin",
		TargetNick: "Guest",
	})
	expectNoChatMessageMatching(t, member, srv, 80*time.Millisecond, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventPrioritySpeakerChanged
	})

	psOff, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOff, guest.userID, 0, "")
	admin.sendControl(t, addr, proto.CmdModAction, psOff)
	psOffMsg := recvChatMessagesUntil(t, guest, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventPrioritySpeakerChanged && !m.SystemEvent.Flag
	})
	assertStructuredSystem(t, psOffMsg, cmdRoomID, "Guest is no longer Priority Speaker", proto.SystemEventData{
		EventType:  proto.SystemEventPrioritySpeakerChanged,
		Flag:       false,
		ActorNick:  "Admin",
		TargetNick: "Guest",
	})

	// 6a. ROOM_DELETED (explicit CMD_ROOM_DELETE, Flag=true, ActorNick="Admin") + forced move to Lobby.
	admin.sendControl(t, addr, proto.CmdRoomDelete, proto.EncodeRoomDelete(cmdRoomID))
	for _, c := range []*testClient{admin, guest} {
		forcedMove := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == 1 && m.SystemEvent.TargetNick == "Guest"
		})
		assertStructuredSystem(t, forcedMove, 1, `Guest moved to Lobby (room "Command" deleted)`, proto.SystemEventData{
			EventType:    proto.SystemEventUserMovedRoom,
			Flag:         true,
			ActorNick:    "Admin",
			TargetNick:   "Guest",
			FromRoomName: "Command",
			ToRoomName:   "Lobby",
		})
	}
	for _, c := range []*testClient{admin, guest, member} {
		delEvt := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventRoomDeleted && m.RoomID == cmdRoomID
		})
		assertStructuredSystem(t, delEvt, cmdRoomID, `Room "Command" deleted`, proto.SystemEventData{
			EventType: proto.SystemEventRoomDeleted,
			Flag:      true,
			ActorNick: "Admin",
			RoomName:  "Command",
		})
	}

	// 6b. ROOM_DELETED (auto-delete empty temp room: Flag=false, ActorNick="") when Scout leaves TempSquad.
	var joinLobby [4]byte
	binary.BigEndian.PutUint32(joinLobby[:], 1)
	member.sendControl(t, addr, proto.CmdRoomJoin, joinLobby[:])
	for _, c := range []*testClient{admin, guest, member} {
		arrived := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == 1 && m.SystemEvent.TargetNick == "Scout"
		})
		assertStructuredSystem(t, arrived, 1, "Scout joined Lobby from TempSquad", proto.SystemEventData{
			EventType:    proto.SystemEventUserMovedRoom,
			Flag:         true,
			ActorNick:    "",
			TargetNick:   "Scout",
			FromRoomName: "TempSquad",
			ToRoomName:   "Lobby",
		})
		autoDel := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventRoomDeleted && m.RoomID == tempRoomID
		})
		assertStructuredSystem(t, autoDel, tempRoomID, `Room "TempSquad" deleted`, proto.SystemEventData{
			EventType: proto.SystemEventRoomDeleted,
			Flag:      false,
			ActorNick: "",
			RoomName:  "TempSquad",
		})
	}

	// 2a. SessionReplaced MUST NOT emit USER_LEFT system chat event.
	guest2 := newTestClient(t, addr, srv.StaticPub(), false)
	guest2.cSeed = guest.cSeed
	guest2.cSignPub = guest.cSignPub
	if ok, code := guest2.handshake(t, addr, proto.AuthModeOpen, "Guest", ""); !ok || code != proto.ErrNone {
		t.Fatalf("guest2 SessionReplaced failed: ok=%v code=%d", ok, code)
	}
	_ = guest2.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	_ = guest2.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)
	_ = recvChatMessagesUntil(t, guest2, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == "Guest"
	})
	expectNoChatMessageMatching(t, admin, srv, 120*time.Millisecond, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserLeft
	})

	// 2b. USER_LEFT (Flag=false) on CMD_DISCONNECT.
	member.sendControl(t, addr, proto.CmdDisconnect, nil)
	for _, c := range []*testClient{admin, guest2} {
		leftEvt := recvChatMessagesUntil(t, c, srv, 2*time.Second, func(m proto.ChatMessage) bool {
			return m.SystemEvent.EventType == proto.SystemEventUserLeft && m.SystemEvent.TargetNick == "Scout"
		})
		assertStructuredSystem(t, leftEvt, 1, "Scout left Lobby", proto.SystemEventData{
			EventType:  proto.SystemEventUserLeft,
			Flag:       false,
			TargetNick: "Scout",
			RoomName:   "Lobby",
		})
	}

	// 8. USER_KICKED on ModActionKick (instead of UserLeft).
	kickPl, _ := proto.EncodeModActionC2S(proto.ModActionKick, guest2.userID, 0, "kicked")
	admin.sendControl(t, addr, proto.CmdModAction, kickPl)
	kickEvt := recvChatMessagesUntil(t, admin, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserKicked
	})
	assertStructuredSystem(t, kickEvt, 1, "Guest was kicked from Lobby by Admin", proto.SystemEventData{
		EventType:  proto.SystemEventUserKicked,
		ActorNick:  "Admin",
		TargetNick: "Guest",
		RoomName:   "Lobby",
	})

	// 9. USER_BANNED on ModActionBan (instead of UserLeft).
	banTarget := connectAndDrainLobby(t, srv, proto.AuthModeInvite, "BanUser", invBan.Code)
	_ = recvChatMessagesUntil(t, admin, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == "BanUser"
	})
	banPl, _ := proto.EncodeModActionC2S(proto.ModActionBan, banTarget.userID, 0, "banned")
	admin.sendControl(t, addr, proto.CmdModAction, banPl)
	banEvt := recvChatMessagesUntil(t, admin, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserBanned
	})
	assertStructuredSystem(t, banEvt, 1, "BanUser was banned from Lobby by Admin", proto.SystemEventData{
		EventType:  proto.SystemEventUserBanned,
		ActorNick:  "Admin",
		TargetNick: "BanUser",
		RoomName:   "Lobby",
	})
}

func TestChatSystemEventUserLeftOnGhostTimeout(t *testing.T) {
	srv, _, _ := startTestServer(t, AuthOpen, "", false, 150*time.Millisecond)
	addr := srv.AddrPort()

	keeper := connectAndDrainLobby(t, srv, proto.AuthModeOpen, "Keeper", "")
	_ = connectAndDrainLobby(t, srv, proto.AuthModeOpen, "Ghosty", "")
	_ = recvChatMessagesUntil(t, keeper, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == "Ghosty"
	})

	// Keeper keeps alive while Ghosty goes silent and times out (~150ms).
	done := make(chan struct{})
	go func() {
		defer close(done)
		var seq uint64 = 1
		for i := 0; i < 6; i++ {
			time.Sleep(40 * time.Millisecond)
			ka := proto.EncodeKeepAlive(keeper.aeadC2S, proto.DirC2S, keeper.sessionID, seq, uint64(time.Now().UnixMilli()))
			seq++
			_, _ = keeper.conn.WriteToUDPAddrPort(ka, addr)
		}
	}()

	ghostEvt := recvChatMessagesUntil(t, keeper, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserLeft && m.SystemEvent.TargetNick == "Ghosty"
	})
	assertStructuredSystem(t, ghostEvt, 1, "Ghosty left Lobby (timed out)", proto.SystemEventData{
		EventType:  proto.SystemEventUserLeft,
		Flag:       true,
		TargetNick: "Ghosty",
		RoomName:   "Lobby",
	})
	<-done
}

func TestChatTempRoomAutoDeleteSystemEventOnDisconnect(t *testing.T) {
	srv, _, _ := startTestServer(t, AuthOpen, "", false, 30*time.Second)
	addr := srv.AddrPort()

	observer := connectAndDrainLobby(t, srv, proto.AuthModeOpen, "Observer", "")
	creator := connectAndDrainLobby(t, srv, proto.AuthModeOpen, "Creator", "")
	_ = recvChatMessagesUntil(t, observer, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserJoined && m.SystemEvent.TargetNick == "Creator"
	})

	tempCreate, _ := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    1,
		MaxUsers:    4,
		IsPermanent: false,
		Name:        "Ephemeral",
	})
	creator.sendControl(t, addr, proto.CmdRoomCreate, tempCreate)
	created := creator.recvControlUntil(t, addr, proto.CmdRoomCreate, 2*time.Second)
	tempRoomID := binary.BigEndian.Uint32(created.CmdPayload[0:4])
	_ = recvChatMessagesUntil(t, observer, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventRoomCreated && m.RoomID == tempRoomID
	})

	var joinPayload [4]byte
	binary.BigEndian.PutUint32(joinPayload[:], tempRoomID)
	creator.sendControl(t, addr, proto.CmdRoomJoin, joinPayload[:])
	_ = recvChatMessagesUntil(t, observer, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventUserMovedRoom && m.RoomID == 1 && m.SystemEvent.TargetNick == "Creator"
	})

	// Creator disconnects while being the sole occupant of Ephemeral -> auto-deleted (Flag=false, ActorNick="").
	creator.sendControl(t, addr, proto.CmdDisconnect, nil)
	delEvt := recvChatMessagesUntil(t, observer, srv, 2*time.Second, func(m proto.ChatMessage) bool {
		return m.SystemEvent.EventType == proto.SystemEventRoomDeleted && m.RoomID == tempRoomID
	})
	assertStructuredSystem(t, delEvt, tempRoomID, `Room "Ephemeral" deleted`, proto.SystemEventData{
		EventType: proto.SystemEventRoomDeleted,
		Flag:      false,
		ActorNick: "",
		RoomName:  "Ephemeral",
	})
}
