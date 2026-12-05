package server

import (
	"encoding/binary"
	"testing"
	"time"

	"kvp-server/internal/proto"
)

func recvUserStateFor(t *testing.T, c *testClient, addrPrefix *Server, wantKind byte, wantUserID uint32) proto.UserRecord {
	t.Helper()
	addr := addrPrefix.AddrPort()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cmd := c.recvControlUntil(t, addr, proto.CmdUserState, time.Until(deadline))
		kind, rec, err := proto.DecodeUserStateEventS2C(cmd.CmdPayload)
		if err != nil {
			t.Fatalf("DecodeUserStateEventS2C: %v", err)
		}
		if kind == wantKind && rec.UserID == wantUserID {
			return rec
		}
	}
	t.Fatalf("timed out waiting for CmdUserState kind=%d userID=%d", wantKind, wantUserID)
	return proto.UserRecord{}
}

func TestUniqueNicknamesAndLiveRenameAndInvitePreservation(t *testing.T) {
	srv, st, _ := startTestServer(t, AuthInviteOnly, "", false, 30*time.Second)
	addr := srv.AddrPort()
	sPub := srv.StaticPub()
	now := time.Now().Unix()

	inv1, err := st.CreateInvite(1, nil, 1, 600, "INV-NICK-1", now)
	if err != nil {
		t.Fatalf("CreateInvite 1: %v", err)
	}
	inv2, err := st.CreateInvite(3, nil, 1, 600, "INV-NICK-2", now)
	if err != nil {
		t.Fatalf("CreateInvite 2: %v", err)
	}

	// 1. User 1 claims Cyrillic nickname "Игрок".
	u1 := newTestClient(t, addr, sPub, false)
	if ok, code := u1.handshake(t, addr, proto.AuthModeInvite, "Игрок", inv1.Code); !ok || code != proto.ErrNone {
		t.Fatalf("u1 handshake failed: ok=%v code=%d", ok, code)
	}
	_ = u1.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	_ = u1.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)

	// 2. User 2 attempts registration with Cyrillic case variant "игрок" using single-use invite 2.
	// Must fail with ErrNicknameTaken (13) and MUST NOT consume inv2!
	u2 := newTestClient(t, addr, sPub, false)
	if ok, code := u2.handshake(t, addr, proto.AuthModeInvite, "игрок", inv2.Code); ok || code != proto.ErrNicknameTaken {
		t.Fatalf("expected ErrNicknameTaken (13) for colliding Cyrillic nick, got ok=%v code=%d", ok, code)
	}
	var usedCount int
	if err := st.DB().QueryRow(`SELECT used_count FROM invites WHERE code = ?`, inv2.Code).Scan(&usedCount); err != nil {
		t.Fatalf("query inv2 used_count: %v", err)
	}
	if usedCount != 0 {
		t.Fatalf("single-use invite %s was burned on ErrNicknameTaken: used_count=%d", inv2.Code, usedCount)
	}

	// 3. User 2 retries with the SAME single-use invite and a free nickname "Сокол" -> succeeds!
	if ok, code := u2.handshake(t, addr, proto.AuthModeInvite, "Сокол", inv2.Code); !ok || code != proto.ErrNone {
		t.Fatalf("u2 retry handshake with free nick failed: ok=%v code=%d", ok, code)
	}
	_ = u2.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	_ = u2.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)
	_ = recvUserStateFor(t, u1, srv, proto.UserEventJoined, u2.userID)

	// 4. Re-login attempt by u2 using u1's claimed nick (" ИГРОК ") -> rejected with ErrNicknameTaken.
	u2Colliding := newTestClient(t, addr, sPub, false)
	u2Colliding.cSeed = u2.cSeed
	u2Colliding.cSignPub = u2.cSignPub
	if ok, code := u2Colliding.handshake(t, addr, proto.AuthModeOpen, " ИГРОК ", ""); ok || code != proto.ErrNicknameTaken {
		t.Fatalf("expected ErrNicknameTaken on re-login collision, got ok=%v code=%d", ok, code)
	}

	// 5. Live rename to someone else's nick ("сокол") -> CmdError(ErrNicknameTaken), session nick unchanged.
	badRename, err := proto.EncodeUserStateC2S(proto.UpdateMaskNickname, 0, "сокол")
	if err != nil {
		t.Fatalf("EncodeUserStateC2S badRename: %v", err)
	}
	u1.sendControl(t, addr, proto.CmdUserState, badRename)
	errCmd := u1.recvControlUntil(t, addr, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(errCmd.CmdPayload[0:2]); got != proto.ErrNicknameTaken {
		t.Fatalf("expected CmdError ErrNicknameTaken (13), got %d", got)
	}

	// 6. Live rename to same key's existing nick with different case ("игрок") -> allowed, no extra slot consumed.
	caseRename, _ := proto.EncodeUserStateC2S(proto.UpdateMaskNickname, 0, "игрок")
	u1.sendControl(t, addr, proto.CmdUserState, caseRename)
	recU1 := recvUserStateFor(t, u1, srv, proto.UserEventUpdated, u1.userID)
	if recU1.Nickname != "игрок" {
		t.Fatalf("expected Nickname игрок, got %q", recU1.Nickname)
	}
	recU1OnU2 := recvUserStateFor(t, u2, srv, proto.UserEventUpdated, u1.userID)
	if recU1OnU2.Nickname != "игрок" {
		t.Fatalf("u2 expected broadcast Nickname игрок, got %q", recU1OnU2.Nickname)
	}

	// 7. Claim slots #2..#5 for u1, then test 6th new nickname -> ErrNicknameLimitReached (14).
	for _, nick := range []string{"Боец", "Снайпер", "Медик", "Штурм"} {
		payload, err := proto.EncodeUserStateC2S(proto.UpdateMaskNickname, 0, nick)
		if err != nil {
			t.Fatalf("EncodeUserStateC2S(%q): %v", nick, err)
		}
		u1.sendControl(t, addr, proto.CmdUserState, payload)
		got := recvUserStateFor(t, u1, srv, proto.UserEventUpdated, u1.userID)
		if got.Nickname != nick {
			t.Fatalf("expected Nickname %q, got %q", nick, got.Nickname)
		}
		_ = recvUserStateFor(t, u2, srv, proto.UserEventUpdated, u1.userID)
	}

	sixthPayload, _ := proto.EncodeUserStateC2S(proto.UpdateMaskNickname, 0, "Шестой")
	u1.sendControl(t, addr, proto.CmdUserState, sixthPayload)
	limitCmd := u1.recvControlUntil(t, addr, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(limitCmd.CmdPayload[0:2]); got != proto.ErrNicknameLimitReached {
		t.Fatalf("expected CmdError ErrNicknameLimitReached (14), got %d", got)
	}

	// 8. Switching back to any of the first 5 nicknames ("ИГРОК") still succeeds.
	backPayload, _ := proto.EncodeUserStateC2S(proto.UpdateMaskNickname, 0, "ИГРОК")
	u1.sendControl(t, addr, proto.CmdUserState, backPayload)
	recBack := recvUserStateFor(t, u2, srv, proto.UserEventUpdated, u1.userID)
	if recBack.Nickname != "ИГРОК" {
		t.Fatalf("expected Nickname ИГРОК on switch-back, got %q", recBack.Nickname)
	}
}

func TestPrioritySpeakerPermissionsAndRoomReset(t *testing.T) {
	srv, st, _ := startTestServer(t, AuthInviteOnly, "", false, 30*time.Second)
	addr := srv.AddrPort()
	sPub := srv.StaticPub()
	now := time.Now().Unix()

	invAdmin, _ := st.CreateInvite(1, nil, 1, 600, "PS-ADMIN", now)
	invMod, _ := st.CreateInvite(2, nil, 1, 600, "PS-MOD", now)
	invMember, _ := st.CreateInvite(3, nil, 1, 600, "PS-MEM", now)
	invGuest, _ := st.CreateInvite(4, nil, 1, 600, "PS-GUEST", now)
	invObs, _ := st.CreateInvite(4, nil, 1, 600, "PS-OBS", now)

	connect := func(nick, invCode string) *testClient {
		c := newTestClient(t, addr, sPub, false)
		if ok, code := c.handshake(t, addr, proto.AuthModeInvite, nick, invCode); !ok || code != proto.ErrNone {
			t.Fatalf("handshake %s failed: ok=%v code=%d", nick, ok, code)
		}
		_ = c.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
		_ = c.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)
		return c
	}

	admin := connect("AdminUser", invAdmin.Code)
	mod := connect("ModUser", invMod.Code)
	_ = recvUserStateFor(t, admin, srv, proto.UserEventJoined, mod.userID)

	member := connect("MemberUser", invMember.Code)
	_ = recvUserStateFor(t, admin, srv, proto.UserEventJoined, member.userID)
	_ = recvUserStateFor(t, mod, srv, proto.UserEventJoined, member.userID)

	guest := connect("GuestUser", invGuest.Code)
	_ = recvUserStateFor(t, admin, srv, proto.UserEventJoined, guest.userID)
	_ = recvUserStateFor(t, mod, srv, proto.UserEventJoined, guest.userID)
	_ = recvUserStateFor(t, member, srv, proto.UserEventJoined, guest.userID)

	// 1. Member and Guest cannot toggle Priority Speaker (on self or others).
	memSelfPS, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOn, member.userID, 0, "")
	member.sendControl(t, addr, proto.CmdModAction, memSelfPS)
	errMem := member.recvControlUntil(t, addr, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(errMem.CmdPayload[0:2]); got != proto.ErrPermissionDenied {
		t.Fatalf("member self PrioritySpeaker expected ErrPermissionDenied, got %d", got)
	}

	memGuestPS, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOn, guest.userID, 0, "")
	member.sendControl(t, addr, proto.CmdModAction, memGuestPS)
	errMem2 := member.recvControlUntil(t, addr, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(errMem2.CmdPayload[0:2]); got != proto.ErrPermissionDenied {
		t.Fatalf("member->guest PrioritySpeaker expected ErrPermissionDenied, got %d", got)
	}

	guestSelfPS, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOn, guest.userID, 0, "")
	guest.sendControl(t, addr, proto.CmdModAction, guestSelfPS)
	errGuest := guest.recvControlUntil(t, addr, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(errGuest.CmdPayload[0:2]); got != proto.ErrPermissionDenied {
		t.Fatalf("guest self PrioritySpeaker expected ErrPermissionDenied, got %d", got)
	}

	// 2. Client attempting to spoof StateFlagPrioritySpeaker via C->S CMD_USER_STATE is ignored.
	spoofPayload, _ := proto.EncodeUserStateC2S(proto.UpdateMaskSelfMuted, proto.StateFlagSelfMuted|proto.StateFlagPrioritySpeaker, "")
	member.sendControl(t, addr, proto.CmdUserState, spoofPayload)
	spoofRec := recvUserStateFor(t, admin, srv, proto.UserEventUpdated, member.userID)
	if spoofRec.StateFlags&proto.StateFlagPrioritySpeaker != 0 {
		t.Fatalf("server must ignore client-supplied StateFlagPrioritySpeaker, got flags=0x%02x", spoofRec.StateFlags)
	}

	// 3. Moderator cannot set Priority Speaker on Admin, but CAN set on Member and self.
	modAdminPS, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOn, admin.userID, 0, "")
	mod.sendControl(t, addr, proto.CmdModAction, modAdminPS)
	errMod := mod.recvControlUntil(t, addr, proto.CmdError, 2*time.Second)
	if got := binary.BigEndian.Uint16(errMod.CmdPayload[0:2]); got != proto.ErrPermissionDenied {
		t.Fatalf("mod->admin PrioritySpeaker expected ErrPermissionDenied, got %d", got)
	}

	modMemberPS, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOn, member.userID, 0, "")
	mod.sendControl(t, addr, proto.CmdModAction, modMemberPS)
	recMemOn := recvUserStateFor(t, admin, srv, proto.UserEventUpdated, member.userID)
	if recMemOn.StateFlags&proto.StateFlagPrioritySpeaker == 0 {
		t.Fatalf("expected StateFlagPrioritySpeaker on member, got 0x%02x", recMemOn.StateFlags)
	}
	_ = recvUserStateFor(t, member, srv, proto.UserEventUpdated, member.userID)

	modSelfPS, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOn, mod.userID, 0, "")
	mod.sendControl(t, addr, proto.CmdModAction, modSelfPS)
	recModOn := recvUserStateFor(t, admin, srv, proto.UserEventUpdated, mod.userID)
	if recModOn.StateFlags&proto.StateFlagPrioritySpeaker == 0 {
		t.Fatalf("expected StateFlagPrioritySpeaker on mod self, got 0x%02x", recModOn.StateFlags)
	}

	// 4. Admin can set Priority Speaker on self.
	adminSelfPS, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOn, admin.userID, 0, "")
	admin.sendControl(t, addr, proto.CmdModAction, adminSelfPS)
	recAdmOn := recvUserStateFor(t, member, srv, proto.UserEventUpdated, admin.userID)
	if recAdmOn.StateFlags&proto.StateFlagPrioritySpeaker == 0 {
		t.Fatalf("expected StateFlagPrioritySpeaker on admin self, got 0x%02x", recAdmOn.StateFlags)
	}

	// 5. Newly connected observer sees StateFlagPrioritySpeaker in CMD_USER_LIST.
	obs := newTestClient(t, addr, sPub, false)
	if ok, code := obs.handshake(t, addr, proto.AuthModeInvite, "Observer", invObs.Code); !ok || code != proto.ErrNone {
		t.Fatalf("observer handshake failed: ok=%v code=%d", ok, code)
	}
	_ = obs.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	ulCmd := obs.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)
	_, _, users, err := proto.DecodeUserList(ulCmd.CmdPayload)
	if err != nil {
		t.Fatalf("DecodeUserList: %v", err)
	}
	byID := make(map[uint32]proto.UserRecord, len(users))
	for _, u := range users {
		byID[u.UserID] = u
	}
	if byID[admin.userID].StateFlags&proto.StateFlagPrioritySpeaker == 0 ||
		byID[mod.userID].StateFlags&proto.StateFlagPrioritySpeaker == 0 ||
		byID[member.userID].StateFlags&proto.StateFlagPrioritySpeaker == 0 ||
		byID[guest.userID].StateFlags&proto.StateFlagPrioritySpeaker != 0 {
		t.Fatalf("unexpected priority flags in CMD_USER_LIST: %+v", byID)
	}

	// 6. Moving to another room automatically resets is_priority_speaker to false.
	permCreate, _ := proto.EncodeRoomCreateC2S(proto.RoomCreateRequest{
		ParentID:    0,
		MaxUsers:    10,
		IsPermanent: true,
		Name:        "Command",
	})
	admin.sendControl(t, addr, proto.CmdRoomCreate, permCreate)
	createdCmd := admin.recvControlUntil(t, addr, proto.CmdRoomCreate, 2*time.Second)
	cmdRoomID := binary.BigEndian.Uint32(createdCmd.CmdPayload[0:4])

	var joinCmd [4]byte
	binary.BigEndian.PutUint32(joinCmd[:], cmdRoomID)
	member.sendControl(t, addr, proto.CmdRoomJoin, joinCmd[:])
	recMemMoved := recvUserStateFor(t, member, srv, proto.UserEventUpdated, member.userID)
	if recMemMoved.StateFlags&proto.StateFlagPrioritySpeaker != 0 || recMemMoved.RoomID != cmdRoomID {
		t.Fatalf("expected priority speaker reset on room join, got room=%d flags=0x%02x", recMemMoved.RoomID, recMemMoved.StateFlags)
	}
	recMemMovedOnAdmin := recvUserStateFor(t, admin, srv, proto.UserEventUpdated, member.userID)
	if recMemMovedOnAdmin.StateFlags&proto.StateFlagPrioritySpeaker != 0 {
		t.Fatalf("admin expected priority speaker reset on member move, got flags=0x%02x", recMemMovedOnAdmin.StateFlags)
	}

	// 7. Re-enable Priority Speaker inside "Command", then delete "Command" -> forced move to Lobby resets flag!
	admin.sendControl(t, addr, proto.CmdModAction, modMemberPS)
	recReEnabled := recvUserStateFor(t, member, srv, proto.UserEventUpdated, member.userID)
	if recReEnabled.StateFlags&proto.StateFlagPrioritySpeaker == 0 {
		t.Fatalf("expected priority speaker re-enabled in Command, got flags=0x%02x", recReEnabled.StateFlags)
	}
	admin.sendControl(t, addr, proto.CmdRoomDelete, proto.EncodeRoomDelete(cmdRoomID))
	recDelReset := recvUserStateFor(t, member, srv, proto.UserEventUpdated, member.userID)
	if recDelReset.RoomID != 1 || recDelReset.StateFlags&proto.StateFlagPrioritySpeaker != 0 {
		t.Fatalf("expected priority speaker reset on room deletion move to Lobby, got room=%d flags=0x%02x", recDelReset.RoomID, recDelReset.StateFlags)
	}

	// 8. Moderator explicitly disables Priority Speaker on Admin -> PrioritySpeakerOff works.
	adminOffPS, _ := proto.EncodeModActionC2S(proto.ModActionPrioritySpeakerOff, admin.userID, 0, "")
	admin.sendControl(t, addr, proto.CmdModAction, adminOffPS)
	recAdmOff := recvUserStateFor(t, member, srv, proto.UserEventUpdated, admin.userID)
	if recAdmOff.StateFlags&proto.StateFlagPrioritySpeaker != 0 {
		t.Fatalf("expected priority speaker cleared on PrioritySpeakerOff, got flags=0x%02x", recAdmOff.StateFlags)
	}

	// 9. Reconnect / SessionReplaced clears Priority Speaker for the user's new session.
	modReconnect := newTestClient(t, addr, sPub, false)
	modReconnect.cSeed = mod.cSeed
	modReconnect.cSignPub = mod.cSignPub
	if ok, code := modReconnect.handshake(t, addr, proto.AuthModeOpen, "ModUser", ""); !ok || code != proto.ErrNone {
		t.Fatalf("mod reconnect failed: ok=%v code=%d", ok, code)
	}
	_ = modReconnect.recvControlUntil(t, addr, proto.CmdRoomList, 2*time.Second)
	ulMod := modReconnect.recvControlUntil(t, addr, proto.CmdUserList, 2*time.Second)
	_, _, usersAfterReconnect, err := proto.DecodeUserList(ulMod.CmdPayload)
	if err != nil {
		t.Fatalf("DecodeUserList after reconnect: %v", err)
	}
	for _, u := range usersAfterReconnect {
		if u.UserID == modReconnect.userID && u.StateFlags&proto.StateFlagPrioritySpeaker != 0 {
			t.Fatalf("expected priority speaker reset after reconnect, got flags=0x%02x", u.StateFlags)
		}
	}
}
