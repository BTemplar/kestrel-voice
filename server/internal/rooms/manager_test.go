package rooms

import (
	"errors"
	"path/filepath"
	"testing"

	"kvp-server/internal/proto"
	"kvp-server/internal/store"
)

func TestRoomManagerRekeyAndTempCleanup(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "rooms.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	mgr, err := NewManager(st)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	ep1, key1, err := mgr.AssignInitialRoom(101, 1)
	if err != nil || ep1 != 1 {
		t.Fatalf("AssignInitialRoom 101: ep=%d err=%v", ep1, err)
	}
	ep2, key2, err := mgr.AssignInitialRoom(102, 1)
	if err != nil || ep2 != 1 || key1 != key2 {
		t.Fatalf("AssignInitialRoom 102 mismatch: ep=%d err=%v", ep2, err)
	}

	// Guest (no CreateTempRoom perm) cannot create temp room.
	if _, err := mgr.CreateTempRoom(proto.PermSpeak, 1, 2, "Squad"); err != ErrPermissionDenied {
		t.Fatalf("expected ErrPermissionDenied for guest, got %v", err)
	}

	// Member creates temp room with maxUsers=1.
	tempRoom, err := mgr.CreateTempRoom(proto.PermSpeak|proto.PermCreateTempRoom, 1, 1, "Squad")
	if err != nil {
		t.Fatalf("CreateTempRoom: %v", err)
	}

	// User 101 joins temp room -> Lobby key must rotate to epoch 2 for user 102!
	jres, err := mgr.JoinRoom(101, tempRoom.RoomID, 10, false)
	if err != nil {
		t.Fatalf("JoinRoom 101: %v", err)
	}
	if jres.OldRoomRekey == nil || jres.OldRoomRekey.RoomID != 1 || jres.OldRoomRekey.KeyEpoch != 2 || jres.OldRoomRekey.RoomKey == key1 {
		t.Fatalf("expected Lobby rekey to epoch 2, got %+v", jres.OldRoomRekey)
	}
	if len(jres.OldRoomRekey.RecipientUserID) != 1 || jres.OldRoomRekey.RecipientUserID[0] != 102 {
		t.Fatalf("expected recipient 102, got %+v", jres.OldRoomRekey)
	}

	// User 102 tries to join full temp room -> ErrRoomFull.
	if _, err := mgr.JoinRoom(102, tempRoom.RoomID, 10, false); err != ErrRoomFull {
		t.Fatalf("expected ErrRoomFull, got %v", err)
	}

	// User 101 leaves -> temp room must be deleted!
	lres, err := mgr.RemoveUser(101)
	if err != nil {
		t.Fatalf("RemoveUser 101: %v", err)
	}
	if !lres.RoomDeleted {
		t.Fatalf("expected temp room deletion on empty")
	}
	if _, ok := mgr.GetRoom(tempRoom.RoomID); ok {
		t.Fatalf("temp room still present after empty leave")
	}
}

func TestPermanentRoomPersistenceAndDelete(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "perm_rooms.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open #1: %v", err)
	}

	mgr, err := NewManager(st)
	if err != nil {
		t.Fatalf("NewManager #1: %v", err)
	}

	// Member (0x03) and Moderator (0x3F) lack PermManageRooms -> cannot create permanent room.
	if _, err := mgr.CreateRoom(proto.PermSpeak|proto.PermCreateTempRoom, 0, 8, true, "DeniedMember"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for Member creating permanent room, got %v", err)
	}
	if _, err := mgr.CreateRoom(0x3F, 0, 8, true, "DeniedMod"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for Moderator creating permanent room, got %v", err)
	}

	// Admin (PermManageRooms) creates permanent room + child permanent room, and a temp room.
	permParent, err := mgr.CreateRoom(proto.PermManageRooms, 0, 10, true, "Command")
	if err != nil {
		t.Fatalf("CreateRoom permanent parent: %v", err)
	}
	if !permParent.IsPermanent || permParent.MaxUsers != 10 {
		t.Fatalf("unexpected permanent room record: %+v", permParent)
	}
	permChild, err := mgr.CreateRoom(proto.PermManageRooms, permParent.RoomID, 5, true, "Bravo")
	if err != nil {
		t.Fatalf("CreateRoom permanent child: %v", err)
	}
	tempRoom, err := mgr.CreateRoom(proto.PermCreateTempRoom, 1, 4, false, "TempOps")
	if err != nil {
		t.Fatalf("CreateRoom temp: %v", err)
	}
	if tempRoom.IsPermanent {
		t.Fatalf("expected IsPermanent=false for temp room")
	}

	if err := st.Close(); err != nil {
		t.Fatalf("store.Close #1: %v", err)
	}

	// Simulate server restart: reopen store & create a new Manager.
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open #2: %v", err)
	}
	defer st2.Close()

	mgr2, err := NewManager(st2)
	if err != nil {
		t.Fatalf("NewManager #2: %v", err)
	}
	if _, ok := mgr2.GetRoom(permParent.RoomID); !ok {
		t.Fatalf("expected permanent parent room %d to survive restart", permParent.RoomID)
	}
	if gotChild, ok := mgr2.GetRoom(permChild.RoomID); !ok || gotChild.ParentID != permParent.RoomID {
		t.Fatalf("expected permanent child room %d to survive restart with parent %d, got ok=%v rec=%+v", permChild.RoomID, permParent.RoomID, ok, gotChild)
	}
	if _, ok := mgr2.GetRoom(tempRoom.RoomID); ok {
		t.Fatalf("expected temp room %d to be purged on restart", tempRoom.RoomID)
	}

	// Assign users: 101 stays in Lobby, 102 and 103 move into permParent.
	_, lobbyKey, err := mgr2.AssignInitialRoom(101, DefaultRoomID)
	if err != nil {
		t.Fatalf("AssignInitialRoom 101: %v", err)
	}
	if _, _, err := mgr2.AssignInitialRoom(102, DefaultRoomID); err != nil {
		t.Fatalf("AssignInitialRoom 102: %v", err)
	}
	if _, _, err := mgr2.AssignInitialRoom(103, DefaultRoomID); err != nil {
		t.Fatalf("AssignInitialRoom 103: %v", err)
	}
	if _, err := mgr2.JoinRoom(102, permParent.RoomID, 10, false); err != nil {
		t.Fatalf("JoinRoom 102: %v", err)
	}
	jres103, err := mgr2.JoinRoom(103, permParent.RoomID, 10, false)
	if err != nil {
		t.Fatalf("JoinRoom 103: %v", err)
	}
	// Lobby rotated when 102 and 103 left; record Lobby's latest keyEpoch/roomKey.
	expectedLobbyKey := jres103.OldRoomRekey.RoomKey
	expectedLobbyEpoch := jres103.OldRoomRekey.KeyEpoch
	if expectedLobbyKey == lobbyKey || expectedLobbyEpoch != 3 {
		t.Fatalf("unexpected Lobby state before delete: epoch=%d", expectedLobbyEpoch)
	}

	// Non-admin cannot delete any room.
	if _, err := mgr2.DeleteRoom(proto.PermSpeak|proto.PermCreateTempRoom, permParent.RoomID); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for non-admin DeleteRoom, got %v", err)
	}
	// Even Admin cannot delete root Lobby (RoomID=1).
	if _, err := mgr2.DeleteRoom(proto.PermManageRooms, DefaultRoomID); !errors.Is(err, ErrCannotDeleteRoot) || !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrCannotDeleteRoot/ErrPermissionDenied for Lobby, got %v", err)
	}
	// Deleting missing room returns ErrRoomNotFound.
	if _, err := mgr2.DeleteRoom(proto.PermManageRooms, 9999); !errors.Is(err, ErrRoomNotFound) {
		t.Fatalf("expected ErrRoomNotFound for missing room, got %v", err)
	}

	// Admin deletes permParent:
	// - permParent is removed from memory & SQLite
	// - permChild is reparented to 0
	// - users 102 and 103 are moved back to Lobby with Lobby's current RoomKey/KeyEpoch
	delRes, err := mgr2.DeleteRoom(proto.PermManageRooms, permParent.RoomID)
	if err != nil {
		t.Fatalf("DeleteRoom(permParent): %v", err)
	}
	if delRes.DeletedRoomID != permParent.RoomID || delRes.DefaultRoomID != DefaultRoomID ||
		delRes.DefaultKeyEpoch != expectedLobbyEpoch || delRes.DefaultRoomKey != expectedLobbyKey {
		t.Fatalf("unexpected DeleteResult: %+v", delRes)
	}
	if len(delRes.MovedUserIDs) != 2 || delRes.MovedUserIDs[0] != 102 || delRes.MovedUserIDs[1] != 103 {
		t.Fatalf("expected moved users [102, 103], got %+v", delRes.MovedUserIDs)
	}
	if _, ok := mgr2.GetRoom(permParent.RoomID); ok {
		t.Fatalf("deleted room still present in memory")
	}
	if gotChild, ok := mgr2.GetRoom(permChild.RoomID); !ok || gotChild.ParentID != 0 {
		t.Fatalf("expected child reparented to 0, got ok=%v rec=%+v", ok, gotChild)
	}
	if rid, ok := mgr2.GetUserRoomID(102); !ok || rid != DefaultRoomID {
		t.Fatalf("expected user 102 in Lobby, got %d (ok=%v)", rid, ok)
	}
	if rid, ok := mgr2.GetUserRoomID(103); !ok || rid != DefaultRoomID {
		t.Fatalf("expected user 103 in Lobby, got %d (ok=%v)", rid, ok)
	}

	// Also verify SQLite reflects deletion & reparenting after another manager reload.
	mgr3, err := NewManager(st2)
	if err != nil {
		t.Fatalf("NewManager #3: %v", err)
	}
	if _, ok := mgr3.GetRoom(permParent.RoomID); ok {
		t.Fatalf("deleted room reappeared after reload")
	}
	if gotChild, ok := mgr3.GetRoom(permChild.RoomID); !ok || gotChild.ParentID != 0 {
		t.Fatalf("child reparenting did not persist in SQLite: ok=%v rec=%+v", ok, gotChild)
	}
}

func TestModerationPermissionsAndPriority(t *testing.T) {
	// Moderator (prio 50, perms 0x3F) can kick Member (prio 10), cannot kick another Mod (prio 50) or Admin (prio 100).
	if !CanModerate(1, 50, 0x3F, 2, 10, proto.ModActionKick) {
		t.Fatal("moderator should kick member")
	}
	if CanModerate(1, 50, 0x3F, 3, 50, proto.ModActionKick) {
		t.Fatal("moderator must not kick equal-priority moderator")
	}
	if CanModerate(1, 50, 0x3F, 4, 100, proto.ModActionKick) {
		t.Fatal("moderator must not kick admin")
	}
	if CanModerate(1, 100, 0x7F, 1, 100, proto.ModActionKick) {
		t.Fatal("cannot moderate self with Kick")
	}
	// Member (perms 0x03) cannot mute even Guest (prio 0).
	if CanModerate(1, 10, 0x03, 2, 0, proto.ModActionServerMute) {
		t.Fatal("member without PermMuteOthers must not mute")
	}

	// Priority Speaker (PermMuteOthers): allowed for Admin and Moderator (including self), denied for Member/Guest.
	for _, act := range []byte{proto.ModActionPrioritySpeakerOn, proto.ModActionPrioritySpeakerOff} {
		// Admin on self and on Moderator/Member/Guest.
		if !CanModerate(1, 100, 0x7F, 1, 100, act) {
			t.Fatalf("admin must be able to set priority speaker on self (action=%d)", act)
		}
		if !CanModerate(1, 100, 0x7F, 2, 50, act) {
			t.Fatalf("admin must be able to set priority speaker on moderator (action=%d)", act)
		}
		// Moderator on self, peer Moderator, Member; denied on Admin.
		if !CanModerate(2, 50, 0x3F, 2, 50, act) {
			t.Fatalf("moderator must be able to set priority speaker on self (action=%d)", act)
		}
		if !CanModerate(2, 50, 0x3F, 5, 50, act) {
			t.Fatalf("moderator must be able to set priority speaker on equal priority (action=%d)", act)
		}
		if !CanModerate(2, 50, 0x3F, 3, 10, act) {
			t.Fatalf("moderator must be able to set priority speaker on member (action=%d)", act)
		}
		if CanModerate(2, 50, 0x3F, 1, 100, act) {
			t.Fatalf("moderator must NOT set priority speaker on admin (action=%d)", act)
		}
		// Member and Guest denied even on self or Guest.
		if CanModerate(3, 10, 0x03, 3, 10, act) {
			t.Fatalf("member must NOT set priority speaker on self (action=%d)", act)
		}
		if CanModerate(3, 10, 0x03, 4, 0, act) {
			t.Fatalf("member must NOT set priority speaker on guest (action=%d)", act)
		}
		if CanModerate(4, 0, 0x01, 4, 0, act) {
			t.Fatalf("guest must NOT set priority speaker on self (action=%d)", act)
		}
	}
}
