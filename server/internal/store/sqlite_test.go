package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"kvp-server/internal/proto"
)

func TestSQLiteWALAndSeed(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "kvp.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	var journalMode string
	if err := st.DB().QueryRow(`PRAGMA journal_mode;`).Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("expected WAL journal_mode, got %q", journalMode)
	}

	var fk int
	if err := st.DB().QueryRow(`PRAGMA foreign_keys;`).Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d (err=%v)", fk, err)
	}

	// Verify seeded roles and bitmasks.
	roles := []struct {
		id    uint32
		name  string
		prio  int32
		perms uint64
	}{
		{1, "Admin", 100, 0x7F},
		{2, "Moderator", 50, 0x3F},
		{3, "Member", 10, proto.PermSpeak | proto.PermCreateTempRoom},
		{4, "Guest", 0, proto.PermSpeak},
	}
	for _, want := range roles {
		got, err := st.GetRoleByID(want.id)
		if err != nil {
			t.Fatalf("GetRoleByID(%d): %v", want.id, err)
		}
		if got.Name != want.name || got.Priority != want.prio || got.Permissions != want.perms {
			t.Fatalf("role %d mismatch: got %+v, want %+v", want.id, got, want)
		}
	}

	rooms, err := st.ListRooms()
	if err != nil {
		t.Fatalf("ListRooms: %v", err)
	}
	if len(rooms) != 1 || rooms[0].ID != 1 || rooms[0].Name != "Lobby" || !rooms[0].IsPermanent {
		t.Fatalf("unexpected seeded rooms: %+v", rooms)
	}
}

func TestInviteConsumeAndBan(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "kvp.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	now := time.Now().Unix()
	inv, err := st.CreateInvite(2, nil, 1, 600, "TEST-INV-1", now)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	var pk1 [32]byte
	pk1[0] = 0xAA
	u1, err := st.ConsumeInviteAndRegisterUser(inv.Code, pk1, "ModUser", now)
	if err != nil {
		t.Fatalf("ConsumeInviteAndRegisterUser: %v", err)
	}
	if u1.RoleID != 2 || u1.RolePriority != 50 || u1.Permissions != 0x3F {
		t.Fatalf("unexpected user role: %+v", u1)
	}

	// Second use of single-use invite must fail.
	var pk2 [32]byte
	pk2[0] = 0xBB
	if _, err := st.ConsumeInviteAndRegisterUser(inv.Code, pk2, "Second", now); err != ErrInviteExpiredOrUsed {
		t.Fatalf("expected ErrInviteExpiredOrUsed, got %v", err)
	}

	// Expired invite must fail.
	if _, err := st.CreateInvite(3, &u1.ID, 0, 10, "EXP-INV", now-20); err != nil {
		t.Fatalf("CreateInvite expired: %v", err)
	}
	if _, err := st.ConsumeInviteAndRegisterUser("EXP-INV", pk2, "Late", now); err != ErrInviteExpiredOrUsed {
		t.Fatalf("expected ErrInviteExpiredOrUsed for expired invite, got %v", err)
	}

	// Ban check.
	if err := st.BanUser(u1.ID, "spam"); err != nil {
		t.Fatalf("BanUser: %v", err)
	}
	gotU1, err := st.GetUserByPubKey(pk1)
	if err != nil {
		t.Fatalf("GetUserByPubKey: %v", err)
	}
	if !gotU1.IsBanned || gotU1.BanReason != "spam" {
		t.Fatalf("expected banned user, got %+v", gotU1)
	}
}

func TestPermanentRoomsPersistAcrossRestartAndReparentOnDelete(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "rooms_persist.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open #1: %v", err)
	}

	permParent, err := st.CreateRoom(1, 12, 64000, 0, true, "Command")
	if err != nil {
		t.Fatalf("CreateRoom permanent parent: %v", err)
	}
	permChild, err := st.CreateRoom(permParent.ID, 6, 64000, 0, true, "Alpha")
	if err != nil {
		t.Fatalf("CreateRoom permanent child: %v", err)
	}
	if _, err := st.CreateRoom(1, 4, 64000, 0, false, "Ephemeral"); err != nil {
		t.Fatalf("CreateRoom temp: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close #1: %v", err)
	}

	// Reopen store (simulating server restart): permanent rooms remain, temp rooms are purged.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open #2: %v", err)
	}
	defer st2.Close()

	rooms, err := st2.ListRooms()
	if err != nil {
		t.Fatalf("ListRooms after restart: %v", err)
	}
	if len(rooms) != 3 {
		t.Fatalf("expected 3 rooms (Lobby + Command + Alpha) after restart, got %+v", rooms)
	}
	if rooms[1].ID != permParent.ID || rooms[1].Name != "Command" || !rooms[1].IsPermanent {
		t.Fatalf("unexpected parent room after restart: %+v", rooms[1])
	}
	if rooms[2].ID != permChild.ID || rooms[2].ParentID != permParent.ID || !rooms[2].IsPermanent {
		t.Fatalf("unexpected child room after restart: %+v", rooms[2])
	}

	// Delete parent room -> child must be reparented to root (parent_id = 0).
	if err := st2.DeleteRoom(permParent.ID); err != nil {
		t.Fatalf("DeleteRoom: %v", err)
	}
	roomsAfterDel, err := st2.ListRooms()
	if err != nil {
		t.Fatalf("ListRooms after delete: %v", err)
	}
	if len(roomsAfterDel) != 2 {
		t.Fatalf("expected 2 rooms after delete, got %+v", roomsAfterDel)
	}
	if roomsAfterDel[1].ID != permChild.ID || roomsAfterDel[1].ParentID != 0 {
		t.Fatalf("expected child room reparented to 0, got %+v", roomsAfterDel[1])
	}
}

func TestEnsureFirstAdminInvite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "kvp.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	now := int64(1700000000)

	// 1. Empty DB -> creates a single-use Admin invite with default 7-day TTL.
	inv1, created, hasAdmin, err := st.EnsureFirstAdminInvite(0, now)
	if err != nil {
		t.Fatalf("EnsureFirstAdminInvite #1: %v", err)
	}
	if !created || hasAdmin || inv1 == nil {
		t.Fatalf("expected created=true, hasAdmin=false, got created=%v hasAdmin=%v inv=%+v", created, hasAdmin, inv1)
	}
	if inv1.RoleID != 1 || inv1.MaxUses != 1 || inv1.UsedCount != 0 || inv1.ExpiresAt != now+7*24*3600 {
		t.Fatalf("unexpected first admin invite fields: %+v", inv1)
	}

	// 2. While invite is still active & unused, second call must NOT create a duplicate.
	inv2, created, hasAdmin, err := st.EnsureFirstAdminInvite(0, now+3600)
	if err != nil {
		t.Fatalf("EnsureFirstAdminInvite #2: %v", err)
	}
	if created || hasAdmin || inv2 != nil {
		t.Fatalf("expected no duplicate invite while active, got created=%v hasAdmin=%v inv=%+v", created, hasAdmin, inv2)
	}

	// 3. Once the first invite expires and users is still empty, a new invite is generated.
	inv3, created, hasAdmin, err := st.EnsureFirstAdminInvite(0, now+7*24*3600+1)
	if err != nil {
		t.Fatalf("EnsureFirstAdminInvite #3 (after expiry): %v", err)
	}
	if !created || hasAdmin || inv3 == nil || inv3.Code == inv1.Code {
		t.Fatalf("expected new invite after expiry, got created=%v hasAdmin=%v inv=%+v", created, hasAdmin, inv3)
	}

	// 4. Consume inv3 to register Admin user -> subsequent calls must report hasAdmin=true and not create.
	var adminPub [32]byte
	adminPub[0] = 0x42
	adminUser, err := st.ConsumeInviteAndRegisterUser(inv3.Code, adminPub, "RootAdmin", now+7*24*3600+2)
	if err != nil {
		t.Fatalf("ConsumeInviteAndRegisterUser: %v", err)
	}
	if adminUser.RoleID != 1 || adminUser.Permissions != 0x7F {
		t.Fatalf("expected Admin permissions, got %+v", adminUser)
	}

	inv4, created, hasAdmin, err := st.EnsureFirstAdminInvite(0, now+7*24*3600+10)
	if err != nil {
		t.Fatalf("EnsureFirstAdminInvite #4 (with admin): %v", err)
	}
	if created || !hasAdmin || inv4 != nil {
		t.Fatalf("expected created=false, hasAdmin=true, got created=%v hasAdmin=%v inv=%+v", created, hasAdmin, inv4)
	}

	// 5. Non-empty users table without Admin also must NOT auto-generate an Admin invite.
	dbPath2 := filepath.Join(t.TempDir(), "kvp2.db")
	st2, err := Open(dbPath2)
	if err != nil {
		t.Fatalf("Open st2: %v", err)
	}
	defer st2.Close()
	var memberPub [32]byte
	memberPub[0] = 0x77
	if _, err := st2.RegisterUser(memberPub, "OnlyMember", 3, now); err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	inv5, created, hasAdmin, err := st2.EnsureFirstAdminInvite(0, now)
	if err != nil {
		t.Fatalf("EnsureFirstAdminInvite on non-empty users: %v", err)
	}
	if created || hasAdmin || inv5 != nil {
		t.Fatalf("expected created=false, hasAdmin=false on non-empty users, got created=%v hasAdmin=%v inv=%+v", created, hasAdmin, inv5)
	}
}

func TestUniqueNicknamesCyrillicInvitePreservationAndLimit(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nicknames.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	now := int64(1700000100)

	var pk1, pk2 [32]byte
	pk1[0] = 0x11
	pk2[0] = 0x22

	// 1. Register user 1 with Cyrillic nickname "Игрок".
	u1, err := st.RegisterUser(pk1, "Игрок", 3, now)
	if err != nil {
		t.Fatalf("RegisterUser u1: %v", err)
	}
	if u1.Nickname != "Игрок" {
		t.Fatalf("expected Nickname Игрок, got %q", u1.Nickname)
	}

	// 2. Another key tries to claim "игрок" or " ИГРОК " via single-use invite -> must fail with ErrNicknameTaken
	//    AND must NOT consume the single-use invite!
	inv, err := st.CreateInvite(3, &u1.ID, 1, 600, "ONE-USE-NICK", now)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	for _, colliding := range []string{"игрок", " ИГРОК ", "ИгРоК"} {
		if _, err := st.ConsumeInviteAndRegisterUser(inv.Code, pk2, colliding, now+1); !errors.Is(err, ErrNicknameTaken) {
			t.Fatalf("expected ErrNicknameTaken for %q, got %v", colliding, err)
		}
		var usedCount int
		if err := st.DB().QueryRow(`SELECT used_count FROM invites WHERE code = ?`, inv.Code).Scan(&usedCount); err != nil {
			t.Fatalf("query invite used_count: %v", err)
		}
		if usedCount != 0 {
			t.Fatalf("single-use invite was burned on failed registration with %q: used_count=%d", colliding, usedCount)
		}
	}

	// 3. Same invite still works with a free nickname!
	u2, err := st.ConsumeInviteAndRegisterUser(inv.Code, pk2, "Сокол", now+2)
	if err != nil {
		t.Fatalf("ConsumeInviteAndRegisterUser retry with free nick: %v", err)
	}
	if u2.Nickname != "Сокол" {
		t.Fatalf("expected Nickname Сокол, got %q", u2.Nickname)
	}

	// 4. Re-claiming own nickname with different case updates display_nick & users.nickname without adding a slot.
	display, err := st.ClaimAndUpdateUserNickname(u1.ID, "игрок", now+3)
	if err != nil {
		t.Fatalf("ClaimAndUpdateUserNickname own case-change: %v", err)
	}
	if display != "игрок" {
		t.Fatalf("expected display_nick игрок, got %q", display)
	}
	claimed, err := st.ListUserNicknames(u1.ID)
	if err != nil {
		t.Fatalf("ListUserNicknames u1: %v", err)
	}
	if len(claimed) != 1 || claimed[0] != "игрок" {
		t.Fatalf("expected [игрок], got %+v", claimed)
	}

	// 5. Claim up to 5 distinct nicknames for u1 ("Игрок" is #1, add #2..#5).
	for i, nick := range []string{"Боец", "Командир", "Снайпер", "Штурм"} {
		if _, err := st.ClaimAndUpdateUserNickname(u1.ID, nick, now+10+int64(i)); err != nil {
			t.Fatalf("claim slot %d (%s): %v", i+2, nick, err)
		}
	}
	claimed, err = st.ListUserNicknames(u1.ID)
	if err != nil || len(claimed) != proto.MaxClaimedNicknames {
		t.Fatalf("expected %d claimed nicknames, got len=%d err=%v (%+v)", proto.MaxClaimedNicknames, len(claimed), err, claimed)
	}

	// 6. Attempting a 6th distinct nickname returns ErrNicknameLimitReached.
	if _, err := st.ClaimAndUpdateUserNickname(u1.ID, "ШестойНик", now+20); !errors.Is(err, ErrNicknameLimitReached) {
		t.Fatalf("expected ErrNicknameLimitReached for 6th nick, got %v", err)
	}
	// Attempting someone else's nick returns ErrNicknameTaken (even when at limit).
	if _, err := st.ClaimAndUpdateUserNickname(u1.ID, "сокол", now+21); !errors.Is(err, ErrNicknameTaken) {
		t.Fatalf("expected ErrNicknameTaken for u2's nick, got %v", err)
	}

	// 7. Switching back to any of the first 5 (including case change) succeeds!
	if got, err := st.ClaimAndUpdateUserNicknameAndSeen(u1.ID, "БОЕЦ", now+22); err != nil || got != "БОЕЦ" {
		t.Fatalf("switching back to previously claimed nick failed: got=%q err=%v", got, err)
	}
	gotU1, err := st.GetUserByID(u1.ID)
	if err != nil || gotU1.Nickname != "БОЕЦ" {
		t.Fatalf("expected users.nickname updated to БОЕЦ, got %+v err=%v", gotU1, err)
	}
}

func TestUserNicknamesBackfillMigrationOnOpen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Create a legacy pre-CR-003 database without user_nicknames table.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open raw: %v", err)
	}
	legacyDDL := `
CREATE TABLE roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE,
    priority    INTEGER NOT NULL DEFAULT 0,
    permissions INTEGER NOT NULL DEFAULT 0
);
INSERT INTO roles (id, name, priority, permissions) VALUES (1, 'Admin', 100, 127), (3, 'Member', 10, 3);
CREATE TABLE users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    pubkey      BLOB    NOT NULL UNIQUE,
    nickname    TEXT    NOT NULL,
    role_id     INTEGER NOT NULL REFERENCES roles(id),
    is_banned   INTEGER NOT NULL DEFAULT 0,
    ban_reason  TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
);`
	if _, err := rawDB.Exec(legacyDDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("exec legacy DDL: %v", err)
	}
	var pk1, pk2 [32]byte
	pk1[0] = 0x31
	pk2[0] = 0x32
	if _, err := rawDB.Exec(
		`INSERT INTO users (id, pubkey, nickname, role_id, is_banned, ban_reason, created_at, last_seen) VALUES (1, ?, '  ИгрокАльфа  ', 1, 0, '', 100, 100), (2, ?, 'БобБета', 3, 0, '', 101, 101)`,
		pk1[:], pk2[:],
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("insert legacy users: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close rawDB: %v", err)
	}

	// Open with store.Open -> triggers schema migration + Go-side Cyrillic backfill.
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open migrated db: %v", err)
	}
	defer st.Close()

	var norm1, disp1 string
	if err := st.DB().QueryRow(`SELECT nick_norm, display_nick FROM user_nicknames WHERE user_id = 1`).Scan(&norm1, &disp1); err != nil {
		t.Fatalf("query backfilled user 1: %v", err)
	}
	if norm1 != "игрокальфа" || disp1 != "ИгрокАльфа" {
		t.Fatalf("unexpected backfill for user 1: norm=%q disp=%q", norm1, disp1)
	}

	var norm2, disp2 string
	if err := st.DB().QueryRow(`SELECT nick_norm, display_nick FROM user_nicknames WHERE user_id = 2`).Scan(&norm2, &disp2); err != nil {
		t.Fatalf("query backfilled user 2: %v", err)
	}
	if norm2 != "боббета" || disp2 != "БобБета" {
		t.Fatalf("unexpected backfill for user 2: norm=%q disp=%q", norm2, disp2)
	}

	// New user trying to register with "игрокальфа" must be rejected as taken.
	var pk3 [32]byte
	pk3[0] = 0x33
	if _, err := st.RegisterUser(pk3, "игрокальфа", 3, 200); !errors.Is(err, ErrNicknameTaken) {
		t.Fatalf("expected ErrNicknameTaken against backfilled Cyrillic nick, got %v", err)
	}
}
