package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"kvp-server/internal/proto"
)

var (
	ErrNotFound             = errors.New("store: not found")
	ErrInviteExpiredOrUsed  = errors.New("store: invite expired or used")
	ErrAlreadyExists        = errors.New("store: already exists")
	ErrInvalidNickname      = errors.New("store: invalid nickname")
	ErrNicknameTaken        = errors.New("store: nickname already claimed")
	ErrNicknameLimitReached = errors.New("store: nickname limit reached")
)

// NormalizeNickname trims whitespace, validates UTF-8 and byte length (1..32),
// and computes the lowercase canonical key in Go (supporting Unicode/Cyrillic).
func NormalizeNickname(nick string) (display string, norm string, err error) {
	display = strings.TrimSpace(nick)
	if len(display) < proto.MinNicknameBytes || len(display) > proto.MaxNicknameBytes || !utf8.ValidString(display) {
		return "", "", ErrInvalidNickname
	}
	return display, strings.ToLower(display), nil
}

type Role struct {
	ID          uint32
	Name        string
	Priority    int32
	Permissions uint64
}

type User struct {
	ID           uint32
	PubKey       [32]byte
	Nickname     string
	RoleID       uint32
	RoleName     string
	RolePriority int32
	Permissions  uint64
	IsBanned     bool
	BanReason    string
	CreatedAt    int64
	LastSeen     int64
}

type Invite struct {
	Code      string
	RoleID    uint32
	CreatedBy *uint32
	MaxUses   uint32
	UsedCount uint32
	ExpiresAt int64
	CreatedAt int64
}

type Room struct {
	ID              uint32
	ParentID        uint32
	Name            string
	MaxUsers        uint32
	BitrateLimitBps uint32
	MinRolePriority int32
	IsPermanent     bool
}

type Store struct {
	db *sql.DB
}

// Open opens (or initializes) a SQLite database in WAL mode without CGO.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single connection keeps SQLite PRAGMAs consistent across calls and avoids WAL writer contention.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrateAndSeed(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) DB() *sql.DB {
	return s.db
}

func (s *Store) migrateAndSeed() error {
	ddl := `
CREATE TABLE IF NOT EXISTS roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE,
    priority    INTEGER NOT NULL DEFAULT 0,
    permissions INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    pubkey      BLOB    NOT NULL UNIQUE,
    nickname    TEXT    NOT NULL,
    role_id     INTEGER NOT NULL REFERENCES roles(id),
    is_banned   INTEGER NOT NULL DEFAULT 0,
    ban_reason  TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS user_nicknames (
    nick_norm    TEXT    PRIMARY KEY,
    display_nick TEXT    NOT NULL,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    claimed_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_nicknames_user_id ON user_nicknames(user_id);

CREATE TABLE IF NOT EXISTS invites (
    code        TEXT    PRIMARY KEY,
    role_id     INTEGER NOT NULL REFERENCES roles(id),
    created_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    max_uses    INTEGER NOT NULL DEFAULT 1,
    used_count  INTEGER NOT NULL DEFAULT 0,
    expires_at  INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rooms (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    parent_id         INTEGER NOT NULL DEFAULT 0,
    name              TEXT    NOT NULL,
    max_users         INTEGER NOT NULL DEFAULT 0,
    bitrate_limit_bps INTEGER NOT NULL DEFAULT 64000,
    min_role_priority INTEGER NOT NULL DEFAULT 0,
    is_permanent      INTEGER NOT NULL DEFAULT 1
);`
	if _, err := s.db.Exec(ddl); err != nil {
		return fmt.Errorf("create schema: %w", err)
	}

	if err := s.backfillUserNicknames(); err != nil {
		return err
	}

	var roleCount int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM roles`).Scan(&roleCount); err != nil {
		return fmt.Errorf("count roles: %w", err)
	}
	if roleCount == 0 {
		seedRoles := []struct {
			id    uint32
			name  string
			prio  int32
			perms uint64
		}{
			{1, "Admin", 100, 0x7F},
			{2, "Moderator", 50, 0x3F},
			{3, "Member", 10, 0x03},
			{4, "Guest", 0, 0x01},
		}
		for _, r := range seedRoles {
			if _, err := s.db.Exec(
				`INSERT INTO roles (id, name, priority, permissions) VALUES (?, ?, ?, ?)`,
				r.id, r.name, r.prio, int64(r.perms),
			); err != nil {
				return fmt.Errorf("seed role %s: %w", r.name, err)
			}
		}
	}

	// Clean up stale temporary rooms from a previous crash/restart before checking default room seed.
	if _, err := s.db.Exec(`DELETE FROM rooms WHERE is_permanent = 0`); err != nil {
		return fmt.Errorf("cleanup temp rooms: %w", err)
	}

	var roomCount int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM rooms`).Scan(&roomCount); err != nil {
		return fmt.Errorf("count rooms: %w", err)
	}
	if roomCount == 0 {
		if _, err := s.db.Exec(
			`INSERT INTO rooms (id, parent_id, name, max_users, bitrate_limit_bps, min_role_priority, is_permanent) VALUES (1, 0, 'Lobby', 0, 64000, 0, 1)`,
		); err != nil {
			return fmt.Errorf("seed default room: %w", err)
		}
	}

	return nil
}

func (s *Store) backfillUserNicknames() error {
	type legacyUser struct {
		id        uint32
		nickname  string
		createdAt int64
	}
	rows, err := s.db.Query(`
		SELECT u.id, u.nickname, u.created_at
		FROM users u
		WHERE NOT EXISTS (SELECT 1 FROM user_nicknames un WHERE un.user_id = u.id)
		ORDER BY u.id ASC
	`)
	if err != nil {
		return fmt.Errorf("query users for nickname backfill: %w", err)
	}
	var pending []legacyUser
	for rows.Next() {
		var u legacyUser
		if err := rows.Scan(&u.id, &u.nickname, &u.createdAt); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan user for nickname backfill: %w", err)
		}
		pending = append(pending, u)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate users for nickname backfill: %w", err)
	}
	_ = rows.Close()

	if len(pending) == 0 {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin nickname backfill tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, u := range pending {
		display, norm, err := NormalizeNickname(u.nickname)
		if err != nil {
			continue
		}
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO user_nicknames (nick_norm, display_nick, user_id, claimed_at) VALUES (?, ?, ?, ?)`,
			norm, display, u.id, u.createdAt,
		); err != nil {
			return fmt.Errorf("backfill nickname for user %d: %w", u.id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit nickname backfill tx: %w", err)
	}
	return nil
}

func (s *Store) GetRoleByID(id uint32) (*Role, error) {
	var r Role
	var perms int64
	err := s.db.QueryRow(`SELECT id, name, priority, permissions FROM roles WHERE id = ?`, id).
		Scan(&r.ID, &r.Name, &r.Priority, &perms)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Permissions = uint64(perms)
	return &r, nil
}

func (s *Store) GetRoleByName(name string) (*Role, error) {
	var r Role
	var perms int64
	err := s.db.QueryRow(`SELECT id, name, priority, permissions FROM roles WHERE LOWER(name) = LOWER(?)`, name).
		Scan(&r.ID, &r.Name, &r.Priority, &perms)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Permissions = uint64(perms)
	return &r, nil
}

func (s *Store) GetUserByPubKey(pubkey [32]byte) (*User, error) {
	return s.scanUser(`WHERE u.pubkey = ?`, pubkey[:])
}

func (s *Store) GetUserByID(id uint32) (*User, error) {
	return s.scanUser(`WHERE u.id = ?`, id)
}

func (s *Store) scanUser(where string, arg any) (*User, error) {
	var u User
	var pubBytes []byte
	var perms int64
	var isBanned int
	query := `
SELECT u.id, u.pubkey, u.nickname, u.role_id, r.name, r.priority, r.permissions, u.is_banned, u.ban_reason, u.created_at, u.last_seen
FROM users u
JOIN roles r ON r.id = u.role_id
` + where
	err := s.db.QueryRow(query, arg).Scan(
		&u.ID, &pubBytes, &u.Nickname, &u.RoleID, &u.RoleName, &u.RolePriority, &perms,
		&isBanned, &u.BanReason, &u.CreatedAt, &u.LastSeen,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(pubBytes) != 32 {
		return nil, fmt.Errorf("invalid pubkey length in db: %d", len(pubBytes))
	}
	copy(u.PubKey[:], pubBytes)
	u.Permissions = uint64(perms)
	u.IsBanned = isBanned != 0
	return &u, nil
}

func claimNicknameTx(tx *sql.Tx, userID uint32, nickname string, nowUnix int64) (string, error) {
	display, norm, err := NormalizeNickname(nickname)
	if err != nil {
		return "", err
	}

	var ownerID uint32
	err = tx.QueryRow(`SELECT user_id FROM user_nicknames WHERE nick_norm = ?`, norm).Scan(&ownerID)
	switch {
	case err == nil:
		if ownerID != userID {
			return "", ErrNicknameTaken
		}
		if _, err := tx.Exec(`UPDATE user_nicknames SET display_nick = ? WHERE nick_norm = ?`, display, norm); err != nil {
			return "", err
		}
		return display, nil

	case errors.Is(err, sql.ErrNoRows):
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM user_nicknames WHERE user_id = ?`, userID).Scan(&count); err != nil {
			return "", err
		}
		if count >= proto.MaxClaimedNicknames {
			return "", ErrNicknameLimitReached
		}
		if _, err := tx.Exec(
			`INSERT INTO user_nicknames (nick_norm, display_nick, user_id, claimed_at) VALUES (?, ?, ?, ?)`,
			norm, display, userID, nowUnix,
		); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				return "", ErrNicknameTaken
			}
			return "", err
		}
		return display, nil

	default:
		return "", err
	}
}

func (s *Store) RegisterUser(pubkey [32]byte, nickname string, roleID uint32, nowUnix int64) (*User, error) {
	display, norm, err := NormalizeNickname(nickname)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var existingOwner uint32
	err = tx.QueryRow(`SELECT user_id FROM user_nicknames WHERE nick_norm = ?`, norm).Scan(&existingOwner)
	if err == nil {
		return nil, ErrNicknameTaken
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	res, err := tx.Exec(
		`INSERT INTO users (pubkey, nickname, role_id, is_banned, ban_reason, created_at, last_seen) VALUES (?, ?, ?, 0, '', ?, ?)`,
		pubkey[:], display, roleID, nowUnix, nowUnix,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrAlreadyExists
		}
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(
		`INSERT INTO user_nicknames (nick_norm, display_nick, user_id, claimed_at) VALUES (?, ?, ?, ?)`,
		norm, display, id, nowUnix,
	); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrNicknameTaken
		}
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetUserByID(uint32(id))
}

// ConsumeInviteAndRegisterUser atomically validates an invite code, verifies nickname uniqueness
// BEFORE incrementing invites.used_count, creates the user, and claims the nickname.
func (s *Store) ConsumeInviteAndRegisterUser(code string, pubkey [32]byte, nickname string, nowUnix int64) (*User, error) {
	display, norm, err := NormalizeNickname(nickname)
	if err != nil {
		return nil, err
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var roleID uint32
	var maxUses, usedCount uint32
	var expiresAt int64
	err = tx.QueryRow(`SELECT role_id, max_uses, used_count, expires_at FROM invites WHERE code = ?`, code).
		Scan(&roleID, &maxUses, &usedCount, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInviteExpiredOrUsed
	}
	if err != nil {
		return nil, err
	}
	if expiresAt != 0 && expiresAt <= nowUnix {
		return nil, ErrInviteExpiredOrUsed
	}
	if maxUses != 0 && usedCount >= maxUses {
		return nil, ErrInviteExpiredOrUsed
	}

	// Check nickname availability BEFORE incrementing invites.used_count so a taken nickname
	// never burns a single-use invite.
	var existingOwner uint32
	err = tx.QueryRow(`SELECT user_id FROM user_nicknames WHERE nick_norm = ?`, norm).Scan(&existingOwner)
	if err == nil {
		return nil, ErrNicknameTaken
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	updRes, err := tx.Exec(
		`UPDATE invites SET used_count = used_count + 1 WHERE code = ? AND (max_uses = 0 OR used_count < max_uses) AND (expires_at = 0 OR expires_at > ?)`,
		code, nowUnix,
	)
	if err != nil {
		return nil, err
	}
	rows, err := updRes.RowsAffected()
	if err != nil {
		return nil, err
	}
	if rows != 1 {
		return nil, ErrInviteExpiredOrUsed
	}

	insRes, err := tx.Exec(
		`INSERT INTO users (pubkey, nickname, role_id, is_banned, ban_reason, created_at, last_seen) VALUES (?, ?, ?, 0, '', ?, ?)`,
		pubkey[:], display, roleID, nowUnix, nowUnix,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrAlreadyExists
		}
		return nil, err
	}
	userID, err := insRes.LastInsertId()
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(
		`INSERT INTO user_nicknames (nick_norm, display_nick, user_id, claimed_at) VALUES (?, ?, ?, ?)`,
		norm, display, userID, nowUnix,
	); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, ErrNicknameTaken
		}
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetUserByID(uint32(userID))
}

// EnsureFirstAdminInvite checks if users is empty and there are no active unused Admin invites.
// If so, it atomically creates a single-use Admin invite with ttlSeconds (default 7 days if 0).
func (s *Store) EnsureFirstAdminInvite(ttlSeconds uint32, nowUnix int64) (*Invite, bool, bool, error) {
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	if ttlSeconds == 0 {
		ttlSeconds = 7 * 24 * 3600
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, false, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var adminCount int
	err = tx.QueryRow(`
		SELECT COUNT(*)
		FROM users u
		JOIN roles r ON r.id = u.role_id
		WHERE LOWER(r.name) = 'admin'
	`).Scan(&adminCount)
	if err != nil {
		return nil, false, false, err
	}
	if adminCount > 0 {
		return nil, false, true, nil
	}

	var userCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&userCount); err != nil {
		return nil, false, false, err
	}
	if userCount > 0 {
		return nil, false, false, nil
	}

	var activeAdminInvites int
	err = tx.QueryRow(`
		SELECT COUNT(*)
		FROM invites i
		JOIN roles r ON r.id = i.role_id
		WHERE LOWER(r.name) = 'admin'
		  AND i.used_count = 0
		  AND (i.max_uses = 0 OR i.used_count < i.max_uses)
		  AND (i.expires_at = 0 OR i.expires_at > ?)
	`, nowUnix).Scan(&activeAdminInvites)
	if err != nil {
		return nil, false, false, err
	}
	if activeAdminInvites > 0 {
		return nil, false, false, nil
	}

	var adminRoleID uint32
	if err := tx.QueryRow(`SELECT id FROM roles WHERE LOWER(name) = 'admin' LIMIT 1`).Scan(&adminRoleID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, false, fmt.Errorf("admin role not found: %w", ErrNotFound)
		}
		return nil, false, false, err
	}

	code, err := s.GenerateInviteCode()
	if err != nil {
		return nil, false, false, err
	}
	expiresAt := nowUnix + int64(ttlSeconds)
	if _, err := tx.Exec(
		`INSERT INTO invites (code, role_id, created_by, max_uses, used_count, expires_at, created_at) VALUES (?, ?, NULL, 1, 0, ?, ?)`,
		code, adminRoleID, expiresAt, nowUnix,
	); err != nil {
		return nil, false, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, false, err
	}
	return &Invite{
		Code:      code,
		RoleID:    adminRoleID,
		CreatedBy: nil,
		MaxUses:   1,
		UsedCount: 0,
		ExpiresAt: expiresAt,
		CreatedAt: nowUnix,
	}, true, false, nil
}

func (s *Store) ClaimAndUpdateUserNicknameAndSeen(userID uint32, nickname string, nowUnix int64) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	display, err := claimNicknameTx(tx, userID, nickname, nowUnix)
	if err != nil {
		return "", err
	}
	res, err := tx.Exec(`UPDATE users SET nickname = ?, last_seen = ? WHERE id = ?`, display, nowUnix, userID)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return "", ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return display, nil
}

func (s *Store) ClaimAndUpdateUserNickname(userID uint32, nickname string, nowUnix int64) (string, error) {
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	display, err := claimNicknameTx(tx, userID, nickname, nowUnix)
	if err != nil {
		return "", err
	}
	res, err := tx.Exec(`UPDATE users SET nickname = ? WHERE id = ?`, display, userID)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return "", ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return display, nil
}

func (s *Store) UpdateUserNicknameAndSeen(userID uint32, nickname string, nowUnix int64) error {
	_, err := s.ClaimAndUpdateUserNicknameAndSeen(userID, nickname, nowUnix)
	return err
}

func (s *Store) UpdateUserNickname(userID uint32, nickname string) error {
	_, err := s.ClaimAndUpdateUserNickname(userID, nickname, time.Now().Unix())
	return err
}

func (s *Store) ListUserNicknames(userID uint32) ([]string, error) {
	rows, err := s.db.Query(`SELECT display_nick FROM user_nicknames WHERE user_id = ? ORDER BY claimed_at ASC, nick_norm ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var nick string
		if err := rows.Scan(&nick); err != nil {
			return nil, err
		}
		out = append(out, nick)
	}
	return out, rows.Err()
}

func (s *Store) TouchUserLastSeen(userID uint32, nowUnix int64) error {
	_, err := s.db.Exec(`UPDATE users SET last_seen = ? WHERE id = ?`, nowUnix, userID)
	return err
}

func (s *Store) BanUser(userID uint32, reason string) error {
	_, err := s.db.Exec(`UPDATE users SET is_banned = 1, ban_reason = ? WHERE id = ?`, reason, userID)
	return err
}

func (s *Store) GenerateInviteCode() (string, error) {
	var raw [10]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return "KVP-" + enc[:4] + "-" + enc[4:8] + "-" + enc[8:12], nil
}

func (s *Store) CreateInvite(roleID uint32, createdBy *uint32, maxUses uint32, ttlSeconds uint32, customCode string, nowUnix int64) (*Invite, error) {
	if _, err := s.GetRoleByID(roleID); err != nil {
		return nil, err
	}
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	code := strings.TrimSpace(customCode)
	if code == "" {
		var err error
		code, err = s.GenerateInviteCode()
		if err != nil {
			return nil, err
		}
	}
	var expiresAt int64
	if ttlSeconds > 0 {
		expiresAt = nowUnix + int64(ttlSeconds)
	}
	var createdByVal any
	if createdBy != nil {
		createdByVal = *createdBy
	}
	_, err := s.db.Exec(
		`INSERT INTO invites (code, role_id, created_by, max_uses, used_count, expires_at, created_at) VALUES (?, ?, ?, ?, 0, ?, ?)`,
		code, roleID, createdByVal, maxUses, expiresAt, nowUnix,
	)
	if err != nil {
		return nil, err
	}
	return &Invite{
		Code:      code,
		RoleID:    roleID,
		CreatedBy: createdBy,
		MaxUses:   maxUses,
		UsedCount: 0,
		ExpiresAt: expiresAt,
		CreatedAt: nowUnix,
	}, nil
}

func (s *Store) ListRooms() ([]Room, error) {
	rows, err := s.db.Query(`SELECT id, parent_id, name, max_users, bitrate_limit_bps, min_role_priority, is_permanent FROM rooms ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Room
	for rows.Next() {
		var r Room
		var perm int
		if err := rows.Scan(&r.ID, &r.ParentID, &r.Name, &r.MaxUsers, &r.BitrateLimitBps, &r.MinRolePriority, &perm); err != nil {
			return nil, err
		}
		r.IsPermanent = perm != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) CreateRoom(parentID, maxUsers, bitrateLimitBps uint32, minRolePriority int32, isPermanent bool, name string) (*Room, error) {
	if bitrateLimitBps == 0 {
		bitrateLimitBps = 64000
	}
	permInt := 0
	if isPermanent {
		permInt = 1
	}
	res, err := s.db.Exec(
		`INSERT INTO rooms (parent_id, name, max_users, bitrate_limit_bps, min_role_priority, is_permanent) VALUES (?, ?, ?, ?, ?, ?)`,
		parentID, name, maxUsers, bitrateLimitBps, minRolePriority, permInt,
	)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &Room{
		ID:              uint32(id),
		ParentID:        parentID,
		Name:            name,
		MaxUsers:        maxUsers,
		BitrateLimitBps: bitrateLimitBps,
		MinRolePriority: minRolePriority,
		IsPermanent:     isPermanent,
	}, nil
}

func (s *Store) DeleteRoom(roomID uint32) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`UPDATE rooms SET parent_id = 0 WHERE parent_id = ?`, roomID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM rooms WHERE id = ?`, roomID); err != nil {
		return err
	}
	return tx.Commit()
}

func (r Room) ToProto() proto.RoomRecord {
	return proto.RoomRecord{
		RoomID:          r.ID,
		ParentID:        r.ParentID,
		MaxUsers:        r.MaxUsers,
		BitrateLimitBps: r.BitrateLimitBps,
		MinRolePriority: r.MinRolePriority,
		IsPermanent:     r.IsPermanent,
		Name:            r.Name,
	}
}
