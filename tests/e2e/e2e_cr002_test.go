package e2e_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

type parsedRoomItem struct {
	id   int
	perm int
	name string
}

var roomItemRe = regexp.MustCompile(`ROOM_ITEM id=(\d+) parent=\d+ max=\d+ perm=([01]) name=([^\r\n]+)`)

func parseLastRoomSnapshot(out string) []parsedRoomItem {
	idx := strings.LastIndex(out, "ROOMS count=")
	section := out
	if idx >= 0 {
		section = out[idx:]
	}
	matches := roomItemRe.FindAllStringSubmatch(section, -1)
	items := make([]parsedRoomItem, 0, len(matches))
	for _, m := range matches {
		id, _ := strconv.Atoi(m[1])
		perm, _ := strconv.Atoi(m[2])
		items = append(items, parsedRoomItem{
			id:   id,
			perm: perm,
			name: strings.TrimSpace(m[3]),
		})
	}
	return items
}

func hasRoomNamed(rooms []parsedRoomItem, name string) bool {
	for _, r := range rooms {
		if r.name == name {
			return true
		}
	}
	return false
}

func waitForBotOutput(t *testing.T, bp *botProcess, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out := bp.output()
		if strings.Contains(out, substr) {
			return out
		}
		select {
		case err := <-bp.done:
			t.Fatalf("process exited unexpectedly (err=%v) while waiting for %q; output:\n%s", err, substr, bp.output())
		default:
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in process output:\n%s", substr, bp.output())
	return ""
}

// =============================================================================
// CR-002: Permanent vs Temporary rooms, SQLite persistence across restart,
//         PermManageRooms enforcement, and CMD_ROOM_DELETE -> Lobby + ROOM_REKEY
// =============================================================================
func TestE2E_CR002_PermanentRoomsAndDeleteRekey(t *testing.T) {
	serverBin, botBin, _ := resolvePaths(t, false, false)
	_, probeBin, probeEnvPath := resolveProbeBinary(t)

	dataDir := t.TempDir()
	inviteFilePath := filepath.Join(dataDir, "first_admin_invite.txt")

	// 1. Start initial server in invite_only mode
	srv1 := startServerInDir(t, serverBin, dataDir, "127.0.0.1:0", nil, false, "-auth-mode", "invite_only")
	if _, err := os.Stat(inviteFilePath); err != nil {
		t.Fatalf("expected %s: %v", inviteFilePath, err)
	}

	adminCfg := t.TempDir()
	modCfg := t.TempDir()
	memberCfg := t.TempDir()

	// 2. Bootstrap Admin via first_admin_invite.txt and create a permanent room
	code, out := runBot(t, probeBin, probeEnvPath, 15*time.Second,
		"--config-dir", adminCfg,
		"--nick", "CR002Admin",
		"--restart-after-wizard",
		"--invite-file", inviteFilePath,
		"--create-perm-room", "PermCommand",
		"--dump-rooms",
		"--stay-ms", "600",
		"--timeout-ms", "6000",
	)
	if code != 0 || !strings.Contains(out, "WELCOME user_id=1 perms=127") {
		t.Fatalf("admin connect + create perm room failed (code=%d):\n%s", code, out)
	}
	rooms1 := parseLastRoomSnapshot(out)
	var permRoomID int
	for _, r := range rooms1 {
		if r.name == "PermCommand" && r.perm == 1 {
			permRoomID = r.id
		}
	}
	if permRoomID <= 1 {
		t.Fatalf("expected permanent room PermCommand (id>1, perm=1), got %+v\n%s", rooms1, out)
	}

	// Admin creates a temporary room alongside the permanent room
	code, out = runBot(t, probeBin, probeEnvPath, 15*time.Second,
		"--config-dir", adminCfg,
		"--nick", "CR002Admin",
		"--url", srv1.kvpURL(),
		"--create-temp-room", "TempBriefing",
		"--dump-rooms",
		"--stay-ms", "600",
		"--timeout-ms", "6000",
	)
	if code != 0 {
		t.Fatalf("admin create temp room failed (code=%d):\n%s", code, out)
	}
	rooms2 := parseLastRoomSnapshot(out)
	var sawPerm, sawTemp bool
	for _, r := range rooms2 {
		if r.name == "PermCommand" && r.perm == 1 {
			sawPerm = true
		}
		if r.name == "TempBriefing" && r.perm == 0 {
			sawTemp = true
		}
	}
	if !sawPerm || !sawTemp {
		t.Fatalf("expected both PermCommand(perm=1) and TempBriefing(perm=0), got %+v\n%s", rooms2, out)
	}

	// 3. Moderator (perms=0x3F, no ManageRooms) & Member (perms=0x03) MUST be denied permanent room creation
	modInvite := srv1.createInvite(t, "Moderator", 1)
	memberInvite := srv1.createInvite(t, "Member", 1)

	codeMod, outMod := runBot(t, probeBin, probeEnvPath, 15*time.Second,
		"--config-dir", modCfg,
		"--nick", "ModNoPerm",
		"--url", modInvite,
		"--create-perm-room", "DeniedModPerm",
		"--dump-rooms",
		"--stay-ms", "600",
		"--timeout-ms", "6000",
	)
	if codeMod != 0 || !strings.Contains(outMod, "ERROR code=9 ") {
		t.Fatalf("expected Moderator permanent room creation to receive ERROR code=9 (PermissionDenied), code=%d:\n%s", codeMod, outMod)
	}
	if hasRoomNamed(parseLastRoomSnapshot(outMod), "DeniedModPerm") {
		t.Fatalf("Moderator permanent room DeniedModPerm must not be created:\n%s", outMod)
	}

	codeMem, outMem := runBot(t, probeBin, probeEnvPath, 15*time.Second,
		"--config-dir", memberCfg,
		"--nick", "MemberNoPerm",
		"--url", memberInvite,
		"--create-perm-room", "DeniedMemberPerm",
		"--dump-rooms",
		"--stay-ms", "600",
		"--timeout-ms", "6000",
	)
	if codeMem != 0 || !strings.Contains(outMem, "ERROR code=9 ") {
		t.Fatalf("expected Member permanent room creation to receive ERROR code=9 (PermissionDenied), code=%d:\n%s", codeMem, outMem)
	}
	if hasRoomNamed(parseLastRoomSnapshot(outMem), "DeniedMemberPerm") {
		t.Fatalf("Member permanent room DeniedMemberPerm must not be created:\n%s", outMem)
	}

	// 4. Restart kvp-server.exe on the exact same data-dir
	srv1.stop(t)
	srv2 := startServerInDir(t, serverBin, dataDir, "127.0.0.1:0", nil, false, "-auth-mode", "invite_only")

	code, out = runBot(t, probeBin, probeEnvPath, 15*time.Second,
		"--config-dir", adminCfg,
		"--nick", "CR002Admin",
		"--url", srv2.kvpURL(),
		"--dump-rooms",
		"--stay-ms", "400",
		"--timeout-ms", "6000",
	)
	if code != 0 {
		t.Fatalf("admin connect after restart failed (code=%d):\n%s", code, out)
	}
	roomsAfterRestart := parseLastRoomSnapshot(out)
	var permAfterID int
	for _, r := range roomsAfterRestart {
		if r.name == "PermCommand" && r.perm == 1 {
			permAfterID = r.id
		}
	}
	if permAfterID != permRoomID ||
		hasRoomNamed(roomsAfterRestart, "TempBriefing") ||
		hasRoomNamed(roomsAfterRestart, "DeniedModPerm") ||
		hasRoomNamed(roomsAfterRestart, "DeniedMemberPerm") {
		t.Fatalf("expected PermCommand(id=%d) to persist and TempBriefing to vanish after restart, got %+v\n%s",
			permRoomID, roomsAfterRestart, out)
	}

	// Verify Member cannot delete the permanent room either (PermManageRooms required)
	codeDelDeny, outDelDeny := runBot(t, probeBin, probeEnvPath, 12*time.Second,
		"--config-dir", memberCfg,
		"--nick", "MemberNoPerm",
		"--url", srv2.kvpURL(),
		"--delete-room", strconv.Itoa(permRoomID),
		"--stay-ms", "500",
		"--timeout-ms", "6000",
	)
	if codeDelDeny != 0 || !strings.Contains(outDelDeny, "ERROR code=9 ") {
		t.Fatalf("expected Member room deletion to receive ERROR code=9 (PermissionDenied), code=%d:\n%s",
			codeDelDeny, outDelDeny)
	}

	// 5. Delete permanent room with active participants inside -> move to Lobby + ROOM_REKEY
	talkerInvite := srv2.createInvite(t, "Member", 1)
	probeInvite := srv2.createInvite(t, "Member", 1)

	// Keep a talker in Lobby (room=1) so Lobby rotates to epoch >= 2 when rekeyProbe leaves Lobby,
	// and so rekeyProbe receives fresh Lobby voice frames encrypted with Lobby's current RoomKey.
	lobbyTalker := startBot(t, botBin, probeEnvPath,
		"--url", talkerInvite,
		"--config-dir", t.TempDir(),
		"--nick", "LobbyTalker",
		"--talk",
		"--duration-ms", "9000",
	)
	lobbyTalker.waitWelcome(t, 10*time.Second)

	rekeyProbe := startBot(t, botBin, probeEnvPath,
		"--mode", "room-delete-rekey-probe",
		"--url", probeInvite,
		"--config-dir", t.TempDir(),
		"--nick", "PermRoomProbe",
		"--join-room", strconv.Itoa(permRoomID),
		"--duration-ms", "8000",
	)
	rekeyProbe.waitWelcome(t, 10*time.Second)
	waitForBotOutput(t, rekeyProbe, fmt.Sprintf("JOINED_TARGET room_id=%d", permRoomID), 8*time.Second)

	// Also place a public-facade client (Moderator) into PermCommand so we verify facade callbacks
	modMover := startBot(t, probeBin, probeEnvPath,
		"--config-dir", modCfg,
		"--nick", "ModNoPerm",
		"--url", srv2.kvpURL(),
		"--join-room", strconv.Itoa(permRoomID),
		"--dump-rooms",
		"--stay-ms", "3500",
		"--timeout-ms", "6000",
	)
	modMover.waitWelcome(t, 10*time.Second)
	waitForBotOutput(t, modMover, fmt.Sprintf("room=%d is_self=1", permRoomID), 8*time.Second)

	// Admin deletes PermCommand while both participants are inside
	codeDel, outDel := runBot(t, probeBin, probeEnvPath, 15*time.Second,
		"--config-dir", adminCfg,
		"--nick", "CR002Admin",
		"--url", srv2.kvpURL(),
		"--delete-room", strconv.Itoa(permRoomID),
		"--dump-rooms",
		"--stay-ms", "700",
		"--timeout-ms", "6000",
	)
	if codeDel != 0 {
		t.Fatalf("admin delete-room failed (code=%d):\n%s", codeDel, outDel)
	}
	roomsAfterDelete := parseLastRoomSnapshot(outDel)
	for _, r := range roomsAfterDelete {
		if r.id == permRoomID || r.name == "PermCommand" {
			t.Fatalf("expected PermCommand(id=%d) to be removed after delete-room, got %+v\n%s",
				permRoomID, roomsAfterDelete, outDel)
		}
	}

	// Verify RawClient rekey-probe confirmed CmdRoomRekey(room=1), CmdRoomJoin(room=1), CmdRoomDelete(permRoomID),
	// old room key rejected on Lobby voice, and new Lobby key accepted on Lobby voice.
	codeProbe, outProbe, errProbe := rekeyProbe.waitDone(12 * time.Second)
	if codeProbe != 0 || errProbe != nil {
		t.Fatalf("room-delete-rekey-probe failed (code=%d, err=%v):\n%s", codeProbe, errProbe, outProbe)
	}
	for _, key := range []string{
		"joined_target",
		"got_rekey",
		"got_moved_to_lobby",
		"got_room_delete",
		"old_room_key_rejected",
		"new_lobby_key_accepted",
	} {
		if parseKVInt(t, outProbe, key) != 1 {
			t.Fatalf("invariant %s != 1 in output:\n%s", key, outProbe)
		}
	}
	lobbyEpoch := parseKVInt(t, outProbe, "new_epoch")

	// Verify facade probe participant observed USER_UPDATED moving self to room=1 and room removal
	codeMover, outMover, errMover := modMover.waitDone(10 * time.Second)
	if codeMover != 0 || errMover != nil {
		t.Fatalf("modMover facade probe failed (code=%d, err=%v):\n%s", codeMover, errMover, outMover)
	}
	if !strings.Contains(outMover, "USER_UPDATED ") || !strings.Contains(outMover, "room=1 is_self=1") {
		t.Fatalf("expected facade client to observe USER_UPDATED moving self back to Lobby room=1:\n%s", outMover)
	}
	moverRoomsFinal := parseLastRoomSnapshot(outMover)
	for _, r := range moverRoomsFinal {
		if r.id == permRoomID || r.name == "PermCommand" {
			t.Fatalf("expected facade client final room list to exclude deleted PermCommand, got %+v\n%s",
				moverRoomsFinal, outMover)
		}
	}

	_, _, _ = lobbyTalker.waitDone(12 * time.Second)

	// 6. Restart server once more to confirm deletion was persisted in SQLite
	srv2.stop(t)
	srv3 := startServerInDir(t, serverBin, dataDir, "127.0.0.1:0", nil, false, "-auth-mode", "invite_only")
	code3, out3 := runBot(t, probeBin, probeEnvPath, 12*time.Second,
		"--config-dir", adminCfg,
		"--nick", "CR002Admin",
		"--url", srv3.kvpURL(),
		"--dump-rooms",
		"--stay-ms", "400",
		"--timeout-ms", "6000",
	)
	if code3 != 0 {
		t.Fatalf("admin connect on srv3 failed (code=%d):\n%s", code3, out3)
	}
	rooms3 := parseLastRoomSnapshot(out3)
	if len(rooms3) != 1 || rooms3[0].id != 1 || rooms3[0].name != "Lobby" {
		t.Fatalf("expected only Lobby after deleting PermCommand and restarting, got %+v\n%s", rooms3, out3)
	}

	t.Logf("PASS CR-002: PermCommand(id=%d) persisted across restart, TempBriefing dropped, Mod/Member denied (code=9), Delete moved participants to Lobby(epoch=%d) with ROOM_REKEY & SQLite cleanup",
		permRoomID, lobbyEpoch)
}
