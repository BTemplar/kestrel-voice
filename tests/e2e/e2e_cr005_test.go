package e2e_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// =============================================================================
// CR-005 / CR-006: Room text chat delivery (incl. sender echo, UTF-8/multiline),
//   room-to-room isolation, structured SystemEventData (ev, flag, actor,
//   target, room, from, to) for join/leave/move/nick/room-create/priority/room-delete,
//   and client/server validation + token-bucket rate limit.
// =============================================================================
func TestE2E_CR005_RoomChatIsolationAndSystemEvents(t *testing.T) {
	_, probeBin, probeEnvPath := resolveProbeBinary(t)
	serverBin, _, _ := resolvePaths(t, false, false)

	dataDir := t.TempDir()
	inviteFilePath := filepath.Join(dataDir, "first_admin_invite.txt")
	srv := startServerInDir(t, serverBin, dataDir, "127.0.0.1:0", nil, false, "-auth-mode", "invite_only")

	rawAdminInv, err := os.ReadFile(inviteFilePath)
	if err != nil {
		t.Fatalf("read first_admin_invite.txt: %v", err)
	}

	adminCfg := t.TempDir()
	aliceCfg := t.TempDir()
	bobCfg := t.TempDir()
	charlieCfg := t.TempDir()

	// 1. Bootstrap Admin into Lobby (room=1) and verify structured USER_JOINED (ev=1).
	adminProbe := startInteractiveProbe(t, probeBin, probeEnvPath,
		"--config-dir", adminCfg,
		"--nick", "ChatAdmin",
		"--url", strings.TrimSpace(string(rawAdminInv)),
		"--dump-rooms",
		"--dump-chat",
		"--stdin-cmds",
		"--timeout-ms", "6000",
	)
	adminProbe.waitWelcome(t, 8*time.Second)
	adminProbe.waitOutputSince(t, 0, "CHAT_MSG sys=1 sender=0 ", 5*time.Second)
	adminProbe.waitOutputSince(t, 0, "ev=1 flag=0 actor= target=ChatAdmin room=Lobby from= to= nick= text=ChatAdmin joined Lobby", 5*time.Second)

	// Create permanent room "Tactical" -> structured ROOM_CREATED (ev=5, flag=1, actor=ChatAdmin, room=Tactical).
	sinceAdminCreate := adminProbe.outputLen()
	adminProbe.sendCmd(t, "CREATE_PERM_ROOM Tactical")
	adminProbe.waitOutputSince(t, sinceAdminCreate, "name=Tactical", 5*time.Second)
	adminProbe.waitOutputSince(t, sinceAdminCreate, `ev=5 flag=1 actor=ChatAdmin target= room=Tactical from= to= nick= text=Created permanent room "Tactical"`, 5*time.Second)

	rooms := parseLastRoomSnapshot(adminProbe.output())
	var tacticalRoomID int
	for _, r := range rooms {
		if r.name == "Tactical" {
			tacticalRoomID = r.id
		}
	}
	if tacticalRoomID <= 1 {
		t.Fatalf("expected Tactical room id > 1, got %+v", rooms)
	}

	// 2. Connect Alice, Bob, and Charlie into Lobby -> verify structured USER_JOINED (ev=1).
	aliceInvite := srv.createInvite(t, "Member", 1)
	bobInvite := srv.createInvite(t, "Member", 1)
	charlieInvite := srv.createInvite(t, "Member", 1)

	sinceAdmAliceJoin := adminProbe.outputLen()
	aliceProbe := startInteractiveProbe(t, probeBin, probeEnvPath,
		"--config-dir", aliceCfg,
		"--nick", "Alice",
		"--url", aliceInvite,
		"--dump-rooms",
		"--dump-chat",
		"--stdin-cmds",
		"--timeout-ms", "6000",
	)
	welcomeAlice := aliceProbe.waitWelcome(t, 8*time.Second)
	aliceID := parseKVInt(t, welcomeAlice, "user_id")
	adminProbe.waitOutputSince(t, sinceAdmAliceJoin, "ev=1 flag=0 actor= target=Alice room=Lobby from= to= nick= text=Alice joined Lobby", 5*time.Second)
	aliceProbe.waitOutputSince(t, 0, "ev=1 flag=0 actor= target=Alice room=Lobby from= to= nick= text=Alice joined Lobby", 5*time.Second)

	sinceAdmBobJoin := adminProbe.outputLen()
	sinceAliceBobJoin := aliceProbe.outputLen()
	bobProbe := startInteractiveProbe(t, probeBin, probeEnvPath,
		"--config-dir", bobCfg,
		"--nick", "Bob",
		"--url", bobInvite,
		"--dump-rooms",
		"--dump-chat",
		"--stdin-cmds",
		"--timeout-ms", "6000",
	)
	welcomeBob := bobProbe.waitWelcome(t, 8*time.Second)
	bobID := parseKVInt(t, welcomeBob, "user_id")
	adminProbe.waitOutputSince(t, sinceAdmBobJoin, "ev=1 flag=0 actor= target=Bob room=Lobby from= to= nick= text=Bob joined Lobby", 5*time.Second)
	aliceProbe.waitOutputSince(t, sinceAliceBobJoin, "ev=1 flag=0 actor= target=Bob room=Lobby from= to= nick= text=Bob joined Lobby", 5*time.Second)
	bobProbe.waitOutputSince(t, 0, "ev=1 flag=0 actor= target=Bob room=Lobby from= to= nick= text=Bob joined Lobby", 5*time.Second)

	sinceAliceCharlieJoin := aliceProbe.outputLen()
	sinceBobCharlieJoin := bobProbe.outputLen()
	charlieProbe := startInteractiveProbe(t, probeBin, probeEnvPath,
		"--config-dir", charlieCfg,
		"--nick", "Charlie",
		"--url", charlieInvite,
		"--dump-rooms",
		"--dump-chat",
		"--stdin-cmds",
		"--timeout-ms", "6000",
	)
	welcomeCharlie := charlieProbe.waitWelcome(t, 8*time.Second)
	charlieID := parseKVInt(t, welcomeCharlie, "user_id")
	aliceProbe.waitOutputSince(t, sinceAliceCharlieJoin, "ev=1 flag=0 actor= target=Charlie room=Lobby from= to= nick= text=Charlie joined Lobby", 5*time.Second)
	bobProbe.waitOutputSince(t, sinceBobCharlieJoin, "ev=1 flag=0 actor= target=Charlie room=Lobby from= to= nick= text=Charlie joined Lobby", 5*time.Second)
	charlieProbe.waitOutputSince(t, 0, "ev=1 flag=0 actor= target=Charlie room=Lobby from= to= nick= text=Charlie joined Lobby", 5*time.Second)

	// 3. Room chat delivery in Lobby (sender echo + UTF-8 Cyrillic + \n and \t, ev=0).
	sinceAdmChat1 := adminProbe.outputLen()
	sinceAliceChat1 := aliceProbe.outputLen()
	sinceBobChat1 := bobProbe.outputLen()
	sinceCharlieChat1 := charlieProbe.outputLen()

	aliceProbe.sendCmd(t, `SEND_CHAT_ESCAPED Привет, отряд!\nСтрока 2\tOK`)
	expectedLine1 := fmt.Sprintf(`CHAT_MSG sys=0 sender=%d `, aliceID)
	expectedText1 := `ev=0 flag=0 actor= target= room= from= to= nick=Alice text=Привет, отряд!\nСтрока 2\tOK`
	for name, p := range map[string]struct {
		probe *interactiveProbe
		since int
	}{
		"admin":   {adminProbe, sinceAdmChat1},
		"alice":   {aliceProbe, sinceAliceChat1},
		"bob":     {bobProbe, sinceBobChat1},
		"charlie": {charlieProbe, sinceCharlieChat1},
	} {
		out := p.probe.waitOutputSince(t, p.since, expectedText1, 5*time.Second)
		if !strings.Contains(out[p.since:], expectedLine1) {
			t.Fatalf("%s missing sender=%d header for chat message:\n%s", name, aliceID, out[p.since:])
		}
	}

	// Oversized message (> 1024 bytes) must fail locally with ERROR code=12 and NOT broadcast.
	sinceAliceOversize := aliceProbe.outputLen()
	sinceBobOversize := bobProbe.outputLen()
	oversized := strings.Repeat("Z", 1025)
	aliceProbe.sendCmd(t, "SEND_CHAT "+oversized)
	aliceProbe.waitOutputSince(t, sinceAliceOversize, "ERROR code=12 ", 5*time.Second)

	// 4. Move Charlie to Tactical -> verify structured USER_MOVED_ROOM (ev=3, flag=0 in old room, flag=1 in new room).
	sinceAliceMove1 := aliceProbe.outputLen()
	sinceBobMove1 := bobProbe.outputLen()
	sinceCharlieMove1 := charlieProbe.outputLen()

	charlieProbe.sendCmd(t, fmt.Sprintf("JOIN_ROOM %d", tacticalRoomID))
	aliceProbe.waitOutputSince(t, sinceAliceMove1, "CHAT_MSG sys=1 sender=0 ", 5*time.Second)
	aliceProbe.waitOutputSince(t, sinceAliceMove1, "ev=3 flag=0 actor= target=Charlie room= from=Lobby to=Tactical nick= text=Charlie moved to Tactical", 5*time.Second)
	bobProbe.waitOutputSince(t, sinceBobMove1, "ev=3 flag=0 actor= target=Charlie room= from=Lobby to=Tactical nick= text=Charlie moved to Tactical", 5*time.Second)
	charlieProbe.waitOutputSince(t, sinceCharlieMove1, "ev=3 flag=1 actor= target=Charlie room= from=Lobby to=Tactical nick= text=Charlie joined Tactical from Lobby", 5*time.Second)

	// 5. Room isolation: Lobby message MUST reach Alice & Bob, MUST NOT reach Charlie.
	sinceAliceIso1 := aliceProbe.outputLen()
	sinceBobIso1 := bobProbe.outputLen()
	sinceCharlieIso1 := charlieProbe.outputLen()

	aliceProbe.sendCmd(t, "SEND_CHAT Lobby-only secret msg")
	aliceProbe.waitOutputSince(t, sinceAliceIso1, "ev=0 flag=0 actor= target= room= from= to= nick=Alice text=Lobby-only secret msg", 5*time.Second)
	bobProbe.waitOutputSince(t, sinceBobIso1, "ev=0 flag=0 actor= target= room= from= to= nick=Alice text=Lobby-only secret msg", 5*time.Second)
	if strings.Contains(bobProbe.output()[sinceBobOversize:], oversized) {
		t.Fatalf("Bob received rejected oversized message")
	}

	// Room isolation reverse direction: Tactical message MUST reach Charlie (echo), MUST NOT reach Lobby.
	sinceAliceIso2 := aliceProbe.outputLen()
	sinceBobIso2 := bobProbe.outputLen()
	charlieProbe.sendCmd(t, "SEND_CHAT Tactical-only msg")
	charlieProbe.waitOutputSince(t, sinceCharlieIso1, fmt.Sprintf("CHAT_MSG sys=0 sender=%d ", charlieID), 5*time.Second)
	charlieProbe.waitOutputSince(t, sinceCharlieIso1, "ev=0 flag=0 actor= target= room= from= to= nick=Charlie text=Tactical-only msg", 5*time.Second)

	time.Sleep(200 * time.Millisecond)
	if charlieDelta := charlieProbe.output()[sinceCharlieIso1:]; strings.Contains(charlieDelta, "Lobby-only secret msg") {
		t.Fatalf("room isolation violated: Charlie in Tactical received Lobby chat:\n%s", charlieDelta)
	}
	if aliceDelta := aliceProbe.output()[sinceAliceIso2:]; strings.Contains(aliceDelta, "Tactical-only msg") {
		t.Fatalf("room isolation violated: Alice in Lobby received Tactical chat:\n%s", aliceDelta)
	}
	if bobDelta := bobProbe.output()[sinceBobIso2:]; strings.Contains(bobDelta, "Tactical-only msg") {
		t.Fatalf("room isolation violated: Bob in Lobby received Tactical chat:\n%s", bobDelta)
	}

	// 6. Nickname change in Lobby -> structured USER_NICK_CHANGED (ev=4, actor=Bob, target=Bobby) in Lobby ONLY,
	//    isolated from Tactical; subsequent chat uses the new nickname.
	sinceAliceNick := aliceProbe.outputLen()
	sinceBobNick := bobProbe.outputLen()
	sinceCharlieNick := charlieProbe.outputLen()

	bobProbe.sendCmd(t, "SET_NICK Bobby")
	aliceProbe.waitOutputSince(t, sinceAliceNick, "ev=4 flag=0 actor=Bob target=Bobby room= from= to= nick= text=Bob changed nickname to Bobby", 5*time.Second)
	bobProbe.waitOutputSince(t, sinceBobNick, "ev=4 flag=0 actor=Bob target=Bobby room= from= to= nick= text=Bob changed nickname to Bobby", 5*time.Second)

	sinceAliceNewNickChat := aliceProbe.outputLen()
	bobProbe.sendCmd(t, "SEND_CHAT Hello from Bobby")
	aliceProbe.waitOutputSince(t, sinceAliceNewNickChat, fmt.Sprintf("CHAT_MSG sys=0 sender=%d ", bobID), 5*time.Second)
	aliceProbe.waitOutputSince(t, sinceAliceNewNickChat, "ev=0 flag=0 actor= target= room= from= to= nick=Bobby text=Hello from Bobby", 5*time.Second)

	time.Sleep(150 * time.Millisecond)
	if charlieDelta := charlieProbe.output()[sinceCharlieNick:]; strings.Contains(charlieDelta, "changed nickname") || strings.Contains(charlieDelta, "Hello from Bobby") {
		t.Fatalf("room isolation violated on nick change/chat; Charlie in Tactical received:\n%s", charlieDelta)
	}

	// 6b. Priority Speaker toggle in Lobby -> structured PRIORITY_SPEAKER_CHANGED (ev=7, flag=1, actor=ChatAdmin, target=Bobby).
	sinceAlicePrio := aliceProbe.outputLen()
	sinceBobPrio := bobProbe.outputLen()
	adminProbe.sendCmd(t, fmt.Sprintf("PRIORITY_ON %d", bobID))
	aliceProbe.waitOutputSince(t, sinceAlicePrio, "ev=7 flag=1 actor=ChatAdmin target=Bobby room= from= to= nick= text=Bobby is now Priority Speaker", 5*time.Second)
	bobProbe.waitOutputSince(t, sinceBobPrio, "ev=7 flag=1 actor=ChatAdmin target=Bobby room= from= to= nick= text=Bobby is now Priority Speaker", 5*time.Second)

	// 7. Charlie returns to Lobby (ev=3, flag=1) and then disconnects -> structured USER_LEFT (ev=2, flag=0).
	sinceAliceReturn := aliceProbe.outputLen()
	sinceBobReturn := bobProbe.outputLen()
	sinceCharlieReturn := charlieProbe.outputLen()

	charlieProbe.sendCmd(t, "JOIN_ROOM 1")
	aliceProbe.waitOutputSince(t, sinceAliceReturn, "ev=3 flag=1 actor= target=Charlie room= from=Tactical to=Lobby nick= text=Charlie joined Lobby from Tactical", 5*time.Second)
	bobProbe.waitOutputSince(t, sinceBobReturn, "ev=3 flag=1 actor= target=Charlie room= from=Tactical to=Lobby nick= text=Charlie joined Lobby from Tactical", 5*time.Second)
	charlieProbe.waitOutputSince(t, sinceCharlieReturn, "ev=3 flag=1 actor= target=Charlie room= from=Tactical to=Lobby nick= text=Charlie joined Lobby from Tactical", 5*time.Second)

	sinceAliceLeave := aliceProbe.outputLen()
	sinceBobLeave := bobProbe.outputLen()
	sinceAdmLeave := adminProbe.outputLen()

	charlieExit, charlieOut := charlieProbe.quitAndWait(t, 5*time.Second)
	if charlieExit != 0 {
		t.Fatalf("charlieProbe exited with code %d:\n%s", charlieExit, charlieOut)
	}
	aliceProbe.waitOutputSince(t, sinceAliceLeave, "ev=2 flag=0 actor= target=Charlie room=Lobby from= to= nick= text=Charlie left Lobby", 5*time.Second)
	bobProbe.waitOutputSince(t, sinceBobLeave, "ev=2 flag=0 actor= target=Charlie room=Lobby from= to= nick= text=Charlie left Lobby", 5*time.Second)
	adminProbe.waitOutputSince(t, sinceAdmLeave, "ev=2 flag=0 actor= target=Charlie room=Lobby from= to= nick= text=Charlie left Lobby", 5*time.Second)

	// 7b. Delete permanent room "Tactical" -> structured ROOM_DELETED (ev=6, flag=1, actor=ChatAdmin, room=Tactical).
	sinceAliceDel := aliceProbe.outputLen()
	sinceBobDel := bobProbe.outputLen()
	adminProbe.sendCmd(t, fmt.Sprintf("DELETE_ROOM %d", tacticalRoomID))
	aliceProbe.waitOutputSince(t, sinceAliceDel, `ev=6 flag=1 actor=ChatAdmin target= room=Tactical from= to= nick= text=Room "Tactical" deleted`, 5*time.Second)
	bobProbe.waitOutputSince(t, sinceBobDel, `ev=6 flag=1 actor=ChatAdmin target= room=Tactical from= to= nick= text=Room "Tactical" deleted`, 5*time.Second)

	// 8. Server token-bucket rate limit (using ChatAdmin with untouched 5-token bucket):
	//    burst of 5 succeeds, 6th returns ERROR code=12 without broadcast.
	sinceBobRate := bobProbe.outputLen()
	sinceAdmRate := adminProbe.outputLen()
	for i := 1; i <= 5; i++ {
		adminProbe.sendCmd(t, fmt.Sprintf("SEND_CHAT burst-%d", i))
	}
	reBurst5 := regexp.MustCompile(`nick=ChatAdmin text=burst-5\r?\n`)
	bobProbe.waitPatternSince(t, sinceBobRate, reBurst5, 5*time.Second)

	adminProbe.sendCmd(t, "SEND_CHAT burst-6-blocked")
	adminProbe.waitOutputSince(t, sinceAdmRate, "ERROR code=12 details=chat rate limit exceeded", 5*time.Second)
	time.Sleep(150 * time.Millisecond)
	if bobDelta := bobProbe.output()[sinceBobRate:]; strings.Contains(bobDelta, "burst-6-blocked") {
		t.Fatalf("rate-limited message burst-6-blocked was broadcast to Bob:\n%s", bobDelta)
	}

	// 9. Clean shutdown of remaining probes.
	for name, p := range map[string]*interactiveProbe{
		"admin": adminProbe,
		"alice": aliceProbe,
		"bob":   bobProbe,
	} {
		code, out := p.quitAndWait(t, 5*time.Second)
		if code != 0 {
			t.Fatalf("%s exited with code %d:\n%s", name, code, out)
		}
	}

	t.Logf("PASS CR-005/CR-006: room chat delivery/echo/UTF-8, room isolation (Lobby vs Tactical id=%d), structured SystemEventData (ev=1,2,3,4,5,6,7), and rate-limit verified", tacticalRoomID)
}
