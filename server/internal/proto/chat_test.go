package proto

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestValidateChatMessageText(t *testing.T) {
	valid := []string{
		"a",
		"Привет, мир!",
		"line1\nline2\tindented",
		strings.Repeat("x", MaxChatMessageBytes),
		strings.Repeat("я", MaxChatMessageBytes/2), // 512 Cyrillic runes = 1024 UTF-8 bytes
	}
	for _, s := range valid {
		if err := ValidateChatMessageText(s); err != nil {
			t.Fatalf("expected valid text (len=%d), got %v", len(s), err)
		}
	}

	invalid := []struct {
		name string
		text string
	}{
		{"empty", ""},
		{"spaces_only", "   \t\n  "},
		{"oversized_ascii", strings.Repeat("a", MaxChatMessageBytes+1)},
		{"oversized_utf8", strings.Repeat("я", MaxChatMessageBytes/2) + "a"},
		{"invalid_utf8", string([]byte{0xff, 0xfe, 'a'})},
		{"nul_byte", "hello\x00world"},
		{"ctrl_bell", "hello\x07"},
		{"ctrl_cr", "hello\r\nworld"},
		{"ctrl_esc", "\x1b[31mred"},
	}
	for _, tc := range invalid {
		if err := ValidateChatMessageText(tc.text); err == nil {
			t.Fatalf("expected validation error for %s", tc.name)
		}
	}
}

func TestChatMessageCodecsRoundTripAndErrors(t *testing.T) {
	// C2S roundtrip at exact 1024-byte boundary.
	maxText := strings.Repeat("A", MaxChatMessageBytes)
	c2s, err := EncodeChatMessageC2S(maxText)
	if err != nil {
		t.Fatalf("EncodeChatMessageC2S max: %v", err)
	}
	gotText, err := DecodeChatMessageC2S(c2s)
	if err != nil || gotText != maxText {
		t.Fatalf("DecodeChatMessageC2S max mismatch: err=%v len=%d", err, len(gotText))
	}

	// C2S error cases.
	if _, err := EncodeChatMessageC2S(""); err == nil {
		t.Fatal("expected error encoding empty C2S chat message")
	}
	if _, err := EncodeChatMessageC2S(strings.Repeat("A", MaxChatMessageBytes+1)); err == nil {
		t.Fatal("expected error encoding oversized C2S chat message")
	}
	if _, err := DecodeChatMessageC2S([]byte{0x00}); err == nil {
		t.Fatal("expected error decoding truncated C2S header")
	}
	if _, err := DecodeChatMessageC2S([]byte{0x00, 0x00}); err == nil {
		t.Fatal("expected error decoding zero-length C2S chat message")
	}
	if _, err := DecodeChatMessageC2S([]byte{0x00, 0x05, 'a', 'b'}); err == nil {
		t.Fatal("expected error decoding length-mismatch C2S chat message")
	}

	// S2C user & system roundtrips, plus MTU check at worst-case sizes.
	msg := ChatMessage{
		Flags:        0,
		RoomID:       7,
		SenderUserID: 42,
		TimestampMs:  1795866515500,
		Nickname:     strings.Repeat("N", MaxNicknameBytes),
		Text:         maxText,
	}
	s2c, err := EncodeChatMessageS2C(msg)
	if err != nil {
		t.Fatalf("EncodeChatMessageS2C worst-case: %v", err)
	}
	// Verify wire Control packet size with worst-case chat payload fits within 1200B MTU (14 + 15 + len(s2c) + 16 = 1121B).
	if totalWire := ControlHeaderLen + 15 + len(s2c) + AEADTagLen; totalWire > MaxUDPDatagramBytes || totalWire != 1121 {
		t.Fatalf("unexpected worst-case wire size: %d (MTU=%d)", totalWire, MaxUDPDatagramBytes)
	}
	decoded, err := DecodeChatMessageS2C(s2c)
	if err != nil || *decoded != msg {
		t.Fatalf("DecodeChatMessageS2C mismatch: got=%+v err=%v", decoded, err)
	}

	sys := ChatMessage{
		Flags:        ChatFlagSystem,
		RoomID:       1,
		SenderUserID: 0,
		TimestampMs:  1795866515600,
		Nickname:     "",
		Text:         "AlphaWolf joined Lobby",
	}
	sysRaw, err := EncodeChatMessageS2C(sys)
	if err != nil {
		t.Fatalf("EncodeChatMessageS2C system: %v", err)
	}
	sysDec, err := DecodeChatMessageS2C(sysRaw)
	if err != nil || !sysDec.IsSystem() || sysDec.HasSystemData() || *sysDec != sys {
		t.Fatalf("DecodeChatMessageS2C system mismatch: got=%+v err=%v", sysDec, err)
	}

	// Structured system event ([CR-006]) roundtrip and MTU ceiling checks.
	structSys := ChatMessage{
		Flags:        ChatFlagSystem | ChatFlagHasSystemData,
		RoomID:       2,
		SenderUserID: 0,
		TimestampMs:  1795866515700,
		Nickname:     "",
		Text:         "AlphaWolf joined Command from Lobby",
		SystemEvent: SystemEventData{
			EventType:    SystemEventUserMovedRoom,
			Flag:         true,
			ActorNick:    "Commander",
			TargetNick:   "AlphaWolf",
			RoomName:     "",
			FromRoomName: "Lobby",
			ToRoomName:   "Command",
		},
	}
	structRaw, err := EncodeChatMessageS2C(structSys)
	if err != nil {
		t.Fatalf("EncodeChatMessageS2C structured: %v", err)
	}
	structDec, err := DecodeChatMessageS2C(structRaw)
	if err != nil || !structDec.IsSystem() || !structDec.HasSystemData() || *structDec != structSys {
		t.Fatalf("DecodeChatMessageS2C structured mismatch: got=%+v err=%v", structDec, err)
	}

	// Worst-case structured payload (512B text + 32+32+64+64+64 strings + headers) fits within 1155B payload / 1200B MTU.
	maxStructSys := ChatMessage{
		Flags:       ChatFlagSystem | ChatFlagHasSystemData,
		RoomID:      2,
		TimestampMs: 1795866515700,
		Text:        strings.Repeat("T", MaxSystemEventTextBytes),
		SystemEvent: SystemEventData{
			EventType:    SystemEventUserMovedRoom,
			Flag:         true,
			ActorNick:    strings.Repeat("A", MaxNicknameBytes),
			TargetNick:   strings.Repeat("B", MaxNicknameBytes),
			RoomName:     strings.Repeat("R", MaxRoomNameBytes),
			FromRoomName: strings.Repeat("F", MaxRoomNameBytes),
			ToRoomName:   strings.Repeat("D", MaxRoomNameBytes),
		},
	}
	maxStructRaw, err := EncodeChatMessageS2C(maxStructSys)
	if err != nil {
		t.Fatalf("EncodeChatMessageS2C max structured: %v", err)
	}
	if len(maxStructRaw) > MaxChatPayloadBytes {
		t.Fatalf("structured payload exceeded max bytes: %d > %d", len(maxStructRaw), MaxChatPayloadBytes)
	}
	if totalWire := ControlHeaderLen + 15 + len(maxStructRaw) + AEADTagLen; totalWire > MaxUDPDatagramBytes {
		t.Fatalf("structured wire size exceeded MTU: %d > %d", totalWire, MaxUDPDatagramBytes)
	}
	maxStructDec, err := DecodeChatMessageS2C(maxStructRaw)
	if err != nil || *maxStructDec != maxStructSys {
		t.Fatalf("DecodeChatMessageS2C max structured mismatch: err=%v", err)
	}

	// Reject HasSystemData without IsSystem.
	if _, err := EncodeChatMessageS2C(ChatMessage{Flags: ChatFlagHasSystemData, Text: "bad"}); err == nil {
		t.Fatal("expected error encoding HasSystemData without IsSystem")
	}
	badFlagWire := append([]byte(nil), structRaw...)
	badFlagWire[0] = ChatFlagHasSystemData
	if _, err := DecodeChatMessageS2C(badFlagWire); err == nil {
		t.Fatal("expected error decoding HasSystemData without IsSystem")
	}
	// Reject invalid EventFlag (> 1).
	badEvtFlag := append([]byte(nil), structRaw...)
	badEvtFlag[20+len(structSys.Text)+1] = 2
	if _, err := DecodeChatMessageS2C(badEvtFlag); err == nil {
		t.Fatal("expected error decoding SystemEventBlock with EventFlag > 1")
	}
	// Reject trailing bytes after SystemEventBlock.
	if _, err := DecodeChatMessageS2C(append(append([]byte(nil), structRaw...), 0x00)); err == nil {
		t.Fatal("expected error decoding SystemEventBlock with trailing bytes")
	}
	// Reject truncated SystemEventBlock.
	if _, err := DecodeChatMessageS2C(structRaw[:len(structRaw)-1]); err == nil {
		t.Fatal("expected error decoding truncated SystemEventBlock")
	}
	// Reject oversized TextLen > 512 when HasSystemData=1.
	overTextStruct := structSys
	overTextStruct.Text = strings.Repeat("Z", MaxSystemEventTextBytes+1)
	if _, err := EncodeChatMessageS2C(overTextStruct); err == nil {
		t.Fatal("expected error encoding structured system event with Text > 512 bytes")
	}

	// Malformed S2C payloads.
	if _, err := DecodeChatMessageS2C(sysRaw[:20]); err == nil {
		t.Fatal("expected error decoding short S2C payload")
	}
	badLen := append([]byte(nil), sysRaw...)
	binary.BigEndian.PutUint16(badLen[18:20], 999)
	if _, err := DecodeChatMessageS2C(badLen); err == nil {
		t.Fatal("expected error decoding S2C payload with mismatched TextLen")
	}
	badNick := bytes.Repeat([]byte{'x'}, 25)
	badNick[17] = MaxNicknameBytes + 1
	if _, err := DecodeChatMessageS2C(badNick); err == nil {
		t.Fatal("expected error decoding S2C payload with NickLen > 32")
	}
}
