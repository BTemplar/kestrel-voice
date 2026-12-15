package proto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

type ControlVector struct {
	Direction       string `json:"direction"`
	Flags           byte   `json:"flags"`
	SessionID       uint32 `json:"session_id"`
	WireSeq         uint64 `json:"wire_seq"`
	AckReliableSeq  uint32 `json:"ack_reliable_seq"`
	AckBitmap       uint32 `json:"ack_bitmap"`
	ReliableSeq     uint32 `json:"reliable_seq"`
	CmdType         byte   `json:"cmd_type"`
	CmdPayloadHex   string `json:"cmd_payload_hex"`
	AADHex          string `json:"aad_hex"`
	NonceHex        string `json:"nonce_hex"`
	PlaintextHex    string `json:"plaintext_hex"`
	PacketHex       string `json:"packet_hex"`
	MaskedPacketHex string `json:"masked_packet_hex"`
}

type vectorsFile struct {
	ProtocolVersion int    `json:"protocol_version"`
	ProtocolSemver  string `json:"protocol_semver"`
	ClientVersion   string `json:"client_version"`
	Keys            struct {
		ClientEd25519SeedHex         string `json:"client_ed25519_seed_hex"`
		ClientEd25519PubHex          string `json:"client_ed25519_pub_hex"`
		ClientEphemeralX25519PrivHex string `json:"client_ephemeral_x25519_priv_hex"`
		ClientEphemeralX25519PubHex  string `json:"client_ephemeral_x25519_pub_hex"`
		ServerStaticX25519PrivHex    string `json:"server_static_x25519_priv_hex"`
		ServerStaticX25519PubHex     string `json:"server_static_x25519_pub_hex"`
		ServerStaticX25519PubB64Url  string `json:"server_static_x25519_pub_base64url"`
		ServerEphemeralX25519PrivHex string `json:"server_ephemeral_x25519_priv_hex"`
		ServerEphemeralX25519PubHex  string `json:"server_ephemeral_x25519_pub_hex"`
		ServerCookieSecretHex        string `json:"server_cookie_secret_hex"`
		RoomKeyEpoch1Hex             string `json:"room_key_epoch1_hex"`
		RoomKeyEpoch2Hex             string `json:"room_key_epoch2_hex"`
		HeaderMaskKeyHex             string `json:"header_mask_key_hex"`
	} `json:"keys"`
	InviteAndRecovery struct {
		InviteURL          string `json:"invite_url"`
		ExpectedHost       string `json:"expected_host"`
		ExpectedPort       uint16 `json:"expected_port"`
		ExpectedPkB64Url   string `json:"expected_pk_base64url"`
		ExpectedInviteCode string `json:"expected_invite_code"`
		RecoveryKey        string `json:"recovery_key"`
	} `json:"invite_and_recovery"`
	KDF struct {
		DHEsHex         string `json:"dh_es_hex"`
		KInitHex        string `json:"k_init_hex"`
		DHEeHex         string `json:"dh_ee_hex"`
		MasterSecretHex string `json:"master_secret_hex"`
		SessionID       uint32 `json:"session_id"`
		KC2SHex         string `json:"k_c2s_hex"`
		KS2CHex         string `json:"k_s2c_hex"`
	} `json:"kdf"`
	ClientHelloInitial struct {
		Flags             byte   `json:"flags"`
		TimestampMs       uint64 `json:"timestamp_ms"`
		ClientNonceHex    string `json:"client_nonce_hex"`
		AuthMode          byte   `json:"auth_mode"`
		Nickname          string `json:"nickname"`
		AuthSecret        string `json:"auth_secret"`
		CookieHex         string `json:"cookie_hex"`
		AuthTranscriptHex string `json:"auth_transcript_hex"`
		SignatureHex      string `json:"signature_hex"`
		AADHex            string `json:"aad_hex"`
		NonceHex          string `json:"nonce_hex"`
		PlaintextHex      string `json:"plaintext_hex"`
		PacketHex         string `json:"packet_hex"`
		MaskedPacketHex   string `json:"masked_packet_hex"`
	} `json:"client_hello_initial"`
	CookieChallenge struct {
		ClientIP           string `json:"client_ip"`
		ClientPort         uint16 `json:"client_port"`
		ServerTimestampSec uint64 `json:"server_timestamp_sec"`
		CookieHex          string `json:"cookie_hex"`
		PacketHex          string `json:"packet_hex"`
		MaskedPacketHex    string `json:"masked_packet_hex"`
	} `json:"cookie_challenge"`
	ClientHelloWithCookie struct {
		Flags             byte   `json:"flags"`
		TimestampMs       uint64 `json:"timestamp_ms"`
		ClientNonceHex    string `json:"client_nonce_hex"`
		AuthMode          byte   `json:"auth_mode"`
		Nickname          string `json:"nickname"`
		AuthSecret        string `json:"auth_secret"`
		CookieHex         string `json:"cookie_hex"`
		AuthTranscriptHex string `json:"auth_transcript_hex"`
		SignatureHex      string `json:"signature_hex"`
		AADHex            string `json:"aad_hex"`
		NonceHex          string `json:"nonce_hex"`
		PlaintextHex      string `json:"plaintext_hex"`
		PacketHex         string `json:"packet_hex"`
		MaskedPacketHex   string `json:"masked_packet_hex"`
	} `json:"client_hello_with_cookie"`
	ServerHello struct {
		Flags           byte   `json:"flags"`
		SessionID       uint32 `json:"session_id"`
		StatusCode      uint16 `json:"status_code"`
		SelfUserID      uint32 `json:"self_user_id"`
		SelfPermissions uint64 `json:"self_permissions"`
		AssignedRoomID  uint32 `json:"assigned_room_id"`
		KeyEpoch        uint32 `json:"key_epoch"`
		RoomKeyHex      string `json:"room_key_hex"`
		ServerTimeMs    uint64 `json:"server_time_ms"`
		AADHex          string `json:"aad_hex"`
		NonceHex        string `json:"nonce_hex"`
		PlaintextHex    string `json:"plaintext_hex"`
		PacketHex       string `json:"packet_hex"`
		MaskedPacketHex string `json:"masked_packet_hex"`
	} `json:"server_hello"`
	ControlC2S                      ControlVector `json:"control_c2s"`
	ControlS2C                      ControlVector `json:"control_s2c"`
	ControlRoomCreateC2S            ControlVector `json:"control_room_create_c2s"`
	ControlRoomDeleteC2S            ControlVector `json:"control_room_delete_c2s"`
	ControlRoomDeleteS2C            ControlVector `json:"control_room_delete_s2c"`
	ControlModPrioritySpeakerC2S    ControlVector `json:"control_mod_priority_speaker_c2s"`
	ControlUserStatePriorityS2C     ControlVector `json:"control_user_state_priority_s2c"`
	ControlUserNicknameC2S          ControlVector `json:"control_user_nickname_c2s"`
	ControlErrorNicknameTakenS2C    ControlVector `json:"control_error_nickname_taken_s2c"`
	ControlChatMessageC2S           ControlVector `json:"control_chat_message_c2s"`
	ControlChatMessageS2C           ControlVector `json:"control_chat_message_s2c"`
	ControlChatSystemEventS2C       ControlVector `json:"control_chat_system_event_s2c"`
	ControlChatSystemStructuredS2C  ControlVector `json:"control_chat_system_structured_s2c"`
	RoamPing                        struct {
		Type            byte   `json:"type"`
		SessionID       uint32 `json:"session_id"`
		WireSeq         uint64 `json:"wire_seq"`
		ClientSendTimeU uint64 `json:"client_send_time_us"`
		ChallengeToken  uint64 `json:"challenge_token"`
		AADHex          string `json:"aad_hex"`
		NonceHex        string `json:"nonce_hex"`
		PlaintextHex    string `json:"plaintext_hex"`
		PacketHex       string `json:"packet_hex"`
		MaskedPacketHex string `json:"masked_packet_hex"`
	} `json:"roam_ping"`
	RoamPong struct {
		Type            byte   `json:"type"`
		SessionID       uint32 `json:"session_id"`
		WireSeq         uint64 `json:"wire_seq"`
		ClientSendTimeU uint64 `json:"client_send_time_us"`
		ChallengeToken  uint64 `json:"challenge_token"`
		AADHex          string `json:"aad_hex"`
		NonceHex        string `json:"nonce_hex"`
		PlaintextHex    string `json:"plaintext_hex"`
		PacketHex       string `json:"packet_hex"`
		MaskedPacketHex string `json:"masked_packet_hex"`
	} `json:"roam_pong"`
	VoiceSingle struct {
		Flags               byte   `json:"flags"`
		RadioPreset         byte   `json:"radio_preset"`
		DTX                 bool   `json:"dtx"`
		Piggyback           bool   `json:"piggyback"`
		Whisper             bool   `json:"whisper"`
		SessionID           uint32 `json:"session_id"`
		SenderUserID        uint32 `json:"sender_user_id"`
		RoomID              uint32 `json:"room_id"`
		KeyEpoch            uint32 `json:"key_epoch"`
		VoiceSeq            uint32 `json:"voice_seq"`
		CurrentOpusFrameHex string `json:"current_opus_frame_hex"`
		PrevOpusFrameHex    string `json:"prev_opus_frame_hex"`
		AADHex              string `json:"aad_hex"`
		NonceHex            string `json:"nonce_hex"`
		PlaintextHex        string `json:"plaintext_hex"`
		PacketHex           string `json:"packet_hex"`
		MaskedPacketHex     string `json:"masked_packet_hex"`
	} `json:"voice_single"`
	VoicePiggybackDTX struct {
		Flags               byte   `json:"flags"`
		RadioPreset         byte   `json:"radio_preset"`
		DTX                 bool   `json:"dtx"`
		Piggyback           bool   `json:"piggyback"`
		Whisper             bool   `json:"whisper"`
		SessionID           uint32 `json:"session_id"`
		SenderUserID        uint32 `json:"sender_user_id"`
		RoomID              uint32 `json:"room_id"`
		KeyEpoch            uint32 `json:"key_epoch"`
		VoiceSeq            uint32 `json:"voice_seq"`
		CurrentOpusFrameHex string `json:"current_opus_frame_hex"`
		PrevOpusFrameHex    string `json:"prev_opus_frame_hex"`
		AADHex              string `json:"aad_hex"`
		NonceHex            string `json:"nonce_hex"`
		PlaintextHex        string `json:"plaintext_hex"`
		PacketHex           string `json:"packet_hex"`
		MaskedPacketHex     string `json:"masked_packet_hex"`
	} `json:"voice_piggyback_dtx"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func mustHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b := mustHex(t, s)
	if len(b) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func verifyControlVector(t *testing.T, name string, key, kMask [32]byte, dir byte, cv ControlVector) *ControlFrame {
	t.Helper()
	pkt, err := EncodeControl(key, dir, ControlFrame{
		Flags:          cv.Flags,
		SessionID:      cv.SessionID,
		WireSeq:        cv.WireSeq,
		AckReliableSeq: cv.AckReliableSeq,
		AckBitmap:      cv.AckBitmap,
		ReliableSeq:    cv.ReliableSeq,
		CmdType:        cv.CmdType,
		CmdPayload:     mustHex(t, cv.CmdPayloadHex),
	})
	if err != nil {
		t.Fatalf("EncodeControl %s: %v", name, err)
	}
	if hex.EncodeToString(pkt) != cv.PacketHex {
		t.Fatalf("%s packet mismatch:\ngot  %x\nwant %s", name, pkt, cv.PacketHex)
	}
	masked := append([]byte(nil), pkt...)
	ApplyHeaderMask(kMask, masked)
	if hex.EncodeToString(masked) != cv.MaskedPacketHex {
		t.Fatalf("%s masked mismatch:\ngot  %x\nwant %s", name, masked, cv.MaskedPacketHex)
	}
	aead, err := NewAEAD(key)
	if err != nil {
		t.Fatalf("NewAEAD %s: %v", name, err)
	}
	decoded, err := DecodeControlWithAEAD(aead, dir, pkt)
	if err != nil {
		t.Fatalf("DecodeControl %s: %v", name, err)
	}
	if decoded.CmdType != cv.CmdType || decoded.AckBitmap != cv.AckBitmap || decoded.ReliableSeq != cv.ReliableSeq ||
		hex.EncodeToString(decoded.CmdPayload) != cv.CmdPayloadHex {
		t.Fatalf("DecodeControl %s fields mismatch: %+v", name, decoded)
	}
	return decoded
}

func TestProtocolVectorsByteForByte(t *testing.T) {
	vecPath := filepath.Join("..", "..", "..", "tests", "vectors.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read %s: %v", vecPath, err)
	}
	var v vectorsFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal vectors.json: %v", err)
	}
	if v.ClientVersion != ClientVersion || v.ProtocolSemver != ProtocolVersionStr {
		t.Fatalf("version mismatch: got client=%q protocol_semver=%q, want client=%q protocol_semver=%q", v.ClientVersion, v.ProtocolSemver, ClientVersion, ProtocolVersionStr)
	}

	// 1. Keys
	cSeed := mustHex32(t, v.Keys.ClientEd25519SeedHex)
	cSignPriv := ed25519.NewKeyFromSeed(cSeed[:])
	cSignPubSlice := cSignPriv.Public().(ed25519.PublicKey)
	var cSignPub [32]byte
	copy(cSignPub[:], cSignPubSlice)
	if hex.EncodeToString(cSignPub[:]) != v.Keys.ClientEd25519PubHex {
		t.Fatalf("client ed25519 pub mismatch")
	}

	ecPriv := mustHex32(t, v.Keys.ClientEphemeralX25519PrivHex)
	ecPub, err := X25519PublicFromPrivate(ecPriv)
	if err != nil || hex.EncodeToString(ecPub[:]) != v.Keys.ClientEphemeralX25519PubHex {
		t.Fatalf("client ephemeral x25519 pub mismatch: %v", err)
	}

	sPriv := mustHex32(t, v.Keys.ServerStaticX25519PrivHex)
	sPub, err := X25519PublicFromPrivate(sPriv)
	if err != nil || hex.EncodeToString(sPub[:]) != v.Keys.ServerStaticX25519PubHex {
		t.Fatalf("server static x25519 pub mismatch: %v", err)
	}

	esPriv := mustHex32(t, v.Keys.ServerEphemeralX25519PrivHex)
	esPub, err := X25519PublicFromPrivate(esPriv)
	if err != nil || hex.EncodeToString(esPub[:]) != v.Keys.ServerEphemeralX25519PubHex {
		t.Fatalf("server ephemeral x25519 pub mismatch: %v", err)
	}

	cookieSecret := mustHex32(t, v.Keys.ServerCookieSecretHex)
	roomKey1 := mustHex32(t, v.Keys.RoomKeyEpoch1Hex)
	roomKey2 := mustHex32(t, v.Keys.RoomKeyEpoch2Hex)

	kMask := DeriveHeaderMaskKey(sPub)
	if hex.EncodeToString(kMask[:]) != v.Keys.HeaderMaskKeyHex {
		t.Fatalf("header mask key mismatch: got %x, want %s", kMask, v.Keys.HeaderMaskKeyHex)
	}

	// 2. Invite & Recovery
	parsedInv, err := ParseInviteURL(v.InviteAndRecovery.InviteURL)
	if err != nil {
		t.Fatalf("ParseInviteURL: %v", err)
	}
	if parsedInv.Host != v.InviteAndRecovery.ExpectedHost ||
		parsedInv.Port != v.InviteAndRecovery.ExpectedPort ||
		parsedInv.ServerPubKeyB64 != v.InviteAndRecovery.ExpectedPkB64Url ||
		parsedInv.InviteCode != v.InviteAndRecovery.ExpectedInviteCode ||
		parsedInv.ServerPubKey != sPub {
		t.Fatalf("parsed invite mismatch: %+v", parsedInv)
	}
	formattedURL := FormatInviteURL(v.InviteAndRecovery.ExpectedHost, v.InviteAndRecovery.ExpectedPort, sPub, v.InviteAndRecovery.ExpectedInviteCode)
	if formattedURL != v.InviteAndRecovery.InviteURL {
		t.Fatalf("FormatInviteURL: got %q want %q", formattedURL, v.InviteAndRecovery.InviteURL)
	}
	rk := EncodeRecoveryKey(cSeed)
	if rk != v.InviteAndRecovery.RecoveryKey {
		t.Fatalf("EncodeRecoveryKey: got %q want %q", rk, v.InviteAndRecovery.RecoveryKey)
	}
	decodedSeed, err := DecodeRecoveryKey(rk)
	if err != nil || decodedSeed != cSeed {
		t.Fatalf("DecodeRecoveryKey mismatch: err=%v", err)
	}

	// 3. KDF
	dhES, err := X25519(sPriv, ecPub)
	if err != nil || hex.EncodeToString(dhES[:]) != v.KDF.DHEsHex {
		t.Fatalf("dh_es mismatch: %v", err)
	}
	kInit := DeriveKInit(dhES, ecPub, sPub)
	if hex.EncodeToString(kInit[:]) != v.KDF.KInitHex {
		t.Fatalf("k_init mismatch")
	}
	dhEE, err := X25519(esPriv, ecPub)
	if err != nil || hex.EncodeToString(dhEE[:]) != v.KDF.DHEeHex {
		t.Fatalf("dh_ee mismatch: %v", err)
	}
	masterSecret, kC2S, kS2C := DeriveSessionKeys(dhEE, dhES, ecPub, esPub, sPub, cSignPub, v.KDF.SessionID)
	if hex.EncodeToString(masterSecret[:]) != v.KDF.MasterSecretHex ||
		hex.EncodeToString(kC2S[:]) != v.KDF.KC2SHex ||
		hex.EncodeToString(kS2C[:]) != v.KDF.KS2CHex {
		t.Fatalf("session keys mismatch")
	}

	// 4. ClientHello Initial
	var cNonce [16]byte
	copy(cNonce[:], mustHex(t, v.ClientHelloInitial.ClientNonceHex))
	zeroCookie := mustHex32(t, v.ClientHelloInitial.CookieHex)
	chPkt, _, _, err := EncodeClientHello(
		v.ClientHelloInitial.Flags, zeroCookie, ecPriv, ecPub, sPub, cSeed,
		v.ClientHelloInitial.TimestampMs, cNonce,
		v.ClientHelloInitial.AuthMode, v.ClientHelloInitial.Nickname, v.ClientHelloInitial.AuthSecret,
	)
	if err != nil {
		t.Fatalf("EncodeClientHello initial: %v", err)
	}
	if hex.EncodeToString(chPkt) != v.ClientHelloInitial.PacketHex {
		t.Fatalf("client_hello_initial packet mismatch:\ngot  %x\nwant %s", chPkt, v.ClientHelloInitial.PacketHex)
	}
	masked := append([]byte(nil), chPkt...)
	ApplyHeaderMask(kMask, masked)
	if hex.EncodeToString(masked) != v.ClientHelloInitial.MaskedPacketHex {
		t.Fatalf("client_hello_initial masked mismatch")
	}
	ApplyHeaderMask(kMask, masked)
	if !bytes.Equal(masked, chPkt) {
		t.Fatalf("header unmask did not restore original bytes")
	}
	decodedCH, err := DecodeClientHello(chPkt, sPriv, sPub)
	if err != nil {
		t.Fatalf("DecodeClientHello initial: %v", err)
	}
	if decodedCH.Nickname != v.ClientHelloInitial.Nickname || decodedCH.AuthSecret != v.ClientHelloInitial.AuthSecret {
		t.Fatalf("decoded ClientHello mismatch: %+v", decodedCH)
	}

	// 5. CookieChallenge
	clientAddr := netip.MustParseAddr(v.CookieChallenge.ClientIP)
	cookie := ComputeCookie(cookieSecret, clientAddr, v.CookieChallenge.ClientPort, v.CookieChallenge.ServerTimestampSec, ecPub)
	if hex.EncodeToString(cookie[:]) != v.CookieChallenge.CookieHex {
		t.Fatalf("cookie mismatch: got %x want %s", cookie, v.CookieChallenge.CookieHex)
	}
	if !VerifyCookie(cookieSecret, cookie, clientAddr, v.CookieChallenge.ClientPort, v.CookieChallenge.ServerTimestampSec+10, ecPub) {
		t.Fatalf("VerifyCookie failed within TTL")
	}
	if VerifyCookie(cookieSecret, cookie, clientAddr, v.CookieChallenge.ClientPort, v.CookieChallenge.ServerTimestampSec+31, ecPub) {
		t.Fatalf("VerifyCookie accepted expired cookie")
	}
	// Also test IPv4-mapped IPv6 unmapping!
	v4Mapped := netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, clientAddr.As4()[0], clientAddr.As4()[1], clientAddr.As4()[2], clientAddr.As4()[3]})
	if !VerifyCookie(cookieSecret, cookie, v4Mapped, v.CookieChallenge.ClientPort, v.CookieChallenge.ServerTimestampSec, ecPub) {
		t.Fatalf("VerifyCookie failed for IPv4-mapped IPv6")
	}
	cookiePkt := EncodeCookieChallenge(ecPub, cookie)
	if hex.EncodeToString(cookiePkt) != v.CookieChallenge.PacketHex {
		t.Fatalf("cookie_challenge packet mismatch")
	}
	cookieMasked := append([]byte(nil), cookiePkt...)
	ApplyHeaderMask(kMask, cookieMasked)
	if hex.EncodeToString(cookieMasked) != v.CookieChallenge.MaskedPacketHex {
		t.Fatalf("cookie_challenge masked mismatch")
	}

	// 6. ClientHello With Cookie
	chCookiePkt, _, _, err := EncodeClientHello(
		v.ClientHelloWithCookie.Flags, cookie, ecPriv, ecPub, sPub, cSeed,
		v.ClientHelloWithCookie.TimestampMs, cNonce,
		v.ClientHelloWithCookie.AuthMode, v.ClientHelloWithCookie.Nickname, v.ClientHelloWithCookie.AuthSecret,
	)
	if err != nil {
		t.Fatalf("EncodeClientHello with cookie: %v", err)
	}
	if hex.EncodeToString(chCookiePkt) != v.ClientHelloWithCookie.PacketHex {
		t.Fatalf("client_hello_with_cookie packet mismatch")
	}
	chCookieMasked := append([]byte(nil), chCookiePkt...)
	ApplyHeaderMask(kMask, chCookieMasked)
	if hex.EncodeToString(chCookieMasked) != v.ClientHelloWithCookie.MaskedPacketHex {
		t.Fatalf("client_hello_with_cookie masked mismatch")
	}
	if _, err := DecodeClientHello(chCookiePkt, sPriv, sPub); err != nil {
		t.Fatalf("DecodeClientHello with cookie: %v", err)
	}

	// 7. ServerHello
	shPkt, err := EncodeServerHello(
		v.ServerHello.Flags&FlagServerHelloAccepted != 0,
		v.ServerHello.SessionID,
		esPub,
		ecPub,
		kS2C,
		ServerHelloInner{
			StatusCode:      v.ServerHello.StatusCode,
			SelfUserID:      v.ServerHello.SelfUserID,
			SelfPermissions: v.ServerHello.SelfPermissions,
			AssignedRoomID:  v.ServerHello.AssignedRoomID,
			KeyEpoch:        v.ServerHello.KeyEpoch,
			RoomKey:         roomKey1,
			ServerTimeMs:    v.ServerHello.ServerTimeMs,
		},
	)
	if err != nil {
		t.Fatalf("EncodeServerHello: %v", err)
	}
	if hex.EncodeToString(shPkt) != v.ServerHello.PacketHex {
		t.Fatalf("server_hello packet mismatch:\ngot  %x\nwant %s", shPkt, v.ServerHello.PacketHex)
	}
	shMasked := append([]byte(nil), shPkt...)
	ApplyHeaderMask(kMask, shMasked)
	if hex.EncodeToString(shMasked) != v.ServerHello.MaskedPacketHex {
		t.Fatalf("server_hello masked mismatch")
	}
	accepted, sid, gotESPub, shInner, gotKC2S, gotKS2C, err := DecodeServerHello(shPkt, ecPriv, sPub, cSignPub)
	if err != nil || !accepted || sid != v.ServerHello.SessionID || gotESPub != esPub ||
		gotKC2S != kC2S || gotKS2C != kS2C || shInner.SelfUserID != v.ServerHello.SelfUserID {
		t.Fatalf("DecodeServerHello mismatch: err=%v", err)
	}

	// 8. Control C2S, S2C, CR-002..CR-006 vectors
	verifyControlVector(t, "control_c2s", kC2S, kMask, DirC2S, v.ControlC2S)
	verifyControlVector(t, "control_s2c", kS2C, kMask, DirS2C, v.ControlS2C)

	createFrame := verifyControlVector(t, "control_room_create_c2s", kC2S, kMask, DirC2S, v.ControlRoomCreateC2S)
	if createFrame.CmdType != CmdRoomCreate {
		t.Fatalf("expected CmdRoomCreate, got 0x%02x", createFrame.CmdType)
	}
	createReq, err := DecodeRoomCreateC2S(createFrame.CmdPayload)
	if err != nil || createReq.ParentID != 1 || createReq.MaxUsers != 10 || !createReq.IsPermanent || createReq.Name != "Command" {
		t.Fatalf("DecodeRoomCreateC2S mismatch: req=%+v err=%v", createReq, err)
	}
	reencodedCreate, err := EncodeRoomCreateC2S(*createReq)
	if err != nil || hex.EncodeToString(reencodedCreate) != v.ControlRoomCreateC2S.CmdPayloadHex {
		t.Fatalf("EncodeRoomCreateC2S mismatch: got %x want %s err=%v", reencodedCreate, v.ControlRoomCreateC2S.CmdPayloadHex, err)
	}

	delC2SFrame := verifyControlVector(t, "control_room_delete_c2s", kC2S, kMask, DirC2S, v.ControlRoomDeleteC2S)
	if delC2SFrame.CmdType != CmdRoomDelete {
		t.Fatalf("expected CmdRoomDelete, got 0x%02x", delC2SFrame.CmdType)
	}
	delRoomID, err := DecodeRoomDelete(delC2SFrame.CmdPayload)
	if err != nil || delRoomID != 2 || hex.EncodeToString(EncodeRoomDelete(delRoomID)) != v.ControlRoomDeleteC2S.CmdPayloadHex {
		t.Fatalf("DecodeRoomDelete C2S mismatch: roomID=%d err=%v", delRoomID, err)
	}

	delS2CFrame := verifyControlVector(t, "control_room_delete_s2c", kS2C, kMask, DirS2C, v.ControlRoomDeleteS2C)
	if delS2CFrame.CmdType != CmdRoomDelete {
		t.Fatalf("expected CmdRoomDelete, got 0x%02x", delS2CFrame.CmdType)
	}
	delS2CRoomID, err := DecodeRoomDelete(delS2CFrame.CmdPayload)
	if err != nil || delS2CRoomID != 2 || hex.EncodeToString(EncodeRoomDelete(delS2CRoomID)) != v.ControlRoomDeleteS2C.CmdPayloadHex {
		t.Fatalf("DecodeRoomDelete S2C mismatch: roomID=%d err=%v", delS2CRoomID, err)
	}

	// [CR-003] vectors
	modPrioFrame := verifyControlVector(t, "control_mod_priority_speaker_c2s", kC2S, kMask, DirC2S, v.ControlModPrioritySpeakerC2S)
	if modPrioFrame.CmdType != CmdModAction {
		t.Fatalf("expected CmdModAction, got 0x%02x", modPrioFrame.CmdType)
	}
	reencodedModPrio, err := EncodeModActionC2S(ModActionPrioritySpeakerOn, 1002, 0, "")
	if err != nil || hex.EncodeToString(reencodedModPrio) != v.ControlModPrioritySpeakerC2S.CmdPayloadHex {
		t.Fatalf("EncodeModActionC2S mismatch: got %x want %s err=%v", reencodedModPrio, v.ControlModPrioritySpeakerC2S.CmdPayloadHex, err)
	}

	userPrioFrame := verifyControlVector(t, "control_user_state_priority_s2c", kS2C, kMask, DirS2C, v.ControlUserStatePriorityS2C)
	if userPrioFrame.CmdType != CmdUserState {
		t.Fatalf("expected CmdUserState, got 0x%02x", userPrioFrame.CmdType)
	}
	evKind, uRec, err := DecodeUserStateEventS2C(userPrioFrame.CmdPayload)
	if err != nil || evKind != UserEventUpdated || uRec.UserID != 1002 || uRec.RoomID != 1 ||
		uRec.RolePriority != 10 || uRec.Permissions != 0x03 || uRec.StateFlags != StateFlagPrioritySpeaker ||
		uRec.Nickname != "AlphaWolf" || uRec.RoleName != "Member" {
		t.Fatalf("DecodeUserStateEventS2C priority mismatch: ev=%d rec=%+v err=%v", evKind, uRec, err)
	}
	reencodedUserPrio := EncodeUserStateEvent(UserEventUpdated, UserRecord{
		UserID:       1002,
		RoomID:       1,
		RolePriority: 10,
		Permissions:  0x03,
		StateFlags:   BuildStateFlagsEx(false, false, false, true, 0),
		Nickname:     "AlphaWolf",
		RoleName:     "Member",
	})
	if hex.EncodeToString(reencodedUserPrio) != v.ControlUserStatePriorityS2C.CmdPayloadHex {
		t.Fatalf("EncodeUserStateEvent priority mismatch: got %x want %s", reencodedUserPrio, v.ControlUserStatePriorityS2C.CmdPayloadHex)
	}

	userNickFrame := verifyControlVector(t, "control_user_nickname_c2s", kC2S, kMask, DirC2S, v.ControlUserNicknameC2S)
	if userNickFrame.CmdType != CmdUserState {
		t.Fatalf("expected CmdUserState, got 0x%02x", userNickFrame.CmdType)
	}
	reencodedUserNick, err := EncodeUserStateC2S(UpdateMaskNickname, 0, "BravoFox")
	if err != nil || hex.EncodeToString(reencodedUserNick) != v.ControlUserNicknameC2S.CmdPayloadHex {
		t.Fatalf("EncodeUserStateC2S nickname mismatch: got %x want %s err=%v", reencodedUserNick, v.ControlUserNicknameC2S.CmdPayloadHex, err)
	}

	errNickFrame := verifyControlVector(t, "control_error_nickname_taken_s2c", kS2C, kMask, DirS2C, v.ControlErrorNicknameTakenS2C)
	if errNickFrame.CmdType != CmdError {
		t.Fatalf("expected CmdError, got 0x%02x", errNickFrame.CmdType)
	}
	reencodedErrNick := EncodeCmdError(ErrNicknameTaken, "nickname already claimed")
	if hex.EncodeToString(reencodedErrNick) != v.ControlErrorNicknameTakenS2C.CmdPayloadHex {
		t.Fatalf("EncodeCmdError nickname taken mismatch: got %x want %s", reencodedErrNick, v.ControlErrorNicknameTakenS2C.CmdPayloadHex)
	}

	// [CR-005] & [CR-006] Chat vectors
	chatC2SFrame := verifyControlVector(t, "control_chat_message_c2s", kC2S, kMask, DirC2S, v.ControlChatMessageC2S)
	if chatC2SFrame.CmdType != CmdChatMessage {
		t.Fatalf("expected CmdChatMessage, got 0x%02x", chatC2SFrame.CmdType)
	}
	chatText, err := DecodeChatMessageC2S(chatC2SFrame.CmdPayload)
	if err != nil || chatText != "Привет, Alpha squad!" {
		t.Fatalf("DecodeChatMessageC2S mismatch: text=%q err=%v", chatText, err)
	}
	if err := ValidateChatMessageText(chatText); err != nil {
		t.Fatalf("ValidateChatMessageText failed on vector text: %v", err)
	}
	reencodedChatC2S, err := EncodeChatMessageC2S(chatText)
	if err != nil || hex.EncodeToString(reencodedChatC2S) != v.ControlChatMessageC2S.CmdPayloadHex {
		t.Fatalf("EncodeChatMessageC2S mismatch: got %x want %s err=%v", reencodedChatC2S, v.ControlChatMessageC2S.CmdPayloadHex, err)
	}

	chatS2CFrame := verifyControlVector(t, "control_chat_message_s2c", kS2C, kMask, DirS2C, v.ControlChatMessageS2C)
	if chatS2CFrame.CmdType != CmdChatMessage {
		t.Fatalf("expected CmdChatMessage, got 0x%02x", chatS2CFrame.CmdType)
	}
	chatMsg, err := DecodeChatMessageS2C(chatS2CFrame.CmdPayload)
	if err != nil || chatMsg.IsSystem() || chatMsg.HasSystemData() || chatMsg.Flags != 0 || chatMsg.RoomID != 1 ||
		chatMsg.SenderUserID != 1001 || chatMsg.TimestampMs != 1795866515500 ||
		chatMsg.Nickname != "AlphaWolf" || chatMsg.Text != "Привет, Alpha squad!" {
		t.Fatalf("DecodeChatMessageS2C mismatch: msg=%+v err=%v", chatMsg, err)
	}
	reencodedChatS2C, err := EncodeChatMessageS2C(*chatMsg)
	if err != nil || hex.EncodeToString(reencodedChatS2C) != v.ControlChatMessageS2C.CmdPayloadHex {
		t.Fatalf("EncodeChatMessageS2C mismatch: got %x want %s err=%v", reencodedChatS2C, v.ControlChatMessageS2C.CmdPayloadHex, err)
	}

	chatSysFrame := verifyControlVector(t, "control_chat_system_event_s2c", kS2C, kMask, DirS2C, v.ControlChatSystemEventS2C)
	if chatSysFrame.CmdType != CmdChatMessage {
		t.Fatalf("expected CmdChatMessage, got 0x%02x", chatSysFrame.CmdType)
	}
	sysMsg, err := DecodeChatMessageS2C(chatSysFrame.CmdPayload)
	if err != nil || !sysMsg.IsSystem() || sysMsg.HasSystemData() || sysMsg.Flags != ChatFlagSystem || sysMsg.RoomID != 1 ||
		sysMsg.SenderUserID != 0 || sysMsg.TimestampMs != 1795866515600 ||
		sysMsg.Nickname != "" || sysMsg.Text != "AlphaWolf joined Lobby" ||
		sysMsg.SystemEvent.EventType != SystemEventNone {
		t.Fatalf("DecodeChatMessageS2C system event mismatch: msg=%+v err=%v", sysMsg, err)
	}
	reencodedSysS2C, err := EncodeChatMessageS2C(*sysMsg)
	if err != nil || hex.EncodeToString(reencodedSysS2C) != v.ControlChatSystemEventS2C.CmdPayloadHex {
		t.Fatalf("EncodeChatMessageS2C system event mismatch: got %x want %s err=%v", reencodedSysS2C, v.ControlChatSystemEventS2C.CmdPayloadHex, err)
	}

	chatSysStructFrame := verifyControlVector(t, "control_chat_system_structured_s2c", kS2C, kMask, DirS2C, v.ControlChatSystemStructuredS2C)
	if chatSysStructFrame.CmdType != CmdChatMessage {
		t.Fatalf("expected CmdChatMessage, got 0x%02x", chatSysStructFrame.CmdType)
	}
	sysStructMsg, err := DecodeChatMessageS2C(chatSysStructFrame.CmdPayload)
	if err != nil || !sysStructMsg.IsSystem() || !sysStructMsg.HasSystemData() ||
		sysStructMsg.Flags != (ChatFlagSystem|ChatFlagHasSystemData) || sysStructMsg.RoomID != 2 ||
		sysStructMsg.SenderUserID != 0 || sysStructMsg.TimestampMs != 1795866515700 ||
		sysStructMsg.Nickname != "" || sysStructMsg.Text != "AlphaWolf joined Command from Lobby" ||
		sysStructMsg.SystemEvent.EventType != SystemEventUserMovedRoom || !sysStructMsg.SystemEvent.Flag ||
		sysStructMsg.SystemEvent.ActorNick != "Commander" || sysStructMsg.SystemEvent.TargetNick != "AlphaWolf" ||
		sysStructMsg.SystemEvent.RoomName != "" || sysStructMsg.SystemEvent.FromRoomName != "Lobby" ||
		sysStructMsg.SystemEvent.ToRoomName != "Command" {
		t.Fatalf("DecodeChatMessageS2C structured system event mismatch: msg=%+v err=%v", sysStructMsg, err)
	}
	reencodedSysStructS2C, err := EncodeChatMessageS2C(*sysStructMsg)
	if err != nil || hex.EncodeToString(reencodedSysStructS2C) != v.ControlChatSystemStructuredS2C.CmdPayloadHex {
		t.Fatalf("EncodeChatMessageS2C structured system event mismatch: got %x want %s err=%v", reencodedSysStructS2C, v.ControlChatSystemStructuredS2C.CmdPayloadHex, err)
	}

	aeadC2S, _ := NewAEAD(kC2S)
	aeadS2C, _ := NewAEAD(kS2C)

	// 9. RoamPing & RoamPong
	roamPingPkt := EncodeRoam(aeadC2S, PktRoamPing, DirC2S, v.RoamPing.SessionID, v.RoamPing.WireSeq, v.RoamPing.ClientSendTimeU, v.RoamPing.ChallengeToken)
	if hex.EncodeToString(roamPingPkt) != v.RoamPing.PacketHex {
		t.Fatalf("roam_ping packet mismatch")
	}
	roamPingMasked := append([]byte(nil), roamPingPkt...)
	ApplyHeaderMask(kMask, roamPingMasked)
	if hex.EncodeToString(roamPingMasked) != v.RoamPing.MaskedPacketHex {
		t.Fatalf("roam_ping masked mismatch")
	}
	rSID, rWSeq, rTime, rTok, err := DecodeRoam(aeadC2S, PktRoamPing, DirC2S, roamPingPkt)
	if err != nil || rSID != v.RoamPing.SessionID || rWSeq != v.RoamPing.WireSeq || rTime != v.RoamPing.ClientSendTimeU || rTok != v.RoamPing.ChallengeToken {
		t.Fatalf("DecodeRoam ping mismatch: %v", err)
	}

	roamPongPkt := EncodeRoam(aeadS2C, PktRoamPong, DirS2C, v.RoamPong.SessionID, v.RoamPong.WireSeq, v.RoamPong.ClientSendTimeU, v.RoamPong.ChallengeToken)
	if hex.EncodeToString(roamPongPkt) != v.RoamPong.PacketHex {
		t.Fatalf("roam_pong packet mismatch")
	}
	roamPongMasked := append([]byte(nil), roamPongPkt...)
	ApplyHeaderMask(kMask, roamPongMasked)
	if hex.EncodeToString(roamPongMasked) != v.RoamPong.MaskedPacketHex {
		t.Fatalf("roam_pong masked mismatch")
	}

	// 10. VoiceSingle & VoicePiggybackDTX
	v1Pkt, err := EncodeVoice(
		v.VoiceSingle.RadioPreset, v.VoiceSingle.DTX, v.VoiceSingle.Piggyback, v.VoiceSingle.Whisper,
		v.VoiceSingle.SessionID, v.VoiceSingle.SenderUserID, v.VoiceSingle.RoomID, v.VoiceSingle.KeyEpoch, v.VoiceSingle.VoiceSeq,
		roomKey1, mustHex(t, v.VoiceSingle.CurrentOpusFrameHex), nil,
	)
	if err != nil {
		t.Fatalf("EncodeVoice single: %v", err)
	}
	if hex.EncodeToString(v1Pkt) != v.VoiceSingle.PacketHex {
		t.Fatalf("voice_single packet mismatch")
	}
	v1Masked := append([]byte(nil), v1Pkt...)
	ApplyHeaderMask(kMask, v1Masked)
	if hex.EncodeToString(v1Masked) != v.VoiceSingle.MaskedPacketHex {
		t.Fatalf("voice_single masked mismatch")
	}

	v2Pkt, err := EncodeVoice(
		v.VoicePiggybackDTX.RadioPreset, v.VoicePiggybackDTX.DTX, v.VoicePiggybackDTX.Piggyback, v.VoicePiggybackDTX.Whisper,
		v.VoicePiggybackDTX.SessionID, v.VoicePiggybackDTX.SenderUserID, v.VoicePiggybackDTX.RoomID, v.VoicePiggybackDTX.KeyEpoch, v.VoicePiggybackDTX.VoiceSeq,
		roomKey2, mustHex(t, v.VoicePiggybackDTX.CurrentOpusFrameHex), mustHex(t, v.VoicePiggybackDTX.PrevOpusFrameHex),
	)
	if err != nil {
		t.Fatalf("EncodeVoice piggyback: %v", err)
	}
	if hex.EncodeToString(v2Pkt) != v.VoicePiggybackDTX.PacketHex {
		t.Fatalf("voice_piggyback_dtx packet mismatch")
	}
	v2Masked := append([]byte(nil), v2Pkt...)
	ApplyHeaderMask(kMask, v2Masked)
	if hex.EncodeToString(v2Masked) != v.VoicePiggybackDTX.MaskedPacketHex {
		t.Fatalf("voice_piggyback_dtx masked mismatch")
	}
}
