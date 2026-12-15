package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// Kestrel Voice Protocol (KVP) deterministic test vector generator.
// Domain labels ("KVP-*-v1") and invite URL scheme ("kvp://") follow docs/protocol.md [CR-004], [CR-005], [CR-006].

const (
	pktClientHello     byte = 0x01
	pktCookieChallenge byte = 0x03
	pktServerHello     byte = 0x04
	pktControl         byte = 0x10
	pktRoamPing        byte = 0x11
	pktRoamPong        byte = 0x12
	pktVoice           byte = 0x20

	cmdRoomJoin    byte = 0x03
	cmdRoomCreate  byte = 0x04
	cmdRoomRekey   byte = 0x05
	cmdUserState   byte = 0x06
	cmdModAction   byte = 0x08
	cmdError       byte = 0x0A
	cmdRoomDelete  byte = 0x0C
	cmdChatMessage byte = 0x0D

	chatFlagSystem        byte = 0x01
	chatFlagHasSystemData byte = 0x02

	sysEvtUserMovedRoom byte = 3
)

type KeysVector struct {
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
}

type InviteAndRecoveryVector struct {
	InviteURL          string `json:"invite_url"`
	ExpectedHost       string `json:"expected_host"`
	ExpectedPort       uint16 `json:"expected_port"`
	ExpectedPkB64Url   string `json:"expected_pk_base64url"`
	ExpectedInviteCode string `json:"expected_invite_code"`
	RecoveryKey        string `json:"recovery_key"`
}

type KDFVector struct {
	DHEsHex         string `json:"dh_es_hex"`
	KInitHex        string `json:"k_init_hex"`
	DHEeHex         string `json:"dh_ee_hex"`
	MasterSecretHex string `json:"master_secret_hex"`
	SessionID       uint32 `json:"session_id"`
	KC2SHex         string `json:"k_c2s_hex"`
	KS2CHex         string `json:"k_s2c_hex"`
}

type ClientHelloVector struct {
	Flags             uint8  `json:"flags"`
	TimestampMs       uint64 `json:"timestamp_ms"`
	ClientNonceHex    string `json:"client_nonce_hex"`
	AuthMode          uint8  `json:"auth_mode"`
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
}

type CookieChallengeVector struct {
	ClientIP           string `json:"client_ip"`
	ClientPort         uint16 `json:"client_port"`
	ServerTimestampSec uint64 `json:"server_timestamp_sec"`
	CookieHex          string `json:"cookie_hex"`
	PacketHex          string `json:"packet_hex"`
	MaskedPacketHex    string `json:"masked_packet_hex"`
}

type ServerHelloVector struct {
	Flags           uint8  `json:"flags"`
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
}

type ControlVector struct {
	Direction       string `json:"direction"`
	Flags           uint8  `json:"flags"`
	SessionID       uint32 `json:"session_id"`
	WireSeq         uint64 `json:"wire_seq"`
	AckReliableSeq  uint32 `json:"ack_reliable_seq"`
	AckBitmap       uint32 `json:"ack_bitmap"`
	ReliableSeq     uint32 `json:"reliable_seq"`
	CmdType         uint8  `json:"cmd_type"`
	CmdPayloadHex   string `json:"cmd_payload_hex"`
	AADHex          string `json:"aad_hex"`
	NonceHex        string `json:"nonce_hex"`
	PlaintextHex    string `json:"plaintext_hex"`
	PacketHex       string `json:"packet_hex"`
	MaskedPacketHex string `json:"masked_packet_hex"`
}

type RoamVector struct {
	Type            uint8  `json:"type"`
	SessionID       uint32 `json:"session_id"`
	WireSeq         uint64 `json:"wire_seq"`
	ClientSendTimeU uint64 `json:"client_send_time_us"`
	ChallengeToken  uint64 `json:"challenge_token"`
	AADHex          string `json:"aad_hex"`
	NonceHex        string `json:"nonce_hex"`
	PlaintextHex    string `json:"plaintext_hex"`
	PacketHex       string `json:"packet_hex"`
	MaskedPacketHex string `json:"masked_packet_hex"`
}

type VoiceVector struct {
	Flags               uint8  `json:"flags"`
	RadioPreset         uint8  `json:"radio_preset"`
	DTX                 bool   `json:"dtx"`
	Piggyback           bool   `json:"piggyback"`
	Whisper             bool   `json:"whisper"`
	SessionID           uint32 `json:"session_id"`
	SenderUserID        uint32 `json:"sender_user_id"`
	RoomID              uint32 `json:"room_id"`
	KeyEpoch            uint32 `json:"key_epoch"`
	VoiceSeq            uint32 `json:"voice_seq"`
	CurrentOpusFrameHex string `json:"current_opus_frame_hex"`
	PrevOpusFrameHex    string `json:"prev_opus_frame_hex,omitempty"`
	AADHex              string `json:"aad_hex"`
	NonceHex            string `json:"nonce_hex"`
	PlaintextHex        string `json:"plaintext_hex"`
	PacketHex           string `json:"packet_hex"`
	MaskedPacketHex     string `json:"masked_packet_hex"`
}

type TestVectors struct {
	ProtocolVersion                int                     `json:"protocol_version"`
	ProtocolName                   string                  `json:"protocol_name"`
	ProtocolSemver                 string                  `json:"protocol_semver"`
	ClientVersion                  string                  `json:"client_version"`
	Notes                          string                  `json:"notes"`
	Keys                           KeysVector              `json:"keys"`
	InviteAndRecovery              InviteAndRecoveryVector `json:"invite_and_recovery"`
	KDF                            KDFVector               `json:"kdf"`
	ClientHelloInitial             ClientHelloVector       `json:"client_hello_initial"`
	CookieChallenge                CookieChallengeVector   `json:"cookie_challenge"`
	ClientHelloCookie              ClientHelloVector       `json:"client_hello_with_cookie"`
	ServerHello                    ServerHelloVector       `json:"server_hello"`
	ControlC2S                     ControlVector           `json:"control_c2s"`
	ControlS2C                     ControlVector           `json:"control_s2c"`
	ControlRoomCreateC2S           ControlVector           `json:"control_room_create_c2s"`
	ControlRoomDeleteC2S           ControlVector           `json:"control_room_delete_c2s"`
	ControlRoomDeleteS2C           ControlVector           `json:"control_room_delete_s2c"`
	ControlModPrioritySpeakerC2S   ControlVector           `json:"control_mod_priority_speaker_c2s"`
	ControlUserStatePriorityS2C    ControlVector           `json:"control_user_state_priority_s2c"`
	ControlUserNicknameC2S         ControlVector           `json:"control_user_nickname_c2s"`
	ControlErrorNicknameTakenS2C   ControlVector           `json:"control_error_nickname_taken_s2c"`
	ControlChatMessageC2S          ControlVector           `json:"control_chat_message_c2s"`
	ControlChatMessageS2C          ControlVector           `json:"control_chat_message_s2c"`
	ControlChatSystemEventS2C      ControlVector           `json:"control_chat_system_event_s2c"`
	ControlChatSystemStructuredS2C ControlVector           `json:"control_chat_system_structured_s2c"`
	RoamPing                       RoamVector              `json:"roam_ping"`
	RoamPong                       RoamVector              `json:"roam_pong"`
	VoiceSingle                    VoiceVector             `json:"voice_single"`
	VoicePiggybackDTX              VoiceVector             `json:"voice_piggyback_dtx"`
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func blake2b256(key []byte, msg ...[]byte) []byte {
	h, err := blake2b.New256(key)
	if err != nil {
		panic(err)
	}
	for _, m := range msg {
		h.Write(m)
	}
	return h.Sum(nil)
}

func blake2b512(key []byte, msg ...[]byte) []byte {
	h, err := blake2b.New512(key)
	if err != nil {
		panic(err)
	}
	for _, m := range msg {
		h.Write(m)
	}
	return h.Sum(nil)
}

func sealIETF(key, nonce, aad, plaintext []byte) []byte {
	aead := must(chacha20poly1305.New(key))
	return aead.Seal(nil, nonce, plaintext, aad)
}

func applyHeaderMask(kMask, pkt []byte) []byte {
	out := append([]byte(nil), pkt...)
	end := 34
	if len(out) < end {
		end = len(out)
	}
	mask := blake2b256(kMask, out[2:end])
	out[0] ^= mask[0]
	out[1] ^= mask[1]
	return out
}

func encodeRecoveryKey(seed []byte) string {
	chk := blake2b256(nil, []byte("KVP-RECOVERY-v1"), seed)[:3]
	buf := append(append([]byte(nil), seed...), chk...)
	raw := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
	var parts []string
	for i := 0; i < len(raw); i += 4 {
		parts = append(parts, raw[i:i+4])
	}
	return strings.Join(parts, "-")
}

func writeLen8String(buf *bytes.Buffer, s string) {
	buf.WriteByte(byte(len(s)))
	buf.WriteString(s)
}

func buildClientHello(
	flags byte,
	cookie []byte,
	ecPub []byte,
	sPub []byte,
	cSignPub []byte,
	cSignPriv ed25519.PrivateKey,
	kInit []byte,
	tsMs uint64,
	cNonce []byte,
	authMode byte,
	nickname string,
	authSecret string,
	kMask []byte,
) ClientHelloVector {
	aad := make([]byte, 68)
	aad[0] = pktClientHello
	aad[1] = flags
	aad[2] = 0x01 // ProtoVersion
	aad[3] = 0x00 // Reserved
	copy(aad[4:36], ecPub)
	copy(aad[36:68], cookie)

	var transcript bytes.Buffer
	transcript.WriteString("KVP-AUTH-v1")
	transcript.Write(sPub)
	transcript.Write(ecPub)
	_ = binary.Write(&transcript, binary.BigEndian, tsMs)
	transcript.Write(cNonce)
	transcript.WriteByte(authMode)
	transcript.WriteByte(byte(len(nickname)))
	transcript.WriteString(nickname)
	transcript.WriteByte(byte(len(authSecret)))
	transcript.WriteString(authSecret)

	sig := ed25519.Sign(cSignPriv, transcript.Bytes())

	var pt bytes.Buffer
	pt.Write(cSignPub)
	_ = binary.Write(&pt, binary.BigEndian, tsMs)
	pt.Write(cNonce)
	pt.WriteByte(authMode)
	pt.WriteByte(byte(len(nickname)))
	pt.WriteString(nickname)
	pt.WriteByte(byte(len(authSecret)))
	pt.WriteString(authSecret)
	pt.Write(sig)

	nonce := []byte{pktClientHello, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	ct := sealIETF(kInit, nonce, aad, pt.Bytes())
	pkt := append(append([]byte(nil), aad...), ct...)
	masked := applyHeaderMask(kMask, pkt)

	return ClientHelloVector{
		Flags:             flags,
		TimestampMs:       tsMs,
		ClientNonceHex:    hex.EncodeToString(cNonce),
		AuthMode:          authMode,
		Nickname:          nickname,
		AuthSecret:        authSecret,
		CookieHex:         hex.EncodeToString(cookie),
		AuthTranscriptHex: hex.EncodeToString(transcript.Bytes()),
		SignatureHex:      hex.EncodeToString(sig),
		AADHex:            hex.EncodeToString(aad),
		NonceHex:          hex.EncodeToString(nonce),
		PlaintextHex:      hex.EncodeToString(pt.Bytes()),
		PacketHex:         hex.EncodeToString(pkt),
		MaskedPacketHex:   hex.EncodeToString(masked),
	}
}

func main() {
	cSeed := mustHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	cSignPriv := ed25519.NewKeyFromSeed(cSeed)
	cSignPub := cSignPriv.Public().(ed25519.PublicKey)

	ecPriv := mustHex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	ecPub := must(curve25519.X25519(ecPriv, curve25519.Basepoint))

	sPriv := mustHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
	sPub := must(curve25519.X25519(sPriv, curve25519.Basepoint))
	sPubB64 := base64.RawURLEncoding.EncodeToString(sPub)

	esPriv := mustHex("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f")
	esPub := must(curve25519.X25519(esPriv, curve25519.Basepoint))

	cookieSecret := mustHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	roomKey1 := mustHex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
	roomKey2 := mustHex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf")

	kMask := blake2b256(nil, []byte("KVP-HDR-MASK-v1"), sPub)

	dhEsClient := must(curve25519.X25519(ecPriv, sPub))
	dhEsServer := must(curve25519.X25519(sPriv, ecPub))
	if !bytes.Equal(dhEsClient, dhEsServer) {
		panic("dh_es mismatch")
	}
	kInit := blake2b256(dhEsClient, []byte("KVP-INIT-v1"), ecPub, sPub)

	var sessionID uint32 = 0x11223344
	dhEeClient := must(curve25519.X25519(ecPriv, esPub))
	dhEeServer := must(curve25519.X25519(esPriv, ecPub))
	if !bytes.Equal(dhEeClient, dhEeServer) {
		panic("dh_ee mismatch")
	}
	masterSecret := blake2b256(dhEeClient, []byte("KVP-SESSION-v1"), dhEsClient, ecPub, esPub, sPub, cSignPub)
	var sessionIDBe [4]byte
	binary.BigEndian.PutUint32(sessionIDBe[:], sessionID)
	keys64 := blake2b512(masterSecret, []byte("KVP-KEYS-v1"), sessionIDBe[:])
	kC2S := keys64[:32]
	kS2C := keys64[32:64]

	cNonce := mustHex("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
	var tsMs uint64 = 1795866515000
	zeroCookie := make([]byte, 32)
	chInit := buildClientHello(
		0x00, zeroCookie, ecPub, sPub, cSignPub, cSignPriv,
		kInit, tsMs, cNonce, 0x01, "AlphaWolf", "KVP-TEST-INVITE-01", kMask,
	)

	clientAddr := netip.MustParseAddr("203.0.113.42")
	var clientPort uint16 = 54321
	var serverTsSec uint64 = 1795866515
	var portBe [2]byte
	binary.BigEndian.PutUint16(portBe[:], clientPort)
	var tsSecBe [8]byte
	binary.BigEndian.PutUint64(tsSecBe[:], serverTsSec)
	cookieTag := blake2b256(cookieSecret, []byte("KVP-COOKIE-v1"), clientAddr.AsSlice(), portBe[:], tsSecBe[:], ecPub)[:24]
	cookie := append(append([]byte(nil), tsSecBe[:]...), cookieTag...)

	cookiePkt := make([]byte, 68)
	cookiePkt[0] = pktCookieChallenge
	cookiePkt[1] = 0x00
	cookiePkt[2] = 0x01
	cookiePkt[3] = 0x00
	copy(cookiePkt[4:36], ecPub)
	copy(cookiePkt[36:68], cookie)
	cookieMasked := applyHeaderMask(kMask, cookiePkt)

	chWithCookie := buildClientHello(
		0x01, cookie, ecPub, sPub, cSignPub, cSignPriv,
		kInit, tsMs, cNonce, 0x01, "AlphaWolf", "KVP-TEST-INVITE-01", kMask,
	)

	shAAD := make([]byte, 72)
	shAAD[0] = pktServerHello
	shAAD[1] = 0x01
	shAAD[2] = 0x01
	shAAD[3] = 0x00
	binary.BigEndian.PutUint32(shAAD[4:8], sessionID)
	copy(shAAD[8:40], esPub)
	copy(shAAD[40:72], ecPub)

	var selfUserID uint32 = 1001
	var selfPerms uint64 = 0x7F
	var assignedRoomID uint32 = 1
	var keyEpoch1 uint32 = 1
	var serverTimeMs uint64 = 1795866515025
	var shPt bytes.Buffer
	_ = binary.Write(&shPt, binary.BigEndian, uint16(0))
	_ = binary.Write(&shPt, binary.BigEndian, selfUserID)
	_ = binary.Write(&shPt, binary.BigEndian, selfPerms)
	_ = binary.Write(&shPt, binary.BigEndian, assignedRoomID)
	_ = binary.Write(&shPt, binary.BigEndian, keyEpoch1)
	shPt.Write(roomKey1)
	_ = binary.Write(&shPt, binary.BigEndian, serverTimeMs)
	shPt.WriteByte(0)

	shNonce := []byte{pktServerHello, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	shCT := sealIETF(kS2C, shNonce, shAAD, shPt.Bytes())
	shPkt := append(append([]byte(nil), shAAD...), shCT...)
	shMasked := applyHeaderMask(kMask, shPkt)

	buildControl := func(dir byte, dirName string, key []byte, wireSeq uint64, ackSeq, ackBitmap, relSeq uint32, cmdType byte, cmdPayload []byte) ControlVector {
		var flags byte = 0x02
		aad := make([]byte, 14)
		aad[0] = pktControl
		aad[1] = flags
		binary.BigEndian.PutUint32(aad[2:6], sessionID)
		binary.BigEndian.PutUint64(aad[6:14], wireSeq)

		var pt bytes.Buffer
		_ = binary.Write(&pt, binary.BigEndian, ackSeq)
		_ = binary.Write(&pt, binary.BigEndian, ackBitmap)
		_ = binary.Write(&pt, binary.BigEndian, relSeq)
		pt.WriteByte(cmdType)
		_ = binary.Write(&pt, binary.BigEndian, uint16(len(cmdPayload)))
		pt.Write(cmdPayload)

		nonce := make([]byte, 12)
		nonce[0] = pktControl
		nonce[1] = dir
		binary.BigEndian.PutUint64(nonce[4:12], wireSeq)

		ct := sealIETF(key, nonce, aad, pt.Bytes())
		pkt := append(append([]byte(nil), aad...), ct...)
		masked := applyHeaderMask(kMask, pkt)

		return ControlVector{
			Direction:       dirName,
			Flags:           flags,
			SessionID:       sessionID,
			WireSeq:         wireSeq,
			AckReliableSeq:  ackSeq,
			AckBitmap:       ackBitmap,
			ReliableSeq:     relSeq,
			CmdType:         cmdType,
			CmdPayloadHex:   hex.EncodeToString(cmdPayload),
			AADHex:          hex.EncodeToString(aad),
			NonceHex:        hex.EncodeToString(nonce),
			PlaintextHex:    hex.EncodeToString(pt.Bytes()),
			PacketHex:       hex.EncodeToString(pkt),
			MaskedPacketHex: hex.EncodeToString(masked),
		}
	}

	var joinPayload [4]byte
	binary.BigEndian.PutUint32(joinPayload[:], 2)
	ctrlC2S := buildControl(0x01, "c2s", kC2S, 1, 2, 0x00000005, 1, cmdRoomJoin, joinPayload[:])

	var rekeyPayload bytes.Buffer
	_ = binary.Write(&rekeyPayload, binary.BigEndian, uint32(2))
	_ = binary.Write(&rekeyPayload, binary.BigEndian, uint32(2))
	rekeyPayload.Write(roomKey2)
	ctrlS2C := buildControl(0x02, "s2c", kS2C, 1, 1, 0x00000000, 3, cmdRoomRekey, rekeyPayload.Bytes())

	// [CR-002] CMD_ROOM_CREATE (is_permanent = 1) and CMD_ROOM_DELETE vectors
	const roomName = "Command"
	var roomCreatePayload bytes.Buffer
	_ = binary.Write(&roomCreatePayload, binary.BigEndian, uint32(1))  // ParentID
	_ = binary.Write(&roomCreatePayload, binary.BigEndian, uint32(10)) // MaxUsers
	roomCreatePayload.WriteByte(0x01)                                  // IsPermanent = 1
	roomCreatePayload.WriteByte(byte(len(roomName)))                   // NameLen
	roomCreatePayload.WriteString(roomName)                            // NameUTF8
	ctrlRoomCreateC2S := buildControl(0x01, "c2s", kC2S, 3, 3, 0x00000000, 2, cmdRoomCreate, roomCreatePayload.Bytes())

	var roomDeletePayload [4]byte
	binary.BigEndian.PutUint32(roomDeletePayload[:], 2)
	ctrlRoomDeleteC2S := buildControl(0x01, "c2s", kC2S, 4, 3, 0x00000000, 3, cmdRoomDelete, roomDeletePayload[:])
	ctrlRoomDeleteS2C := buildControl(0x02, "s2c", kS2C, 4, 3, 0x00000000, 4, cmdRoomDelete, roomDeletePayload[:])

	// [CR-003] Priority Speaker (CMD_MOD_ACTION=6, StateFlags bit 5 = 0x20), Nickname update (UpdateMask=0x08), ErrorCode::NicknameTaken (13)
	var modPriorityPayload bytes.Buffer
	modPriorityPayload.WriteByte(6)                                   // Action = 6 (PrioritySpeakerOn)
	_ = binary.Write(&modPriorityPayload, binary.BigEndian, uint32(1002)) // TargetUserID
	_ = binary.Write(&modPriorityPayload, binary.BigEndian, uint32(0))    // TargetRoomID (ignored)
	modPriorityPayload.WriteByte(0)                                   // ReasonLen = 0
	ctrlModPriorityC2S := buildControl(0x01, "c2s", kC2S, 5, 4, 0x00000000, 4, cmdModAction, modPriorityPayload.Bytes())

	const prioNick = "AlphaWolf"
	const prioRole = "Member"
	var userStatePrioPayload bytes.Buffer
	userStatePrioPayload.WriteByte(2)                                      // EventKind = 2 (Updated)
	_ = binary.Write(&userStatePrioPayload, binary.BigEndian, uint32(1002)) // UserID
	_ = binary.Write(&userStatePrioPayload, binary.BigEndian, uint32(1))    // RoomID
	_ = binary.Write(&userStatePrioPayload, binary.BigEndian, int32(10))    // RolePriority
	_ = binary.Write(&userStatePrioPayload, binary.BigEndian, uint64(0x03)) // Permissions
	userStatePrioPayload.WriteByte(0x20)                                   // StateFlags = 0x20 (isPrioritySpeaker = true)
	userStatePrioPayload.WriteByte(byte(len(prioNick)))                    // NickLen
	userStatePrioPayload.WriteString(prioNick)                             // NickUTF8
	userStatePrioPayload.WriteByte(byte(len(prioRole)))                    // RoleNameLen
	userStatePrioPayload.WriteString(prioRole)                             // RoleNameUTF8
	ctrlUserStatePrioS2C := buildControl(0x02, "s2c", kS2C, 5, 4, 0x00000000, 5, cmdUserState, userStatePrioPayload.Bytes())

	const newNick = "BravoFox"
	var userNickPayload bytes.Buffer
	userNickPayload.WriteByte(0x08)                   // UpdateMask = 0x08 (Nickname)
	userNickPayload.WriteByte(0x00)                   // StateFlags = 0x00
	userNickPayload.WriteByte(byte(len(newNick)))     // NickLen
	userNickPayload.WriteString(newNick)              // NickUTF8
	ctrlUserNickC2S := buildControl(0x01, "c2s", kC2S, 6, 5, 0x00000000, 5, cmdUserState, userNickPayload.Bytes())

	const nickErrDetails = "nickname already claimed"
	var errNickTakenPayload bytes.Buffer
	_ = binary.Write(&errNickTakenPayload, binary.BigEndian, uint16(13)) // ErrorCode = 13 (NicknameTaken)
	_ = binary.Write(&errNickTakenPayload, binary.BigEndian, uint16(len(nickErrDetails)))
	errNickTakenPayload.WriteString(nickErrDetails)
	ctrlErrNickTakenS2C := buildControl(0x02, "s2c", kS2C, 6, 5, 0x00000000, 6, cmdError, errNickTakenPayload.Bytes())

	// [CR-005] CMD_CHAT_MESSAGE (0x0D): C->S message, S->C user broadcast, S->C fallback-only system room event
	const chatText = "Привет, Alpha squad!"
	var chatC2SPayload bytes.Buffer
	_ = binary.Write(&chatC2SPayload, binary.BigEndian, uint16(len(chatText)))
	chatC2SPayload.WriteString(chatText)
	ctrlChatC2S := buildControl(0x01, "c2s", kC2S, 7, 6, 0x00000000, 6, cmdChatMessage, chatC2SPayload.Bytes())

	const chatNick = "AlphaWolf"
	var chatS2CPayload bytes.Buffer
	chatS2CPayload.WriteByte(0x00)                                        // Flags = 0x00 (IsSystem = false)
	_ = binary.Write(&chatS2CPayload, binary.BigEndian, uint32(1))        // RoomID
	_ = binary.Write(&chatS2CPayload, binary.BigEndian, uint32(1001))     // SenderUserID
	_ = binary.Write(&chatS2CPayload, binary.BigEndian, uint64(1795866515500)) // TimestampMs
	chatS2CPayload.WriteByte(byte(len(chatNick)))                         // NickLen
	chatS2CPayload.WriteString(chatNick)                                  // NickUTF8
	_ = binary.Write(&chatS2CPayload, binary.BigEndian, uint16(len(chatText)))
	chatS2CPayload.WriteString(chatText)
	ctrlChatS2C := buildControl(0x02, "s2c", kS2C, 7, 6, 0x00000000, 7, cmdChatMessage, chatS2CPayload.Bytes())

	const sysText = "AlphaWolf joined Lobby"
	var chatSysS2CPayload bytes.Buffer
	chatSysS2CPayload.WriteByte(chatFlagSystem)                              // Flags = 0x01 (IsSystem = true, HasSystemData = false)
	_ = binary.Write(&chatSysS2CPayload, binary.BigEndian, uint32(1))        // RoomID
	_ = binary.Write(&chatSysS2CPayload, binary.BigEndian, uint32(0))        // SenderUserID = 0
	_ = binary.Write(&chatSysS2CPayload, binary.BigEndian, uint64(1795866515600)) // TimestampMs
	chatSysS2CPayload.WriteByte(0)                                           // NickLen = 0
	_ = binary.Write(&chatSysS2CPayload, binary.BigEndian, uint16(len(sysText)))
	chatSysS2CPayload.WriteString(sysText)
	ctrlChatSysS2C := buildControl(0x02, "s2c", kS2C, 8, 6, 0x00000000, 8, cmdChatMessage, chatSysS2CPayload.Bytes())

	// [CR-006] CMD_CHAT_MESSAGE (0x0D) with Flags = 0x03 (IsSystem | HasSystemData) and SystemEventBlock
	const sysStructText = "AlphaWolf joined Command from Lobby"
	var chatSysStructPayload bytes.Buffer
	chatSysStructPayload.WriteByte(chatFlagSystem | chatFlagHasSystemData)          // Flags = 0x03
	_ = binary.Write(&chatSysStructPayload, binary.BigEndian, uint32(2))        // RoomID = 2 (Command)
	_ = binary.Write(&chatSysStructPayload, binary.BigEndian, uint32(0))        // SenderUserID = 0
	_ = binary.Write(&chatSysStructPayload, binary.BigEndian, uint64(1795866515700)) // TimestampMs
	chatSysStructPayload.WriteByte(0)                                           // NickLen = 0
	_ = binary.Write(&chatSysStructPayload, binary.BigEndian, uint16(len(sysStructText)))
	chatSysStructPayload.WriteString(sysStructText)
	chatSysStructPayload.WriteByte(sysEvtUserMovedRoom) // EventType = 3 (UserMovedRoom)
	chatSysStructPayload.WriteByte(1)                   // EventFlag = 1 (true = arrival in target room)
	writeLen8String(&chatSysStructPayload, "Commander") // ActorNick
	writeLen8String(&chatSysStructPayload, "AlphaWolf") // TargetNick
	writeLen8String(&chatSysStructPayload, "")          // RoomName
	writeLen8String(&chatSysStructPayload, "Lobby")     // FromRoomName
	writeLen8String(&chatSysStructPayload, "Command")   // ToRoomName
	ctrlChatSysStructS2C := buildControl(0x02, "s2c", kS2C, 9, 6, 0x00000000, 9, cmdChatMessage, chatSysStructPayload.Bytes())

	buildRoam := func(pktType, dir byte, key []byte, wireSeq, sendTimeUs, token uint64) RoamVector {
		aad := make([]byte, 14)
		aad[0] = pktType
		aad[1] = 0x00
		binary.BigEndian.PutUint32(aad[2:6], sessionID)
		binary.BigEndian.PutUint64(aad[6:14], wireSeq)

		var pt [16]byte
		binary.BigEndian.PutUint64(pt[0:8], sendTimeUs)
		binary.BigEndian.PutUint64(pt[8:16], token)

		nonce := make([]byte, 12)
		nonce[0] = pktType
		nonce[1] = dir
		binary.BigEndian.PutUint64(nonce[4:12], wireSeq)

		ct := sealIETF(key, nonce, aad, pt[:])
		pkt := append(append([]byte(nil), aad...), ct...)
		masked := applyHeaderMask(kMask, pkt)
		return RoamVector{
			Type:            pktType,
			SessionID:       sessionID,
			WireSeq:         wireSeq,
			ClientSendTimeU: sendTimeUs,
			ChallengeToken:  token,
			AADHex:          hex.EncodeToString(aad),
			NonceHex:        hex.EncodeToString(nonce),
			PlaintextHex:    hex.EncodeToString(pt[:]),
			PacketHex:       hex.EncodeToString(pkt),
			MaskedPacketHex: hex.EncodeToString(masked),
		}
	}

	roamPing := buildRoam(pktRoamPing, 0x01, kC2S, 2, 1795866515123456, 0xdeadbeefcafebabe)
	roamPong := buildRoam(pktRoamPong, 0x02, kS2C, 2, 1795866515123456, 0xdeadbeefcafebabe)

	buildVoice := func(radioPreset uint8, dtx, piggyback, whisper bool, keyEpoch, voiceSeq uint32, roomKey, curOpus, prevOpus []byte) VoiceVector {
		var flags uint8 = radioPreset & 0x03
		if dtx {
			flags |= 0x04
		}
		if piggyback {
			flags |= 0x08
		}
		if whisper {
			flags |= 0x10
		}

		var roomID uint32 = 2
		aad := make([]byte, 22)
		aad[0] = pktVoice
		aad[1] = flags
		binary.BigEndian.PutUint32(aad[2:6], sessionID)
		binary.BigEndian.PutUint32(aad[6:10], selfUserID)
		binary.BigEndian.PutUint32(aad[10:14], roomID)
		binary.BigEndian.PutUint32(aad[14:18], keyEpoch)
		binary.BigEndian.PutUint32(aad[18:22], voiceSeq)

		var pt bytes.Buffer
		if piggyback {
			_ = binary.Write(&pt, binary.BigEndian, uint16(len(curOpus)))
			pt.Write(curOpus)
			pt.Write(prevOpus)
		} else {
			pt.Write(curOpus)
		}

		nonce := make([]byte, 12)
		nonce[0] = pktVoice
		binary.BigEndian.PutUint32(nonce[4:8], selfUserID)
		binary.BigEndian.PutUint32(nonce[8:12], voiceSeq)

		ct := sealIETF(roomKey, nonce, aad, pt.Bytes())
		pkt := append(append([]byte(nil), aad...), ct...)
		masked := applyHeaderMask(kMask, pkt)

		prevHex := ""
		if piggyback {
			prevHex = hex.EncodeToString(prevOpus)
		}
		return VoiceVector{
			Flags:               flags,
			RadioPreset:         radioPreset,
			DTX:                 dtx,
			Piggyback:           piggyback,
			Whisper:             whisper,
			SessionID:           sessionID,
			SenderUserID:        selfUserID,
			RoomID:              roomID,
			KeyEpoch:            keyEpoch,
			VoiceSeq:            voiceSeq,
			CurrentOpusFrameHex: hex.EncodeToString(curOpus),
			PrevOpusFrameHex:    prevHex,
			AADHex:              hex.EncodeToString(aad),
			NonceHex:            hex.EncodeToString(nonce),
			PlaintextHex:        hex.EncodeToString(pt.Bytes()),
			PacketHex:           hex.EncodeToString(pkt),
			MaskedPacketHex:     hex.EncodeToString(masked),
		}
	}

	curOpus1 := mustHex("f80102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	prevOpus := mustHex("f8a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
	curOpusDTX := mustHex("f80000")

	voiceSingle := buildVoice(1, false, false, false, 1, 42, roomKey1, curOpus1, nil)
	voicePiggy := buildVoice(3, true, true, false, 2, 43, roomKey2, curOpusDTX, prevOpus)

	vectors := TestVectors{
		ProtocolVersion: 1,
		ProtocolName:    "Kestrel Voice Protocol",
		ProtocolSemver:  "1.1.0",
		ClientVersion:   "1.3.1",
		Notes:           "Canonical Kestrel Voice Protocol (KVP) v1.1.0 reference test vectors (Wave 1 + CR-002..CR-006; client_version 1.3.1, KVP-*-v1, kvp://, CMD_CHAT_MESSAGE + SystemEventBlock) generated by scripts/gen_vectors.go",
		Keys: KeysVector{
			ClientEd25519SeedHex:         hex.EncodeToString(cSeed),
			ClientEd25519PubHex:          hex.EncodeToString(cSignPub),
			ClientEphemeralX25519PrivHex: hex.EncodeToString(ecPriv),
			ClientEphemeralX25519PubHex:  hex.EncodeToString(ecPub),
			ServerStaticX25519PrivHex:    hex.EncodeToString(sPriv),
			ServerStaticX25519PubHex:     hex.EncodeToString(sPub),
			ServerStaticX25519PubB64Url:  sPubB64,
			ServerEphemeralX25519PrivHex: hex.EncodeToString(esPriv),
			ServerEphemeralX25519PubHex:  hex.EncodeToString(esPub),
			ServerCookieSecretHex:        hex.EncodeToString(cookieSecret),
			RoomKeyEpoch1Hex:             hex.EncodeToString(roomKey1),
			RoomKeyEpoch2Hex:             hex.EncodeToString(roomKey2),
			HeaderMaskKeyHex:             hex.EncodeToString(kMask),
		},
		InviteAndRecovery: InviteAndRecoveryVector{
			InviteURL:          fmt.Sprintf("kvp://voice.kestrel.local:42069?pk=%s&inv=KVP-TEST-INVITE-01", sPubB64),
			ExpectedHost:       "voice.kestrel.local",
			ExpectedPort:       42069,
			ExpectedPkB64Url:   sPubB64,
			ExpectedInviteCode: "KVP-TEST-INVITE-01",
			RecoveryKey:        encodeRecoveryKey(cSeed),
		},
		KDF: KDFVector{
			DHEsHex:         hex.EncodeToString(dhEsClient),
			KInitHex:        hex.EncodeToString(kInit),
			DHEeHex:         hex.EncodeToString(dhEeClient),
			MasterSecretHex: hex.EncodeToString(masterSecret),
			SessionID:       sessionID,
			KC2SHex:         hex.EncodeToString(kC2S),
			KS2CHex:         hex.EncodeToString(kS2C),
		},
		ClientHelloInitial: chInit,
		CookieChallenge: CookieChallengeVector{
			ClientIP:           clientAddr.String(),
			ClientPort:         clientPort,
			ServerTimestampSec: serverTsSec,
			CookieHex:          hex.EncodeToString(cookie),
			PacketHex:          hex.EncodeToString(cookiePkt),
			MaskedPacketHex:    hex.EncodeToString(cookieMasked),
		},
		ClientHelloCookie: chWithCookie,
		ServerHello: ServerHelloVector{
			Flags:           0x01,
			SessionID:       sessionID,
			StatusCode:      0,
			SelfUserID:      selfUserID,
			SelfPermissions: selfPerms,
			AssignedRoomID:  assignedRoomID,
			KeyEpoch:        keyEpoch1,
			RoomKeyHex:      hex.EncodeToString(roomKey1),
			ServerTimeMs:    serverTimeMs,
			AADHex:          hex.EncodeToString(shAAD),
			NonceHex:        hex.EncodeToString(shNonce),
			PlaintextHex:    hex.EncodeToString(shPt.Bytes()),
			PacketHex:       hex.EncodeToString(shPkt),
			MaskedPacketHex: hex.EncodeToString(shMasked),
		},
		ControlC2S:                     ctrlC2S,
		ControlS2C:                     ctrlS2C,
		ControlRoomCreateC2S:           ctrlRoomCreateC2S,
		ControlRoomDeleteC2S:           ctrlRoomDeleteC2S,
		ControlRoomDeleteS2C:           ctrlRoomDeleteS2C,
		ControlModPrioritySpeakerC2S:   ctrlModPriorityC2S,
		ControlUserStatePriorityS2C:    ctrlUserStatePrioS2C,
		ControlUserNicknameC2S:         ctrlUserNickC2S,
		ControlErrorNicknameTakenS2C:   ctrlErrNickTakenS2C,
		ControlChatMessageC2S:          ctrlChatC2S,
		ControlChatMessageS2C:          ctrlChatS2C,
		ControlChatSystemEventS2C:      ctrlChatSysS2C,
		ControlChatSystemStructuredS2C: ctrlChatSysStructS2C,
		RoamPing:                       roamPing,
		RoamPong:                       roamPong,
		VoiceSingle:                    voiceSingle,
		VoicePiggybackDTX:              voicePiggy,
	}

	outPath := filepath.Join("tests", "vectors.json")
	if _, err := os.Stat("tests"); os.IsNotExist(err) {
		outPath = filepath.Join("..", "tests", "vectors.json")
	}

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(vectors); err != nil {
		panic(err)
	}
	if err := os.WriteFile(outPath, out.Bytes(), 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("Generated %s (%d bytes)\n", outPath, out.Len())
}
