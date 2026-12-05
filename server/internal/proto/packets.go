package proto

import (
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	ErrPacketTooShort = errors.New("kvp: packet too short")
	ErrPacketTooLarge = errors.New("kvp: packet exceeds max UDP datagram size")
	ErrBadVersion     = errors.New("kvp: unsupported protocol version")
	ErrBadPacketType  = errors.New("kvp: unexpected packet type")
	ErrMalformedInner = errors.New("kvp: malformed packet inner payload")
)

// ClientHelloPacket represents a decoded and authenticated ClientHello (0x01).
type ClientHelloPacket struct {
	Flags         byte
	ECPub         [32]byte
	Cookie        [32]byte
	ClientSignPub [32]byte
	TimestampMs   uint64
	ClientNonce   [16]byte
	AuthMode      byte
	Nickname      string
	AuthSecret    string
	Signature     [64]byte
	DHES          [32]byte
	KInit         [32]byte
}

func (c *ClientHelloPacket) HasCookie() bool {
	return c.Flags&FlagClientHelloHasCookie != 0
}

// ClientHelloNonce returns the fixed 12-byte nonce for ClientHello.
func ClientHelloNonce() [12]byte {
	return [12]byte{PktClientHello, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
}

// ServerHelloNonce returns the fixed 12-byte nonce for ServerHello.
func ServerHelloNonce() [12]byte {
	return [12]byte{PktServerHello, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
}

// BuildHeaderNonce builds [pktType, dir, 0, 0, wireSeq_BE(8)] for Control/Roam/KeepAlive.
func BuildHeaderNonce(pktType, dir byte, wireSeq uint64) [12]byte {
	var n [12]byte
	n[0] = pktType
	n[1] = dir
	binary.BigEndian.PutUint64(n[4:12], wireSeq)
	return n
}

// BuildVoiceNonce builds [0x20, 0, 0, 0, senderUserID_BE(4), voiceSeq_BE(4)].
func BuildVoiceNonce(senderUserID, voiceSeq uint32) [12]byte {
	var n [12]byte
	n[0] = PktVoice
	binary.BigEndian.PutUint32(n[4:8], senderUserID)
	binary.BigEndian.PutUint32(n[8:12], voiceSeq)
	return n
}

// DecodeClientHelloHeader extracts the 68-byte cleartext header before decryption.
func DecodeClientHelloHeader(pkt []byte) (flags byte, ecPub [32]byte, cookie [32]byte, err error) {
	if len(pkt) < ClientHelloHeaderLen+AEADTagLen+32+8+16+1+1+1+64 {
		return 0, ecPub, cookie, ErrPacketTooShort
	}
	if len(pkt) > MaxUDPDatagramBytes {
		return 0, ecPub, cookie, ErrPacketTooLarge
	}
	if pkt[0] != PktClientHello {
		return 0, ecPub, cookie, ErrBadPacketType
	}
	if pkt[2] != ProtoVersion {
		return 0, ecPub, cookie, ErrBadVersion
	}
	flags = pkt[1]
	copy(ecPub[:], pkt[4:36])
	copy(cookie[:], pkt[36:68])
	return flags, ecPub, cookie, nil
}

// DecodeClientHello decrypts and verifies a ClientHello packet using the server's static X25519 keys.
func DecodeClientHello(pkt []byte, sPriv, sPub [32]byte) (*ClientHelloPacket, error) {
	flags, ecPub, cookie, err := DecodeClientHelloHeader(pkt)
	if err != nil {
		return nil, err
	}

	dhES, err := X25519(sPriv, ecPub)
	if err != nil {
		return nil, err
	}
	kInit := DeriveKInit(dhES, ecPub, sPub)
	pt, err := OpenAEAD(kInit, ClientHelloNonce(), pkt[:ClientHelloHeaderLen], pkt[ClientHelloHeaderLen:])
	if err != nil {
		return nil, err
	}

	// Minimum inner: 32 (ClientSignPub) + 8 (ts) + 16 (nonce) + 1 (authMode) + 1 (nickLen) + 1 (secretLen) + 64 (sig) = 123
	if len(pt) < 123 {
		return nil, ErrMalformedInner
	}

	out := &ClientHelloPacket{
		Flags:  flags,
		ECPub:  ecPub,
		Cookie: cookie,
		DHES:   dhES,
		KInit:  kInit,
	}
	off := 0
	copy(out.ClientSignPub[:], pt[off:off+32])
	off += 32
	out.TimestampMs = binary.BigEndian.Uint64(pt[off : off+8])
	off += 8
	copy(out.ClientNonce[:], pt[off:off+16])
	off += 16
	out.AuthMode = pt[off]
	off++
	nickLen := int(pt[off])
	off++
	if nickLen < 1 || nickLen > 32 || off+nickLen+1+64 > len(pt) {
		return nil, ErrMalformedInner
	}
	out.Nickname = string(pt[off : off+nickLen])
	off += nickLen

	secretLen := int(pt[off])
	off++
	if secretLen > 128 || off+secretLen+64 != len(pt) {
		return nil, ErrMalformedInner
	}
	out.AuthSecret = string(pt[off : off+secretLen])
	off += secretLen
	copy(out.Signature[:], pt[off:off+64])

	transcript := BuildAuthTranscript(sPub, ecPub, out.TimestampMs, out.ClientNonce, out.AuthMode, out.Nickname, out.AuthSecret)
	if !VerifyEd25519(out.ClientSignPub, transcript, out.Signature[:]) {
		return nil, ErrInvalidSignature
	}
	return out, nil
}

// EncodeClientHello builds an unmasked ClientHello wire packet (used in tests/vectors).
func EncodeClientHello(
	flags byte,
	cookie [32]byte,
	ecPriv, ecPub, sPub [32]byte,
	cSeed [32]byte,
	tsMs uint64,
	cNonce [16]byte,
	authMode byte,
	nickname, authSecret string,
) ([]byte, [32]byte, [32]byte, error) {
	if len(nickname) < 1 || len(nickname) > 32 || len(authSecret) > 128 {
		return nil, [32]byte{}, [32]byte{}, ErrMalformedInner
	}
	cSignPriv := ed25519.NewKeyFromSeed(cSeed[:])
	cSignPub := cSignPriv.Public().(ed25519.PublicKey)

	dhES, err := X25519(ecPriv, sPub)
	if err != nil {
		return nil, [32]byte{}, [32]byte{}, err
	}
	kInit := DeriveKInit(dhES, ecPub, sPub)

	aad := make([]byte, ClientHelloHeaderLen)
	aad[0] = PktClientHello
	aad[1] = flags
	aad[2] = ProtoVersion
	aad[3] = 0x00
	copy(aad[4:36], ecPub[:])
	copy(aad[36:68], cookie[:])

	transcript := BuildAuthTranscript(sPub, ecPub, tsMs, cNonce, authMode, nickname, authSecret)
	sig := ed25519.Sign(cSignPriv, transcript)

	pt := make([]byte, 0, 123+len(nickname)+len(authSecret))
	pt = append(pt, cSignPub...)
	var tsBE [8]byte
	binary.BigEndian.PutUint64(tsBE[:], tsMs)
	pt = append(pt, tsBE[:]...)
	pt = append(pt, cNonce[:]...)
	pt = append(pt, authMode)
	pt = append(pt, byte(len(nickname)))
	pt = append(pt, nickname...)
	pt = append(pt, byte(len(authSecret)))
	pt = append(pt, authSecret...)
	pt = append(pt, sig...)

	ct, err := SealAEAD(kInit, ClientHelloNonce(), aad, pt)
	if err != nil {
		return nil, [32]byte{}, [32]byte{}, err
	}
	pkt := make([]byte, 0, len(aad)+len(ct))
	pkt = append(pkt, aad...)
	pkt = append(pkt, ct...)
	return pkt, dhES, kInit, nil
}

// EncodeCookieChallenge builds the 68-byte stateless CookieChallenge packet.
func EncodeCookieChallenge(echoECPub [32]byte, cookie [32]byte) []byte {
	pkt := make([]byte, CookieChallengePacketLen)
	pkt[0] = PktCookieChallenge
	pkt[1] = 0x00
	pkt[2] = ProtoVersion
	pkt[3] = 0x00
	copy(pkt[4:36], echoECPub[:])
	copy(pkt[36:68], cookie[:])
	return pkt
}

// ServerHelloInner holds the decrypted fields of ServerHello.
type ServerHelloInner struct {
	StatusCode      uint16
	SelfUserID      uint32
	SelfPermissions uint64
	AssignedRoomID  uint32
	KeyEpoch        uint32
	RoomKey         [32]byte
	ServerTimeMs    uint64
	Reason          string
}

// EncodeServerHello builds an encrypted ServerHello packet using k_s2c.
func EncodeServerHello(accepted bool, sessionID uint32, esPub, echoECPub [32]byte, kS2C [32]byte, inner ServerHelloInner) ([]byte, error) {
	if len(inner.Reason) > 255 {
		inner.Reason = inner.Reason[:255]
	}
	aad := make([]byte, ServerHelloHeaderLen)
	aad[0] = PktServerHello
	if accepted {
		aad[1] = FlagServerHelloAccepted
	}
	aad[2] = ProtoVersion
	aad[3] = 0x00
	binary.BigEndian.PutUint32(aad[4:8], sessionID)
	copy(aad[8:40], esPub[:])
	copy(aad[40:72], echoECPub[:])

	pt := make([]byte, 2+4+8+4+4+32+8+1+len(inner.Reason))
	binary.BigEndian.PutUint16(pt[0:2], inner.StatusCode)
	binary.BigEndian.PutUint32(pt[2:6], inner.SelfUserID)
	binary.BigEndian.PutUint64(pt[6:14], inner.SelfPermissions)
	binary.BigEndian.PutUint32(pt[14:18], inner.AssignedRoomID)
	binary.BigEndian.PutUint32(pt[18:22], inner.KeyEpoch)
	copy(pt[22:54], inner.RoomKey[:])
	binary.BigEndian.PutUint64(pt[54:62], inner.ServerTimeMs)
	pt[62] = byte(len(inner.Reason))
	copy(pt[63:], inner.Reason)

	ct, err := SealAEAD(kS2C, ServerHelloNonce(), aad, pt)
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, 0, len(aad)+len(ct))
	pkt = append(pkt, aad...)
	pkt = append(pkt, ct...)
	return pkt, nil
}

// DecodeServerHello decrypts a ServerHello packet (used in tests/vectors).
func DecodeServerHello(pkt []byte, ecPriv, sPub, cSignPub [32]byte) (accepted bool, sessionID uint32, esPub [32]byte, inner *ServerHelloInner, kC2S, kS2C [32]byte, err error) {
	if len(pkt) < ServerHelloHeaderLen+AEADTagLen+63 {
		return false, 0, esPub, nil, kC2S, kS2C, ErrPacketTooShort
	}
	if pkt[0] != PktServerHello {
		return false, 0, esPub, nil, kC2S, kS2C, ErrBadPacketType
	}
	if pkt[2] != ProtoVersion {
		return false, 0, esPub, nil, kC2S, kS2C, ErrBadVersion
	}
	accepted = pkt[1]&FlagServerHelloAccepted != 0
	sessionID = binary.BigEndian.Uint32(pkt[4:8])
	copy(esPub[:], pkt[8:40])
	var echoECPub [32]byte
	copy(echoECPub[:], pkt[40:72])

	dhES, err := X25519(ecPriv, sPub)
	if err != nil {
		return false, 0, esPub, nil, kC2S, kS2C, err
	}
	dhEE, err := X25519(ecPriv, esPub)
	if err != nil {
		return false, 0, esPub, nil, kC2S, kS2C, err
	}
	_, kC2S, kS2C = DeriveSessionKeys(dhEE, dhES, echoECPub, esPub, sPub, cSignPub, sessionID)
	pt, err := OpenAEAD(kS2C, ServerHelloNonce(), pkt[:ServerHelloHeaderLen], pkt[ServerHelloHeaderLen:])
	if err != nil {
		return false, 0, esPub, nil, kC2S, kS2C, err
	}
	if len(pt) < 63 {
		return false, 0, esPub, nil, kC2S, kS2C, ErrMalformedInner
	}
	reasonLen := int(pt[62])
	if 63+reasonLen != len(pt) {
		return false, 0, esPub, nil, kC2S, kS2C, ErrMalformedInner
	}
	out := &ServerHelloInner{
		StatusCode:      binary.BigEndian.Uint16(pt[0:2]),
		SelfUserID:      binary.BigEndian.Uint32(pt[2:6]),
		SelfPermissions: binary.BigEndian.Uint64(pt[6:14]),
		AssignedRoomID:  binary.BigEndian.Uint32(pt[14:18]),
		KeyEpoch:        binary.BigEndian.Uint32(pt[18:22]),
		ServerTimeMs:    binary.BigEndian.Uint64(pt[54:62]),
		Reason:          string(pt[63 : 63+reasonLen]),
	}
	copy(out.RoomKey[:], pt[22:54])
	return accepted, sessionID, esPub, out, kC2S, kS2C, nil
}

// ControlFrame represents a Control (0x10) packet payload.
type ControlFrame struct {
	Flags          byte
	SessionID      uint32
	WireSeq        uint64
	AckReliableSeq uint32
	AckBitmap      uint32
	ReliableSeq    uint32
	CmdType        byte
	CmdPayload     []byte
}

// EncodeControlWithAEAD encrypts a ControlFrame using an existing cipher.AEAD.
func EncodeControlWithAEAD(aead cipher.AEAD, dir byte, f ControlFrame) ([]byte, error) {
	totalPlainLen := 15 + len(f.CmdPayload)
	if ControlHeaderLen+totalPlainLen+AEADTagLen > MaxUDPDatagramBytes {
		return nil, ErrPacketTooLarge
	}
	pkt := make([]byte, ControlHeaderLen+totalPlainLen+AEADTagLen)
	pkt[0] = PktControl
	pkt[1] = f.Flags
	binary.BigEndian.PutUint32(pkt[2:6], f.SessionID)
	binary.BigEndian.PutUint64(pkt[6:14], f.WireSeq)

	pt := pkt[ControlHeaderLen : ControlHeaderLen+totalPlainLen]
	binary.BigEndian.PutUint32(pt[0:4], f.AckReliableSeq)
	binary.BigEndian.PutUint32(pt[4:8], f.AckBitmap)
	binary.BigEndian.PutUint32(pt[8:12], f.ReliableSeq)
	pt[12] = f.CmdType
	binary.BigEndian.PutUint16(pt[13:15], uint16(len(f.CmdPayload)))
	copy(pt[15:], f.CmdPayload)

	nonce := BuildHeaderNonce(PktControl, dir, f.WireSeq)
	aead.Seal(pkt[ControlHeaderLen:ControlHeaderLen], nonce[:], pt, pkt[:ControlHeaderLen])
	return pkt, nil
}

// EncodeControl encrypts a ControlFrame using a 32-byte key.
func EncodeControl(key [32]byte, dir byte, f ControlFrame) ([]byte, error) {
	aead, err := NewAEAD(key)
	if err != nil {
		return nil, err
	}
	return EncodeControlWithAEAD(aead, dir, f)
}

// DecodeControlWithAEAD decrypts a Control (0x10) packet using an existing cipher.AEAD.
func DecodeControlWithAEAD(aead cipher.AEAD, dir byte, pkt []byte) (*ControlFrame, error) {
	if len(pkt) < ControlHeaderLen+15+AEADTagLen {
		return nil, ErrPacketTooShort
	}
	if len(pkt) > MaxUDPDatagramBytes {
		return nil, ErrPacketTooLarge
	}
	if pkt[0] != PktControl {
		return nil, ErrBadPacketType
	}
	sessionID := binary.BigEndian.Uint32(pkt[2:6])
	wireSeq := binary.BigEndian.Uint64(pkt[6:14])
	if wireSeq == 0 {
		return nil, ErrMalformedInner
	}
	nonce := BuildHeaderNonce(PktControl, dir, wireSeq)
	pt, err := aead.Open(nil, nonce[:], pkt[ControlHeaderLen:], pkt[:ControlHeaderLen])
	if err != nil {
		return nil, ErrDecryptFailed
	}
	if len(pt) < 15 {
		return nil, ErrMalformedInner
	}
	payloadLen := int(binary.BigEndian.Uint16(pt[13:15]))
	if 15+payloadLen != len(pt) {
		return nil, ErrMalformedInner
	}
	return &ControlFrame{
		Flags:          pkt[1],
		SessionID:      sessionID,
		WireSeq:        wireSeq,
		AckReliableSeq: binary.BigEndian.Uint32(pt[0:4]),
		AckBitmap:      binary.BigEndian.Uint32(pt[4:8]),
		ReliableSeq:    binary.BigEndian.Uint32(pt[8:12]),
		CmdType:        pt[12],
		CmdPayload:     pt[15 : 15+payloadLen],
	}, nil
}

// EncodeRoam builds a RoamPing (0x11) or RoamPong (0x12) packet.
func EncodeRoam(aead cipher.AEAD, pktType, dir byte, sessionID uint32, wireSeq, sendTimeUs, challengeToken uint64) []byte {
	pkt := make([]byte, RoamHeaderLen+16+AEADTagLen)
	pkt[0] = pktType
	pkt[1] = 0x00
	binary.BigEndian.PutUint32(pkt[2:6], sessionID)
	binary.BigEndian.PutUint64(pkt[6:14], wireSeq)

	var pt [16]byte
	binary.BigEndian.PutUint64(pt[0:8], sendTimeUs)
	binary.BigEndian.PutUint64(pt[8:16], challengeToken)

	nonce := BuildHeaderNonce(pktType, dir, wireSeq)
	aead.Seal(pkt[RoamHeaderLen:RoamHeaderLen], nonce[:], pt[:], pkt[:RoamHeaderLen])
	return pkt
}

// DecodeRoam decrypts a RoamPing or RoamPong packet.
func DecodeRoam(aead cipher.AEAD, expectedType, dir byte, pkt []byte) (sessionID uint32, wireSeq, sendTimeUs, challengeToken uint64, err error) {
	if len(pkt) != RoamHeaderLen+16+AEADTagLen {
		return 0, 0, 0, 0, ErrMalformedInner
	}
	if pkt[0] != expectedType {
		return 0, 0, 0, 0, ErrBadPacketType
	}
	sessionID = binary.BigEndian.Uint32(pkt[2:6])
	wireSeq = binary.BigEndian.Uint64(pkt[6:14])
	if wireSeq == 0 {
		return 0, 0, 0, 0, ErrMalformedInner
	}
	nonce := BuildHeaderNonce(expectedType, dir, wireSeq)
	pt, err := aead.Open(nil, nonce[:], pkt[RoamHeaderLen:], pkt[:RoamHeaderLen])
	if err != nil {
		return 0, 0, 0, 0, ErrDecryptFailed
	}
	sendTimeUs = binary.BigEndian.Uint64(pt[0:8])
	challengeToken = binary.BigEndian.Uint64(pt[8:16])
	return sessionID, wireSeq, sendTimeUs, challengeToken, nil
}

// EncodeKeepAlive builds a KeepAlive (0x30) packet.
func EncodeKeepAlive(aead cipher.AEAD, dir byte, sessionID uint32, wireSeq, timestampMs uint64) []byte {
	pkt := make([]byte, KeepAliveHeaderLen+8+AEADTagLen)
	pkt[0] = PktKeepAlive
	pkt[1] = 0x00
	binary.BigEndian.PutUint32(pkt[2:6], sessionID)
	binary.BigEndian.PutUint64(pkt[6:14], wireSeq)

	var pt [8]byte
	binary.BigEndian.PutUint64(pt[0:8], timestampMs)

	nonce := BuildHeaderNonce(PktKeepAlive, dir, wireSeq)
	aead.Seal(pkt[KeepAliveHeaderLen:KeepAliveHeaderLen], nonce[:], pt[:], pkt[:KeepAliveHeaderLen])
	return pkt
}

// DecodeKeepAlive decrypts a KeepAlive (0x30) packet.
func DecodeKeepAlive(aead cipher.AEAD, dir byte, pkt []byte) (sessionID uint32, wireSeq, timestampMs uint64, err error) {
	if len(pkt) != KeepAliveHeaderLen+8+AEADTagLen {
		return 0, 0, 0, ErrMalformedInner
	}
	if pkt[0] != PktKeepAlive {
		return 0, 0, 0, ErrBadPacketType
	}
	sessionID = binary.BigEndian.Uint32(pkt[2:6])
	wireSeq = binary.BigEndian.Uint64(pkt[6:14])
	if wireSeq == 0 {
		return 0, 0, 0, ErrMalformedInner
	}
	nonce := BuildHeaderNonce(PktKeepAlive, dir, wireSeq)
	pt, err := aead.Open(nil, nonce[:], pkt[KeepAliveHeaderLen:], pkt[:KeepAliveHeaderLen])
	if err != nil {
		return 0, 0, 0, ErrDecryptFailed
	}
	timestampMs = binary.BigEndian.Uint64(pt[0:8])
	return sessionID, wireSeq, timestampMs, nil
}

// RoomRecord represents a room on the Control channel.
type RoomRecord struct {
	RoomID          uint32
	ParentID        uint32
	MaxUsers        uint32
	BitrateLimitBps uint32
	MinRolePriority int32
	IsPermanent     bool
	Name            string
}

func (r RoomRecord) MarshalBinary() []byte {
	name := r.Name
	if len(name) > 255 {
		name = name[:255]
	}
	buf := make([]byte, 22+len(name))
	binary.BigEndian.PutUint32(buf[0:4], r.RoomID)
	binary.BigEndian.PutUint32(buf[4:8], r.ParentID)
	binary.BigEndian.PutUint32(buf[8:12], r.MaxUsers)
	binary.BigEndian.PutUint32(buf[12:16], r.BitrateLimitBps)
	binary.BigEndian.PutUint32(buf[16:20], uint32(r.MinRolePriority))
	if r.IsPermanent {
		buf[20] = 1
	}
	buf[21] = byte(len(name))
	copy(buf[22:], name)
	return buf
}

// RoomCreateRequest represents a C->S CMD_ROOM_CREATE (0x04) payload.
type RoomCreateRequest struct {
	ParentID    uint32
	MaxUsers    uint32
	IsPermanent bool
	Name        string
}

func EncodeRoomCreateC2S(req RoomCreateRequest) ([]byte, error) {
	if len(req.Name) < 1 || len(req.Name) > 64 {
		return nil, ErrMalformedInner
	}
	b := make([]byte, 10+len(req.Name))
	binary.BigEndian.PutUint32(b[0:4], req.ParentID)
	binary.BigEndian.PutUint32(b[4:8], req.MaxUsers)
	if req.IsPermanent {
		b[8] = 1
	}
	b[9] = byte(len(req.Name))
	copy(b[10:], req.Name)
	return b, nil
}

func DecodeRoomCreateC2S(payload []byte) (*RoomCreateRequest, error) {
	if len(payload) < 10 {
		return nil, ErrMalformedInner
	}
	isPermByte := payload[8]
	if isPermByte > 1 {
		return nil, fmt.Errorf("%w: invalid is_permanent=%d", ErrMalformedInner, isPermByte)
	}
	nameLen := int(payload[9])
	if nameLen < 1 || nameLen > 64 || 10+nameLen != len(payload) {
		return nil, ErrMalformedInner
	}
	return &RoomCreateRequest{
		ParentID:    binary.BigEndian.Uint32(payload[0:4]),
		MaxUsers:    binary.BigEndian.Uint32(payload[4:8]),
		IsPermanent: isPermByte == 1,
		Name:        string(payload[10 : 10+nameLen]),
	}, nil
}

func EncodeRoomDelete(roomID uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[0:4], roomID)
	return b[:]
}

func DecodeRoomDelete(payload []byte) (uint32, error) {
	if len(payload) != 4 {
		return 0, ErrMalformedInner
	}
	return binary.BigEndian.Uint32(payload[0:4]), nil
}

// DecodeRoomList decodes a single CMD_ROOM_LIST chunk payload.
func DecodeRoomList(payload []byte) (chunkIdx, totalChunks byte, rooms []RoomRecord, err error) {
	if len(payload) < 4 {
		return 0, 0, nil, ErrMalformedInner
	}
	chunkIdx = payload[0]
	totalChunks = payload[1]
	count := int(binary.BigEndian.Uint16(payload[2:4]))
	off := 4
	rooms = make([]RoomRecord, 0, count)
	for i := 0; i < count; i++ {
		if off+22 > len(payload) {
			return 0, 0, nil, ErrMalformedInner
		}
		nameLen := int(payload[off+21])
		if off+22+nameLen > len(payload) {
			return 0, 0, nil, ErrMalformedInner
		}
		rooms = append(rooms, RoomRecord{
			RoomID:          binary.BigEndian.Uint32(payload[off : off+4]),
			ParentID:        binary.BigEndian.Uint32(payload[off+4 : off+8]),
			MaxUsers:        binary.BigEndian.Uint32(payload[off+8 : off+12]),
			BitrateLimitBps: binary.BigEndian.Uint32(payload[off+12 : off+16]),
			MinRolePriority: int32(binary.BigEndian.Uint32(payload[off+16 : off+20])),
			IsPermanent:     payload[off+20] != 0,
			Name:            string(payload[off+22 : off+22+nameLen]),
		})
		off += 22 + nameLen
	}
	if off != len(payload) {
		return 0, 0, nil, ErrMalformedInner
	}
	return chunkIdx, totalChunks, rooms, nil
}

// UserRecord represents a connected user on the Control channel.
type UserRecord struct {
	UserID       uint32
	RoomID       uint32
	RolePriority int32
	Permissions  uint64
	StateFlags   byte
	Nickname     string
	RoleName     string
}

func (u UserRecord) MarshalFieldsWithoutID() []byte {
	nick := u.Nickname
	if len(nick) > 255 {
		nick = nick[:255]
	}
	role := u.RoleName
	if len(role) > 255 {
		role = role[:255]
	}
	buf := make([]byte, 19+len(nick)+len(role))
	binary.BigEndian.PutUint32(buf[0:4], u.RoomID)
	binary.BigEndian.PutUint32(buf[4:8], uint32(u.RolePriority))
	binary.BigEndian.PutUint64(buf[8:16], u.Permissions)
	buf[16] = u.StateFlags
	buf[17] = byte(len(nick))
	off := 18
	copy(buf[off:], nick)
	off += len(nick)
	buf[off] = byte(len(role))
	off++
	copy(buf[off:], role)
	return buf
}

func (u UserRecord) MarshalBinary() []byte {
	tail := u.MarshalFieldsWithoutID()
	buf := make([]byte, 4+len(tail))
	binary.BigEndian.PutUint32(buf[0:4], u.UserID)
	copy(buf[4:], tail)
	return buf
}

// BuildStateFlagsEx packs user flags (including isPrioritySpeaker) and activeRadioPreset (0..3) into a StateFlags byte.
func BuildStateFlagsEx(isServerMuted, isSelfMuted, isDeafened, isPrioritySpeaker bool, activeRadioPreset byte) byte {
	var f byte
	if isServerMuted {
		f |= StateFlagServerMuted
	}
	if isSelfMuted {
		f |= StateFlagSelfMuted
	}
	if isDeafened {
		f |= StateFlagDeafened
	}
	f |= (activeRadioPreset & 0x03) << 3
	if isPrioritySpeaker {
		f |= StateFlagPrioritySpeaker
	}
	return f
}

// BuildStateFlags packs user flags and activeRadioPreset (0..3) into a StateFlags byte.
func BuildStateFlags(isServerMuted, isSelfMuted, isDeafened bool, activeRadioPreset byte) byte {
	return BuildStateFlagsEx(isServerMuted, isSelfMuted, isDeafened, false, activeRadioPreset)
}

// EncodeUserStateC2S builds a C->S CMD_USER_STATE (0x06) payload.
func EncodeUserStateC2S(updateMask, stateFlags byte, nickname string) ([]byte, error) {
	if len(nickname) > 255 {
		return nil, ErrMalformedInner
	}
	buf := make([]byte, 3+len(nickname))
	buf[0] = updateMask
	buf[1] = stateFlags
	buf[2] = byte(len(nickname))
	copy(buf[3:], nickname)
	return buf, nil
}

// EncodeModActionC2S builds a C->S CMD_MOD_ACTION (0x08) payload.
func EncodeModActionC2S(action byte, targetUserID, targetRoomID uint32, reason string) ([]byte, error) {
	if len(reason) > 255 {
		return nil, ErrMalformedInner
	}
	buf := make([]byte, 10+len(reason))
	buf[0] = action
	binary.BigEndian.PutUint32(buf[1:5], targetUserID)
	binary.BigEndian.PutUint32(buf[5:9], targetRoomID)
	buf[9] = byte(len(reason))
	copy(buf[10:], reason)
	return buf, nil
}

// DecodeUserStateEventS2C decodes an S->C CMD_USER_STATE (0x06) payload.
func DecodeUserStateEventS2C(payload []byte) (byte, UserRecord, error) {
	if len(payload) < 5 {
		return 0, UserRecord{}, ErrMalformedInner
	}
	eventKind := payload[0]
	userID := binary.BigEndian.Uint32(payload[1:5])
	if eventKind == UserEventLeft {
		if len(payload) != 5 {
			return 0, UserRecord{}, ErrMalformedInner
		}
		return eventKind, UserRecord{UserID: userID}, nil
	}
	if len(payload) < 5+19 {
		return 0, UserRecord{}, ErrMalformedInner
	}
	off := 5
	roomID := binary.BigEndian.Uint32(payload[off : off+4])
	rolePrio := int32(binary.BigEndian.Uint32(payload[off+4 : off+8]))
	perms := binary.BigEndian.Uint64(payload[off+8 : off+16])
	stateFlags := payload[off+16]
	nickLen := int(payload[off+17])
	off += 18
	if off+nickLen+1 > len(payload) {
		return 0, UserRecord{}, ErrMalformedInner
	}
	nick := string(payload[off : off+nickLen])
	off += nickLen
	roleLen := int(payload[off])
	off++
	if off+roleLen != len(payload) {
		return 0, UserRecord{}, ErrMalformedInner
	}
	roleName := string(payload[off : off+roleLen])
	return eventKind, UserRecord{
		UserID:       userID,
		RoomID:       roomID,
		RolePriority: rolePrio,
		Permissions:  perms,
		StateFlags:   stateFlags,
		Nickname:     nick,
		RoleName:     roleName,
	}, nil
}

// DecodeUserList decodes a single CMD_USER_LIST chunk payload.
func DecodeUserList(payload []byte) (chunkIdx, totalChunks byte, users []UserRecord, err error) {
	if len(payload) < 4 {
		return 0, 0, nil, ErrMalformedInner
	}
	chunkIdx = payload[0]
	totalChunks = payload[1]
	count := int(binary.BigEndian.Uint16(payload[2:4]))
	off := 4
	users = make([]UserRecord, 0, count)
	for i := 0; i < count; i++ {
		if off+4+19 > len(payload) {
			return 0, 0, nil, ErrMalformedInner
		}
		uid := binary.BigEndian.Uint32(payload[off : off+4])
		roomID := binary.BigEndian.Uint32(payload[off+4 : off+8])
		rolePrio := int32(binary.BigEndian.Uint32(payload[off+8 : off+12]))
		perms := binary.BigEndian.Uint64(payload[off+12 : off+20])
		stateFlags := payload[off+20]
		nickLen := int(payload[off+21])
		off += 22
		if off+nickLen+1 > len(payload) {
			return 0, 0, nil, ErrMalformedInner
		}
		nick := string(payload[off : off+nickLen])
		off += nickLen
		roleLen := int(payload[off])
		off++
		if off+roleLen > len(payload) {
			return 0, 0, nil, ErrMalformedInner
		}
		roleName := string(payload[off : off+roleLen])
		off += roleLen
		users = append(users, UserRecord{
			UserID:       uid,
			RoomID:       roomID,
			RolePriority: rolePrio,
			Permissions:  perms,
			StateFlags:   stateFlags,
			Nickname:     nick,
			RoleName:     roleName,
		})
	}
	if off != len(payload) {
		return 0, 0, nil, ErrMalformedInner
	}
	return chunkIdx, totalChunks, users, nil
}

// ChunkRoomList splits rooms into CMD_ROOM_LIST payloads respecting MaxUDPDatagramBytes.
func ChunkRoomList(rooms []RoomRecord) [][]byte {
	// Control overhead: 14 (hdr) + 15 (ControlInner hdr) + 16 (AEAD tag) + 4 (ChunkIndex+TotalChunks+Count) = 49 bytes.
	const maxPayload = MaxUDPDatagramBytes - (ControlHeaderLen + 15 + AEADTagLen)
	var chunks [][]byte
	var cur []byte
	var count uint16

	flush := func() {
		buf := make([]byte, 4+len(cur))
		binary.BigEndian.PutUint16(buf[2:4], count)
		copy(buf[4:], cur)
		chunks = append(chunks, buf)
		cur = nil
		count = 0
	}

	for _, r := range rooms {
		rec := r.MarshalBinary()
		if len(cur) > 0 && 4+len(cur)+len(rec) > maxPayload {
			flush()
		}
		cur = append(cur, rec...)
		count++
	}
	if len(chunks) == 0 || len(cur) > 0 {
		flush()
	}
	total := byte(len(chunks))
	for i := range chunks {
		chunks[i][0] = byte(i)
		chunks[i][1] = total
	}
	return chunks
}

// ChunkUserList splits users into CMD_USER_LIST payloads respecting MaxUDPDatagramBytes.
func ChunkUserList(users []UserRecord) [][]byte {
	const maxPayload = MaxUDPDatagramBytes - (ControlHeaderLen + 15 + AEADTagLen)
	var chunks [][]byte
	var cur []byte
	var count uint16

	flush := func() {
		buf := make([]byte, 4+len(cur))
		binary.BigEndian.PutUint16(buf[2:4], count)
		copy(buf[4:], cur)
		chunks = append(chunks, buf)
		cur = nil
		count = 0
	}

	for _, u := range users {
		rec := u.MarshalBinary()
		if len(cur) > 0 && 4+len(cur)+len(rec) > maxPayload {
			flush()
		}
		cur = append(cur, rec...)
		count++
	}
	if len(chunks) == 0 || len(cur) > 0 {
		flush()
	}
	total := byte(len(chunks))
	for i := range chunks {
		chunks[i][0] = byte(i)
		chunks[i][1] = total
	}
	return chunks
}

func EncodeRoomJoinS2C(userID, roomID uint32) []byte {
	var b [8]byte
	binary.BigEndian.PutUint32(b[0:4], userID)
	binary.BigEndian.PutUint32(b[4:8], roomID)
	return b[:]
}

func EncodeRoomRekey(roomID, keyEpoch uint32, roomKey [32]byte) []byte {
	b := make([]byte, 40)
	binary.BigEndian.PutUint32(b[0:4], roomID)
	binary.BigEndian.PutUint32(b[4:8], keyEpoch)
	copy(b[8:40], roomKey[:])
	return b
}

func EncodeUserStateEvent(eventKind byte, u UserRecord) []byte {
	if eventKind == UserEventLeft {
		var b [5]byte
		b[0] = UserEventLeft
		binary.BigEndian.PutUint32(b[1:5], u.UserID)
		return b[:]
	}
	tail := u.MarshalFieldsWithoutID()
	b := make([]byte, 5+len(tail))
	b[0] = eventKind
	binary.BigEndian.PutUint32(b[1:5], u.UserID)
	copy(b[5:], tail)
	return b
}

func EncodeTelemetryS2C(serverRxLossPermille uint16, echoClientSendTimeMs, serverTimeMs uint64) []byte {
	var b [18]byte
	binary.BigEndian.PutUint16(b[0:2], serverRxLossPermille)
	binary.BigEndian.PutUint64(b[2:10], echoClientSendTimeMs)
	binary.BigEndian.PutUint64(b[10:18], serverTimeMs)
	return b[:]
}

func EncodeInviteCreateS2C(inviteURL string) []byte {
	b := make([]byte, 2+len(inviteURL))
	binary.BigEndian.PutUint16(b[0:2], uint16(len(inviteURL)))
	copy(b[2:], inviteURL)
	return b
}

func EncodeCmdError(errCode uint16, details string) []byte {
	if len(details) > 900 {
		details = details[:900]
	}
	b := make([]byte, 4+len(details))
	binary.BigEndian.PutUint16(b[0:2], errCode)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(details)))
	copy(b[4:], details)
	return b
}

func EncodeCmdDisconnect(errCode uint16, reason string) []byte {
	if len(reason) > 255 {
		reason = reason[:255]
	}
	b := make([]byte, 3+len(reason))
	binary.BigEndian.PutUint16(b[0:2], errCode)
	b[2] = byte(len(reason))
	copy(b[3:], reason)
	return b
}

// EncodeVoice builds an encrypted Voice (0x20) packet (used by tests and vector verification).
func EncodeVoice(
	radioPreset byte,
	dtx, piggyback, whisper bool,
	sessionID, senderUserID, roomID, keyEpoch, voiceSeq uint32,
	roomKey [32]byte,
	curOpus, prevOpus []byte,
) ([]byte, error) {
	flags := radioPreset & VoiceFlagRadioPresetMask
	if dtx {
		flags |= VoiceFlagDTX
	}
	if piggyback {
		flags |= VoiceFlagPiggyback
	}
	if whisper {
		flags |= VoiceFlagWhisper
	}

	var aad [VoiceHeaderLen]byte
	aad[0] = PktVoice
	aad[1] = flags
	binary.BigEndian.PutUint32(aad[2:6], sessionID)
	binary.BigEndian.PutUint32(aad[6:10], senderUserID)
	binary.BigEndian.PutUint32(aad[10:14], roomID)
	binary.BigEndian.PutUint32(aad[14:18], keyEpoch)
	binary.BigEndian.PutUint32(aad[18:22], voiceSeq)

	var pt []byte
	if piggyback {
		pt = make([]byte, 2+len(curOpus)+len(prevOpus))
		binary.BigEndian.PutUint16(pt[0:2], uint16(len(curOpus)))
		copy(pt[2:2+len(curOpus)], curOpus)
		copy(pt[2+len(curOpus):], prevOpus)
	} else {
		pt = curOpus
	}

	nonce := BuildVoiceNonce(senderUserID, voiceSeq)
	ct, err := SealAEAD(roomKey, nonce, aad[:], pt)
	if err != nil {
		return nil, err
	}
	if len(aad)+len(ct) > MaxUDPDatagramBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrPacketTooLarge, len(aad)+len(ct))
	}
	pkt := make([]byte, 0, len(aad)+len(ct))
	pkt = append(pkt, aad[:]...)
	pkt = append(pkt, ct...)
	return pkt, nil
}
