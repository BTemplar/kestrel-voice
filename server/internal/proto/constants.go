package proto

const (
	ProtoVersion       byte   = 0x01
	ProtocolVersionStr string = "1.1.0"
	ClientVersion      string = "1.3.1"
	DefaultPort        uint16 = 42069

	MaxUDPDatagramBytes = 1200
	DSCPTOSByte         = 0xB8 // EF (Expedited Forwarding)

	MinPacketBytes = 38 // Minimum Voice packet: 22B header + 16B Poly1305 tag
)

// Packet types (byte 0 before header masking).
const (
	PktClientHello     byte = 0x01
	PktCookieChallenge byte = 0x03
	PktServerHello     byte = 0x04
	PktControl         byte = 0x10
	PktRoamPing        byte = 0x11
	PktRoamPong        byte = 0x12
	PktVoice           byte = 0x20
	PktKeepAlive       byte = 0x30
)

// Packet header flags (byte 1 before header masking).
const (
	FlagClientHelloHasCookie byte = 0x01
	FlagServerHelloAccepted  byte = 0x01
	FlagControlAckOnly       byte = 0x01
	FlagControlHasMessage    byte = 0x02

	VoiceFlagRadioPresetMask byte = 0x03
	VoiceFlagDTX             byte = 0x04
	VoiceFlagPiggyback       byte = 0x08
	VoiceFlagWhisper         byte = 0x10
)

// Direction byte used in AEAD nonces.
const (
	DirC2S byte = 0x01
	DirS2C byte = 0x02
)

// ClientHello AuthMode.
const (
	AuthModeOpen     byte = 0x00
	AuthModeInvite   byte = 0x01
	AuthModePassword byte = 0x02
)

// Control channel CmdType codes.
const (
	CmdNOP          byte = 0x00
	CmdRoomList     byte = 0x01
	CmdUserList     byte = 0x02
	CmdRoomJoin     byte = 0x03
	CmdRoomCreate   byte = 0x04
	CmdRoomRekey    byte = 0x05
	CmdUserState    byte = 0x06
	CmdTelemetry    byte = 0x07
	CmdModAction    byte = 0x08
	CmdInviteCreate byte = 0x09
	CmdError        byte = 0x0A
	CmdDisconnect   byte = 0x0B
	CmdRoomDelete   byte = 0x0C
	CmdChatMessage  byte = 0x0D
)

// CMD_CHAT_MESSAGE Flags bits.
const (
	ChatFlagSystem        byte = 0x01
	ChatFlagHasSystemData byte = 0x02
)

// CMD_CHAT_MESSAGE SystemEventType codes ([CR-006]).
const (
	SystemEventNone                   byte = 0
	SystemEventUserJoined             byte = 1
	SystemEventUserLeft               byte = 2
	SystemEventUserMovedRoom          byte = 3
	SystemEventUserNickChanged        byte = 4
	SystemEventRoomCreated            byte = 5
	SystemEventRoomDeleted            byte = 6
	SystemEventPrioritySpeakerChanged byte = 7
	SystemEventUserKicked             byte = 8
	SystemEventUserBanned             byte = 9
)

// CMD_USER_STATE (S->C) EventKind.
const (
	UserEventJoined  byte = 1
	UserEventUpdated byte = 2
	UserEventLeft    byte = 3
)

// User StateFlags bits.
const (
	StateFlagServerMuted     byte = 0x01
	StateFlagSelfMuted       byte = 0x02
	StateFlagDeafened        byte = 0x04
	StateFlagPresetMask      byte = 0x18 // bits 3..4: (flags >> 3) & 0x03
	StateFlagPrioritySpeaker byte = 0x20 // bit 5: Priority Speaker
)

// CMD_USER_STATE (C->S) UpdateMask bits.
const (
	UpdateMaskSelfMuted   byte = 0x01
	UpdateMaskDeafened    byte = 0x02
	UpdateMaskRadioPreset byte = 0x04
	UpdateMaskNickname    byte = 0x08
)

// CMD_MOD_ACTION Action codes.
const (
	ModActionKick               byte = 1
	ModActionBan                byte = 2
	ModActionServerMute         byte = 3
	ModActionServerUnmute       byte = 0x04
	ModActionMoveRoom           byte = 5
	ModActionPrioritySpeakerOn  byte = 6
	ModActionPrioritySpeakerOff byte = 7
)

// ErrorCode values (synchronized with client/src/core/VoiceCoreEngine.h).
const (
	ErrNone                   uint16 = 0
	ErrInvalidInviteLink      uint16 = 1
	ErrInvalidRecoveryKey     uint16 = 2
	ErrIdentityNotInitialized uint16 = 3
	ErrAuthFailed             uint16 = 4
	ErrInviteExpiredOrUsed    uint16 = 5
	ErrUserBanned             uint16 = 6
	ErrSessionReplaced        uint16 = 7
	ErrRoomFull               uint16 = 8
	ErrPermissionDenied       uint16 = 9
	ErrNetworkTimeout         uint16 = 10
	ErrAudioDeviceError       uint16 = 11
	ErrInternalError          uint16 = 12
	ErrNicknameTaken          uint16 = 13
	ErrNicknameLimitReached   uint16 = 14
)

// Permission bitmask (identical to roles.permissions and client Permission::*).
const (
	PermNone           uint64 = 0
	PermSpeak          uint64 = 1 << 0
	PermCreateTempRoom uint64 = 1 << 1
	PermMuteOthers     uint64 = 1 << 2
	PermMoveUsers      uint64 = 1 << 3
	PermKickBan        uint64 = 1 << 4
	PermIssueInvite    uint64 = 1 << 5
	PermManageRooms    uint64 = 1 << 6
)

// Protocol timeouts and limits.
const (
	HandshakeTimestampSkewMs int64 = 60_000
	CookieTTLSec             int64 = 30
	ControlWindowSize              = 32
	ControlAckTimeoutMs      int64 = 15_000
	ControlRTOMinMs          int64 = 200
	ControlRTOMaxMs          int64 = 2000
	KeepAliveIntervalSec           = 5
	GhostSessionTimeoutSec   int64 = 30
	VoiceRateLimitPPS              = 65

	MinNicknameBytes    = 1
	MaxNicknameBytes    = 32
	MaxClaimedNicknames = 5

	MinChatMessageBytes     = 1
	MaxChatMessageBytes     = 1024
	MaxSystemEventTextBytes = 512
	MaxRoomNameBytes        = 64
	MaxChatPayloadBytes     = 1155 // 14(Control) + 15(ControlInner) + 1155 + 16(AEAD) = 1200 MTU
	ChatRateLimitBurst      = 5
	ChatRateLimitIntervalMs int64 = 1000
)

// Header lengths.
const (
	ClientHelloHeaderLen     = 68
	CookieChallengePacketLen = 68
	ServerHelloHeaderLen     = 72
	ControlHeaderLen         = 14
	RoamHeaderLen            = 14
	KeepAliveHeaderLen       = 14
	VoiceHeaderLen           = 22
	AEADTagLen               = 16
)
