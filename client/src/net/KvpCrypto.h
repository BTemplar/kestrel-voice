#pragma once

#include "core/VoiceCoreEngine.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kvp::net {

constexpr uint8_t kProtoVersion = 0x01;
constexpr size_t kMaxUdpDatagramBytes = 1200;
constexpr size_t kMinChatMessageBytes = 1;
constexpr size_t kMaxSystemEventTextBytes = 512;
constexpr size_t kMaxNicknameBytes = 32;
constexpr size_t kMaxRoomNameBytes = 64;
constexpr size_t kMaxChatPayloadBytes = 1155;

enum class PacketType : uint8_t {
    ClientHello     = 0x01,
    CookieChallenge = 0x03,
    ServerHello     = 0x04,
    Control         = 0x10,
    RoamPing        = 0x11,
    RoamPong        = 0x12,
    Voice           = 0x20,
    KeepAlive       = 0x30
};

enum class Direction : uint8_t {
    ClientToServer = 0x01,
    ServerToClient = 0x02
};

enum class AuthMode : uint8_t {
    OpenOrRegistered = 0x00,
    InviteCode       = 0x01,
    ServerPassword   = 0x02
};

enum class CmdType : uint8_t {
    Nop          = 0x00,
    RoomList     = 0x01,
    UserList     = 0x02,
    RoomJoin     = 0x03,
    RoomCreate   = 0x04,
    RoomRekey    = 0x05,
    UserState    = 0x06,
    Telemetry    = 0x07,
    ModAction    = 0x08,
    InviteCreate = 0x09,
    Error        = 0x0A,
    Disconnect   = 0x0B,
    RoomDelete   = 0x0C,
    ChatMessage  = 0x0D
};

namespace ControlFlags {
    constexpr uint8_t AckOnly    = 0x01;
    constexpr uint8_t HasMessage = 0x02;
}

namespace ChatFlags {
    constexpr uint8_t IsSystem      = 0x01;
    constexpr uint8_t HasSystemData = 0x02;
}

namespace StateFlags {
    constexpr uint8_t IsServerMuted     = 0x01;
    constexpr uint8_t IsSelfMuted       = 0x02;
    constexpr uint8_t IsDeafened        = 0x04;
    constexpr uint8_t RadioPresetMask   = 0x18;
    constexpr uint8_t IsPrioritySpeaker = 0x20;
}

namespace UserUpdateMask {
    constexpr uint8_t SelfMuted   = 0x01;
    constexpr uint8_t Deafened    = 0x02;
    constexpr uint8_t RadioPreset = 0x04;
    constexpr uint8_t Nickname    = 0x08;
}

namespace ModAction {
    constexpr uint8_t Kick               = 1;
    constexpr uint8_t Ban                = 2;
    constexpr uint8_t ServerMute         = 3;
    constexpr uint8_t ServerUnmute       = 4;
    constexpr uint8_t MoveRoom           = 5;
    constexpr uint8_t PrioritySpeakerOn  = 6;
    constexpr uint8_t PrioritySpeakerOff = 7;
}

namespace VoiceFlags {
    constexpr uint8_t RadioPresetMask = 0x03;
    constexpr uint8_t Dtx             = 0x04;
    constexpr uint8_t Piggyback       = 0x08;
    constexpr uint8_t Whisper         = 0x10;
}

using Key32 = std::array<uint8_t, 32>;
using Nonce16 = std::array<uint8_t, 16>;
using Sig64 = std::array<uint8_t, 64>;

struct SessionKeys {
    Key32 kC2s{};
    Key32 kS2c{};
};

struct ClientHelloParams {
    bool hasCookie = false;
    Key32 eClientPub{};
    Key32 eClientPriv{};
    Key32 serverStaticPub{};
    Key32 cookie{};
    Key32 clientSignPub{};
    uint64_t timestampMs = 0;
    Nonce16 clientNonce{};
    AuthMode authMode = AuthMode::OpenOrRegistered;
    std::string nickname;
    std::string authSecret;
    // Signature computed externally (using IdentityManager) or provided in test vectors
    Sig64 signature{};
};

struct CookieChallengePacket {
    Key32 echoEClientPub{};
    Key32 cookie{};
};

struct ServerHelloData {
    bool accepted = false;
    uint32_t sessionId = 0;
    Key32 eServerPub{};
    Key32 echoEClientPub{};

    uint16_t statusCode = 0;
    uint32_t selfUserId = 0;
    uint64_t selfPermissions = 0;
    uint32_t assignedRoomId = 0;
    uint32_t keyEpoch = 0;
    Key32 roomKey{};
    uint64_t serverTimeMs = 0;
    std::string reason;
};

struct ControlPacketData {
    uint8_t flags = 0;
    uint32_t sessionId = 0;
    uint64_t wireSeq = 0;
    uint32_t ackReliableSeq = 0;
    uint32_t ackBitmap = 0;
    uint32_t reliableSeq = 0;
    CmdType cmdType = CmdType::Nop;
    std::vector<uint8_t> cmdPayload;
};

struct RoamPacketData {
    PacketType type = PacketType::RoamPing;
    uint32_t sessionId = 0;
    uint64_t wireSeq = 0;
    uint64_t clientSendTimeUs = 0;
    uint64_t challengeToken = 0;
};

struct KeepAlivePacketData {
    uint32_t sessionId = 0;
    uint64_t wireSeq = 0;
    uint64_t timestampMs = 0;
};

struct VoicePacketData {
    RadioPreset radioPreset = RadioPreset::Clean;
    bool dtx = false;
    bool piggyback = false;
    bool whisper = false;
    uint32_t sessionId = 0;
    uint32_t senderUserId = 0;
    uint32_t roomId = 0;
    uint32_t keyEpoch = 0;
    uint32_t voiceSeq = 0;
    std::vector<uint8_t> currentOpusFrame;
    std::vector<uint8_t> prevOpusFrame;
};

void ensureCryptoInit();
ErrorCode mapProtocolErrorCode(uint16_t rawCode);
std::string formatProtocolErrorDetails(ErrorCode code, std::string_view rawDetails);

// Header masking (docs/protocol.md 2.1)
Key32 computeHeaderMaskKey(const Key32& serverStaticPub);
bool applyHeaderMask(std::span<uint8_t> packet, const Key32& maskKey);
bool removeHeaderMask(std::span<uint8_t> packet, const Key32& maskKey);

// Key exchange & KDF (docs/protocol.md 3.2, 3.5)
std::pair<Key32, Key32> generateX25519Keypair();
bool isValidX25519PublicKey(const Key32& pub);
std::optional<Key32> computeX25519Shared(const Key32& priv, const Key32& pub);
Key32 deriveKInit(const Key32& dhEs, const Key32& eClientPub, const Key32& serverStaticPub);
SessionKeys deriveSessionKeys(const Key32& dhEe,
                              const Key32& dhEs,
                              const Key32& eClientPub,
                              const Key32& eServerPub,
                              const Key32& serverStaticPub,
                              const Key32& clientSignPub,
                              uint32_t sessionId);

// Auth transcript for Ed25519 signature
std::vector<uint8_t> buildAuthTranscript(const Key32& serverStaticPub,
                                         const Key32& eClientPub,
                                         uint64_t timestampMs,
                                         const Nonce16& clientNonce,
                                         AuthMode authMode,
                                         std::string_view nickname,
                                         std::string_view authSecret);

// Handshake packets
std::optional<std::vector<uint8_t>> buildClientHello(const ClientHelloParams& params, const Key32& kInit);
std::optional<CookieChallengePacket> parseCookieChallenge(std::span<const uint8_t> packet);
std::optional<ServerHelloData> parseServerHello(std::span<const uint8_t> packet,
                                                const Key32& eClientPriv,
                                                const Key32& eClientPub,
                                                const Key32& dhEs,
                                                const Key32& serverStaticPub,
                                                const Key32& clientSignPub,
                                                SessionKeys& outKeys);

// Post-handshake packets
std::vector<uint8_t> buildControlPacket(const ControlPacketData& data, Direction dir, const Key32& key);
std::optional<ControlPacketData> parseControlPacket(std::span<const uint8_t> packet, Direction dir, const Key32& key);

std::vector<uint8_t> buildRoamPacket(const RoamPacketData& data, Direction dir, const Key32& key);
std::optional<RoamPacketData> parseRoamPacket(std::span<const uint8_t> packet, Direction dir, const Key32& key);

std::vector<uint8_t> buildKeepAlivePacket(const KeepAlivePacketData& data, Direction dir, const Key32& key);
std::optional<KeepAlivePacketData> parseKeepAlivePacket(std::span<const uint8_t> packet, Direction dir, const Key32& key);

std::optional<std::vector<uint8_t>> buildVoicePacket(const VoicePacketData& data, const Key32& roomKey);
std::optional<VoicePacketData> parseVoicePacket(std::span<const uint8_t> packet, const Key32& roomKey);

// Quick header peeks (after un-masking if enabled)
struct VoiceHeaderPeek {
    uint8_t flags = 0;
    uint32_t sessionId = 0;
    uint32_t senderUserId = 0;
    uint32_t roomId = 0;
    uint32_t keyEpoch = 0;
    uint32_t voiceSeq = 0;
};
std::optional<VoiceHeaderPeek> peekVoiceHeader(std::span<const uint8_t> packet);

// Control command payload codecs (docs/protocol.md 5.3)
struct RoomListChunk {
    uint8_t chunkIndex = 0;
    uint8_t totalChunks = 1;
    std::vector<RoomInfo> rooms;
};
struct UserListChunk {
    uint8_t chunkIndex = 0;
    uint8_t totalChunks = 1;
    std::vector<UserInfo> users;
};
struct RoomJoinBroadcast {
    uint32_t userId = 0;
    uint32_t roomId = 0;
};
struct RoomRekeyNotice {
    uint32_t roomId = 0;
    uint32_t keyEpoch = 0;
    Key32 roomKey{};
};
struct UserStateEvent {
    uint8_t eventKind = 0; // 1=Joined, 2=Updated, 3=Left
    UserInfo user;
};
struct TelemetryResponse {
    uint16_t serverRxLossPermille = 0;
    uint64_t echoClientSendTimeMs = 0;
    uint64_t serverTimeMs = 0;
};
struct CmdErrorData {
    ErrorCode code = ErrorCode::InternalError;
    std::string details;
};
struct CmdDisconnectData {
    ErrorCode code = ErrorCode::None;
    std::string reason;
};
struct ChatMessageNotice {
    uint8_t flags = 0;
    uint32_t roomId = 0;
    ChatMessage message;
};

enum class ChatValidationResult : uint8_t {
    Valid = 0,
    EmptyOrWhitespace,
    TooLong,
    InvalidUtf8,
    ForbiddenControlChar
};

ChatValidationResult validateChatMessageText(std::string_view text, std::string* errorReason = nullptr);

std::vector<uint8_t> encodeCmdRoomJoin(uint32_t targetRoomId);
std::vector<uint8_t> encodeCmdRoomCreate(uint32_t parentId, uint32_t maxUsers, bool isPermanent, std::string_view name);
std::vector<uint8_t> encodeCmdRoomDelete(uint32_t roomId);
std::vector<uint8_t> encodeCmdUserStateUpdate(uint8_t updateMask, uint8_t stateFlags, std::string_view nickname);
std::vector<uint8_t> encodeCmdTelemetry(uint16_t clientRxLossPermille, uint64_t clientSendTimeMs);
std::vector<uint8_t> encodeCmdModAction(uint8_t action, uint32_t targetUserId, uint32_t targetRoomId, std::string_view reason);
std::vector<uint8_t> encodeCmdInviteCreate(uint32_t roleId, uint32_t maxUses, uint32_t ttlSeconds);
std::vector<uint8_t> encodeCmdDisconnect(ErrorCode code, std::string_view reason);
std::optional<std::vector<uint8_t>> encodeCmdChatMessage(std::string_view text);
std::optional<std::vector<uint8_t>> encodeCmdChatMessageS2C(uint8_t flags, uint32_t roomId, const ChatMessage& msg);

std::optional<RoomListChunk> decodeCmdRoomList(std::span<const uint8_t> payload);
std::optional<UserListChunk> decodeCmdUserList(std::span<const uint8_t> payload);
std::optional<RoomJoinBroadcast> decodeCmdRoomJoin(std::span<const uint8_t> payload);
std::optional<RoomInfo> decodeCmdRoomCreateResponse(std::span<const uint8_t> payload);
std::optional<uint32_t> decodeCmdRoomDelete(std::span<const uint8_t> payload);
std::optional<RoomRekeyNotice> decodeCmdRoomRekey(std::span<const uint8_t> payload);
std::optional<UserStateEvent> decodeCmdUserStateEvent(std::span<const uint8_t> payload);
std::optional<TelemetryResponse> decodeCmdTelemetryResponse(std::span<const uint8_t> payload);
std::optional<std::string> decodeCmdInviteCreateResponse(std::span<const uint8_t> payload);
std::optional<CmdErrorData> decodeCmdError(std::span<const uint8_t> payload);
std::optional<CmdDisconnectData> decodeCmdDisconnect(std::span<const uint8_t> payload);
std::optional<ChatMessageNotice> decodeCmdChatMessage(std::span<const uint8_t> payload);

} // namespace kvp::net
