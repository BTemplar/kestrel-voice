#include "net/KvpCrypto.h"
#include "core/ByteOrder.h"

#include <sodium.h>

#include <algorithm>
#include <cstring>
#include <mutex>

namespace kvp::net {

namespace {

constexpr size_t kAeadTagLen = crypto_aead_chacha20poly1305_ietf_ABYTES; // 16

bool isUnicodeWhitespace(uint32_t cp) {
    return cp == '\t' || cp == '\n' || cp == '\v' || cp == '\f' || cp == '\r' || cp == ' ' ||
           cp == 0x0085u || cp == 0x00A0u || cp == 0x1680u ||
           (cp >= 0x2000u && cp <= 0x200Au) ||
           cp == 0x2028u || cp == 0x2029u || cp == 0x202Fu || cp == 0x205Fu || cp == 0x3000u;
}

std::array<uint8_t, 12> makeDirSeqNonce(uint8_t pktType, Direction dir, uint64_t wireSeq) {
    std::array<uint8_t, 12> n{};
    n[0] = pktType;
    n[1] = static_cast<uint8_t>(dir);
    n[2] = 0x00;
    n[3] = 0x00;
    util::putU64BE(n.data() + 4, wireSeq);
    return n;
}

std::array<uint8_t, 12> makeVoiceNonce(uint32_t senderUserId, uint32_t voiceSeq) {
    std::array<uint8_t, 12> n{};
    n[0] = static_cast<uint8_t>(PacketType::Voice);
    n[1] = 0x00;
    n[2] = 0x00;
    n[3] = 0x00;
    util::putU32BE(n.data() + 4, senderUserId);
    util::putU32BE(n.data() + 8, voiceSeq);
    return n;
}

void aeadEncryptAppend(std::vector<uint8_t>& packet,
                       size_t aadLen,
                       std::span<const uint8_t> plaintext,
                       const std::array<uint8_t, 12>& nonce,
                       const Key32& key) {
    const size_t offset = packet.size();
    packet.resize(offset + plaintext.size() + kAeadTagLen);
    unsigned long long cLen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(
        packet.data() + offset, &cLen,
        plaintext.data(), plaintext.size(),
        packet.data(), aadLen,
        nullptr, nonce.data(), key.data());
    packet.resize(offset + static_cast<size_t>(cLen));
}

std::optional<std::vector<uint8_t>> aeadDecrypt(std::span<const uint8_t> aad,
                                                std::span<const uint8_t> ciphertext,
                                                const std::array<uint8_t, 12>& nonce,
                                                const Key32& key) {
    if (ciphertext.size() < kAeadTagLen) {
        return std::nullopt;
    }
    std::vector<uint8_t> plain(ciphertext.size() - kAeadTagLen);
    unsigned long long pLen = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(
            plain.data(), &pLen,
            nullptr,
            ciphertext.data(), ciphertext.size(),
            aad.data(), aad.size(),
            nonce.data(), key.data()) != 0) {
        return std::nullopt;
    }
    plain.resize(static_cast<size_t>(pLen));
    return plain;
}

bool readRoomRecord(std::span<const uint8_t> buf, size_t& pos, RoomInfo& out) {
    if (pos + 22 > buf.size()) return false;
    out.id = util::readU32BE(buf.data() + pos); pos += 4;
    out.parentId = util::readU32BE(buf.data() + pos); pos += 4;
    out.maxUsers = util::readU32BE(buf.data() + pos); pos += 4;
    out.bitrateLimitBps = util::readU32BE(buf.data() + pos); pos += 4;
    out.minRolePriority = util::readI32BE(buf.data() + pos); pos += 4;
    out.isPermanent = (buf[pos++] != 0);
    const uint8_t nameLen = buf[pos++];
    if (pos + nameLen > buf.size()) return false;
    out.name.assign(reinterpret_cast<const char*>(buf.data() + pos), nameLen);
    pos += nameLen;
    return true;
}

void applyStateFlagsToUser(uint8_t flags, UserInfo& u) {
    u.isServerMuted = (flags & StateFlags::IsServerMuted) != 0;
    u.isSelfMuted = (flags & StateFlags::IsSelfMuted) != 0;
    u.isDeafened = (flags & StateFlags::IsDeafened) != 0;
    u.activeRadioPreset = static_cast<RadioPreset>((flags & StateFlags::RadioPresetMask) >> 3);
    u.isPrioritySpeaker = (flags & StateFlags::IsPrioritySpeaker) != 0;
}

bool readUserRecordWithoutId(std::span<const uint8_t> buf, size_t& pos, UserInfo& out) {
    // RoomID(4) | RolePriority(4) | Permissions(8) | StateFlags(1) | NickLen(1) | Nick | RoleNameLen(1) | RoleName
    if (pos + 19 > buf.size()) return false;
    out.roomId = util::readU32BE(buf.data() + pos); pos += 4;
    out.rolePriority = util::readI32BE(buf.data() + pos); pos += 4;
    out.permissions = util::readU64BE(buf.data() + pos); pos += 8;
    const uint8_t stateFlags = buf[pos++];
    applyStateFlagsToUser(stateFlags, out);
    const uint8_t nickLen = buf[pos++];
    if (pos + nickLen + 1 > buf.size()) return false;
    out.nickname.assign(reinterpret_cast<const char*>(buf.data() + pos), nickLen);
    pos += nickLen;
    const uint8_t roleLen = buf[pos++];
    if (pos + roleLen > buf.size()) return false;
    out.roleName.assign(reinterpret_cast<const char*>(buf.data() + pos), roleLen);
    pos += roleLen;
    return true;
}

void appendLen8Str(std::vector<uint8_t>& out, std::string_view s) {
    out.push_back(static_cast<uint8_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

bool readLen8Str(std::span<const uint8_t> buf, size_t& pos, size_t maxLen, std::string& out) {
    if (pos + 1 > buf.size()) {
        return false;
    }
    const size_t n = buf[pos++];
    if (n > maxLen || pos + n > buf.size()) {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(buf.data() + pos), n);
    pos += n;
    return true;
}

} // namespace

void ensureCryptoInit() {
    static std::once_flag flag;
    std::call_once(flag, []() {
        (void)sodium_init();
    });
}

ErrorCode mapProtocolErrorCode(uint16_t rawCode) {
    if (rawCode <= static_cast<uint16_t>(ErrorCode::NicknameLimitReached)) {
        return static_cast<ErrorCode>(rawCode);
    }
    return ErrorCode::InternalError;
}

std::string formatProtocolErrorDetails(ErrorCode code, std::string_view rawDetails) {
    switch (code) {
        case ErrorCode::NicknameTaken:
            if (rawDetails.empty()) {
                return "Nickname is already taken by another user's identity key";
            }
            return "Nickname is already taken by another user's identity key (" + std::string(rawDetails) + ")";
        case ErrorCode::NicknameLimitReached:
            if (rawDetails.empty()) {
                return "Nickname limit reached (maximum 5 claimed nicknames per identity key)";
            }
            return "Nickname limit reached (maximum 5 claimed nicknames per identity key: " +
                   std::string(rawDetails) + ")";
        case ErrorCode::None:
            return std::string(rawDetails);
        case ErrorCode::InvalidInviteLink:
            return rawDetails.empty() ? "Invalid invite link" : std::string(rawDetails);
        case ErrorCode::InvalidRecoveryKey:
            return rawDetails.empty() ? "Invalid recovery key" : std::string(rawDetails);
        case ErrorCode::IdentityNotInitialized:
            return rawDetails.empty() ? "Identity is not initialized" : std::string(rawDetails);
        case ErrorCode::AuthFailed:
            return rawDetails.empty() ? "Authentication failed" : std::string(rawDetails);
        case ErrorCode::InviteExpiredOrUsed:
            return rawDetails.empty() ? "Invite code expired or already used" : std::string(rawDetails);
        case ErrorCode::UserBanned:
            return rawDetails.empty() ? "User is banned on this server" : std::string(rawDetails);
        case ErrorCode::SessionReplaced:
            return rawDetails.empty() ? "Session replaced by another connection" : std::string(rawDetails);
        case ErrorCode::RoomFull:
            return rawDetails.empty() ? "Target room is full" : std::string(rawDetails);
        case ErrorCode::PermissionDenied:
            return rawDetails.empty() ? "Permission denied" : std::string(rawDetails);
        case ErrorCode::NetworkTimeout:
            return rawDetails.empty() ? "Network timeout" : std::string(rawDetails);
        case ErrorCode::AudioDeviceError:
            return rawDetails.empty() ? "Audio device error" : std::string(rawDetails);
        case ErrorCode::InternalError:
        default:
            return rawDetails.empty() ? "Internal error" : std::string(rawDetails);
    }
}

Key32 computeHeaderMaskKey(const Key32& serverStaticPub) {
    ensureCryptoInit();
    Key32 out{};
    crypto_generichash_state st;
    crypto_generichash_init(&st, nullptr, 0, out.size());
    constexpr char kDomain[] = "KVP-HDR-MASK-v1";
    crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(kDomain), sizeof(kDomain) - 1);
    crypto_generichash_update(&st, serverStaticPub.data(), serverStaticPub.size());
    crypto_generichash_final(&st, out.data(), out.size());
    return out;
}

bool applyHeaderMask(std::span<uint8_t> packet, const Key32& maskKey) {
    ensureCryptoInit();
    if (packet.size() < 34) {
        return false;
    }
    const size_t sliceEnd = std::min<size_t>(packet.size(), 34);
    Key32 mask{};
    crypto_generichash(mask.data(), mask.size(),
                       packet.data() + 2, sliceEnd - 2,
                       maskKey.data(), maskKey.size());
    packet[0] ^= mask[0];
    packet[1] ^= mask[1];
    return true;
}

bool removeHeaderMask(std::span<uint8_t> packet, const Key32& maskKey) {
    return applyHeaderMask(packet, maskKey);
}

std::pair<Key32, Key32> generateX25519Keypair() {
    ensureCryptoInit();
    Key32 pub{};
    Key32 priv{};
    randombytes_buf(priv.data(), priv.size());
    crypto_scalarmult_base(pub.data(), priv.data());
    return {pub, priv};
}

bool isValidX25519PublicKey(const Key32& pub) {
    ensureCryptoInit();
    if (sodium_is_zero(pub.data(), pub.size()) == 1) {
        return false;
    }
    Key32 testPriv{};
    testPriv[0] = 0x08;
    testPriv[31] = 0x40;
    return computeX25519Shared(testPriv, pub).has_value();
}

std::optional<Key32> computeX25519Shared(const Key32& priv, const Key32& pub) {
    ensureCryptoInit();
    Key32 shared{};
    if (crypto_scalarmult(shared.data(), priv.data(), pub.data()) != 0) {
        return std::nullopt;
    }
    if (sodium_is_zero(shared.data(), shared.size()) == 1) {
        return std::nullopt;
    }
    return shared;
}

Key32 deriveKInit(const Key32& dhEs, const Key32& eClientPub, const Key32& serverStaticPub) {
    ensureCryptoInit();
    Key32 out{};
    crypto_generichash_state st;
    crypto_generichash_init(&st, dhEs.data(), dhEs.size(), out.size());
    constexpr char kLabel[] = "KVP-INIT-v1";
    crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(kLabel), sizeof(kLabel) - 1);
    crypto_generichash_update(&st, eClientPub.data(), eClientPub.size());
    crypto_generichash_update(&st, serverStaticPub.data(), serverStaticPub.size());
    crypto_generichash_final(&st, out.data(), out.size());
    return out;
}

SessionKeys deriveSessionKeys(const Key32& dhEe,
                              const Key32& dhEs,
                              const Key32& eClientPub,
                              const Key32& eServerPub,
                              const Key32& serverStaticPub,
                              const Key32& clientSignPub,
                              uint32_t sessionId) {
    ensureCryptoInit();
    Key32 masterSecret{};
    {
        crypto_generichash_state st;
        crypto_generichash_init(&st, dhEe.data(), dhEe.size(), masterSecret.size());
        constexpr char kSessionLabel[] = "KVP-SESSION-v1";
        crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(kSessionLabel), sizeof(kSessionLabel) - 1);
        crypto_generichash_update(&st, dhEs.data(), dhEs.size());
        crypto_generichash_update(&st, eClientPub.data(), eClientPub.size());
        crypto_generichash_update(&st, eServerPub.data(), eServerPub.size());
        crypto_generichash_update(&st, serverStaticPub.data(), serverStaticPub.size());
        crypto_generichash_update(&st, clientSignPub.data(), clientSignPub.size());
        crypto_generichash_final(&st, masterSecret.data(), masterSecret.size());
    }

    std::array<uint8_t, 64> keys64{};
    {
        std::array<uint8_t, 4> sidBe{};
        util::putU32BE(sidBe.data(), sessionId);

        crypto_generichash_state st;
        crypto_generichash_init(&st, masterSecret.data(), masterSecret.size(), keys64.size());
        constexpr char kKeysLabel[] = "KVP-KEYS-v1";
        crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(kKeysLabel), sizeof(kKeysLabel) - 1);
        crypto_generichash_update(&st, sidBe.data(), sidBe.size());
        crypto_generichash_final(&st, keys64.data(), keys64.size());
    }

    SessionKeys res;
    std::memcpy(res.kC2s.data(), keys64.data(), 32);
    std::memcpy(res.kS2c.data(), keys64.data() + 32, 32);
    sodium_memzero(masterSecret.data(), masterSecret.size());
    sodium_memzero(keys64.data(), keys64.size());
    return res;
}

std::vector<uint8_t> buildAuthTranscript(const Key32& serverStaticPub,
                                         const Key32& eClientPub,
                                         uint64_t timestampMs,
                                         const Nonce16& clientNonce,
                                         AuthMode authMode,
                                         std::string_view nickname,
                                         std::string_view authSecret) {
    std::vector<uint8_t> t;
    constexpr char kAuthLabel[] = "KVP-AUTH-v1";
    t.reserve(11 + 32 + 32 + 8 + 16 + 1 + 1 + nickname.size() + 1 + authSecret.size());
    t.insert(t.end(), kAuthLabel, kAuthLabel + sizeof(kAuthLabel) - 1);
    t.insert(t.end(), serverStaticPub.begin(), serverStaticPub.end());
    t.insert(t.end(), eClientPub.begin(), eClientPub.end());
    util::writeU64BE(t, timestampMs);
    t.insert(t.end(), clientNonce.begin(), clientNonce.end());
    t.push_back(static_cast<uint8_t>(authMode));
    t.push_back(static_cast<uint8_t>(nickname.size()));
    t.insert(t.end(), nickname.begin(), nickname.end());
    t.push_back(static_cast<uint8_t>(authSecret.size()));
    t.insert(t.end(), authSecret.begin(), authSecret.end());
    return t;
}

std::optional<std::vector<uint8_t>> buildClientHello(const ClientHelloParams& params, const Key32& kInit) {
    ensureCryptoInit();
    if (params.nickname.empty() || params.nickname.size() > 32 || params.authSecret.size() > 128) {
        return std::nullopt;
    }

    std::vector<uint8_t> packet;
    packet.reserve(68 + 125 + params.nickname.size() + params.authSecret.size() + kAeadTagLen);

    // 68-byte AAD
    packet.push_back(static_cast<uint8_t>(PacketType::ClientHello));
    packet.push_back(params.hasCookie ? 0x01 : 0x00);
    packet.push_back(kProtoVersion);
    packet.push_back(0x00);
    packet.insert(packet.end(), params.eClientPub.begin(), params.eClientPub.end());
    packet.insert(packet.end(), params.cookie.begin(), params.cookie.end());

    // Inner plaintext
    std::vector<uint8_t> plain;
    plain.reserve(32 + 8 + 16 + 1 + 1 + params.nickname.size() + 1 + params.authSecret.size() + 64);
    plain.insert(plain.end(), params.clientSignPub.begin(), params.clientSignPub.end());
    util::writeU64BE(plain, params.timestampMs);
    plain.insert(plain.end(), params.clientNonce.begin(), params.clientNonce.end());
    plain.push_back(static_cast<uint8_t>(params.authMode));
    plain.push_back(static_cast<uint8_t>(params.nickname.size()));
    plain.insert(plain.end(), params.nickname.begin(), params.nickname.end());
    plain.push_back(static_cast<uint8_t>(params.authSecret.size()));
    plain.insert(plain.end(), params.authSecret.begin(), params.authSecret.end());
    plain.insert(plain.end(), params.signature.begin(), params.signature.end());

    const std::array<uint8_t, 12> nonce = {0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    aeadEncryptAppend(packet, 68, plain, nonce, kInit);
    sodium_memzero(plain.data(), plain.size());

    if (packet.size() > kMaxUdpDatagramBytes) {
        return std::nullopt;
    }
    return packet;
}

std::optional<CookieChallengePacket> parseCookieChallenge(std::span<const uint8_t> packet) {
    if (packet.size() != 68 ||
        packet[0] != static_cast<uint8_t>(PacketType::CookieChallenge) ||
        packet[2] != kProtoVersion) {
        return std::nullopt;
    }
    CookieChallengePacket out;
    std::memcpy(out.echoEClientPub.data(), packet.data() + 4, 32);
    std::memcpy(out.cookie.data(), packet.data() + 36, 32);
    return out;
}

std::optional<ServerHelloData> parseServerHello(std::span<const uint8_t> packet,
                                                const Key32& eClientPriv,
                                                const Key32& eClientPub,
                                                const Key32& dhEs,
                                                const Key32& serverStaticPub,
                                                const Key32& clientSignPub,
                                                SessionKeys& outKeys) {
    ensureCryptoInit();
    constexpr size_t kAadLen = 72;
    if (packet.size() < kAadLen + kAeadTagLen) {
        return std::nullopt;
    }
    if (packet[0] != static_cast<uint8_t>(PacketType::ServerHello) || packet[2] != kProtoVersion) {
        return std::nullopt;
    }

    ServerHelloData out;
    out.accepted = (packet[1] & 0x01) != 0;
    out.sessionId = util::readU32BE(packet.data() + 4);
    std::memcpy(out.eServerPub.data(), packet.data() + 8, 32);
    std::memcpy(out.echoEClientPub.data(), packet.data() + 40, 32);

    if (sodium_memcmp(out.echoEClientPub.data(), eClientPub.data(), 32) != 0) {
        return std::nullopt;
    }

    auto dhEe = computeX25519Shared(eClientPriv, out.eServerPub);
    if (!dhEe) {
        return std::nullopt;
    }

    SessionKeys keys = deriveSessionKeys(*dhEe, dhEs, eClientPub, out.eServerPub,
                                         serverStaticPub, clientSignPub, out.sessionId);

    const std::array<uint8_t, 12> nonce = {0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    auto plainOpt = aeadDecrypt(packet.subspan(0, kAadLen), packet.subspan(kAadLen), nonce, keys.kS2c);
    if (!plainOpt) {
        return std::nullopt;
    }

    const auto& plain = *plainOpt;
    // Minimum ServerHelloInner: 2+4+8+4+4+32+8+1 = 63 bytes
    if (plain.size() < 63) {
        return std::nullopt;
    }
    size_t pos = 0;
    out.statusCode = util::readU16BE(plain.data() + pos); pos += 2;
    out.selfUserId = util::readU32BE(plain.data() + pos); pos += 4;
    out.selfPermissions = util::readU64BE(plain.data() + pos); pos += 8;
    out.assignedRoomId = util::readU32BE(plain.data() + pos); pos += 4;
    out.keyEpoch = util::readU32BE(plain.data() + pos); pos += 4;
    std::memcpy(out.roomKey.data(), plain.data() + pos, 32); pos += 32;
    out.serverTimeMs = util::readU64BE(plain.data() + pos); pos += 8;
    const uint8_t reasonLen = plain[pos++];
    if (pos + reasonLen != plain.size()) {
        return std::nullopt;
    }
    out.reason.assign(reinterpret_cast<const char*>(plain.data() + pos), reasonLen);

    outKeys = keys;
    return out;
}

std::vector<uint8_t> buildControlPacket(const ControlPacketData& data, Direction dir, const Key32& key) {
    ensureCryptoInit();
    constexpr size_t kAadLen = 14;
    std::vector<uint8_t> packet;
    packet.reserve(kAadLen + 15 + data.cmdPayload.size() + kAeadTagLen);

    packet.push_back(static_cast<uint8_t>(PacketType::Control));
    packet.push_back(data.flags);
    util::writeU32BE(packet, data.sessionId);
    util::writeU64BE(packet, data.wireSeq);

    std::vector<uint8_t> plain;
    plain.reserve(15 + data.cmdPayload.size());
    util::writeU32BE(plain, data.ackReliableSeq);
    util::writeU32BE(plain, data.ackBitmap);
    util::writeU32BE(plain, data.reliableSeq);
    plain.push_back(static_cast<uint8_t>(data.cmdType));
    util::writeU16BE(plain, static_cast<uint16_t>(data.cmdPayload.size()));
    plain.insert(plain.end(), data.cmdPayload.begin(), data.cmdPayload.end());

    const auto nonce = makeDirSeqNonce(static_cast<uint8_t>(PacketType::Control), dir, data.wireSeq);
    aeadEncryptAppend(packet, kAadLen, plain, nonce, key);
    return packet;
}

std::optional<ControlPacketData> parseControlPacket(std::span<const uint8_t> packet, Direction dir, const Key32& key) {
    ensureCryptoInit();
    constexpr size_t kAadLen = 14;
    if (packet.size() < kAadLen + 15 + kAeadTagLen ||
        packet[0] != static_cast<uint8_t>(PacketType::Control)) {
        return std::nullopt;
    }

    ControlPacketData out;
    out.flags = packet[1];
    out.sessionId = util::readU32BE(packet.data() + 2);
    out.wireSeq = util::readU64BE(packet.data() + 6);

    const auto nonce = makeDirSeqNonce(static_cast<uint8_t>(PacketType::Control), dir, out.wireSeq);
    auto plainOpt = aeadDecrypt(packet.subspan(0, kAadLen), packet.subspan(kAadLen), nonce, key);
    if (!plainOpt || plainOpt->size() < 15) {
        return std::nullopt;
    }
    const auto& plain = *plainOpt;
    out.ackReliableSeq = util::readU32BE(plain.data() + 0);
    out.ackBitmap = util::readU32BE(plain.data() + 4);
    out.reliableSeq = util::readU32BE(plain.data() + 8);
    out.cmdType = static_cast<CmdType>(plain[12]);
    const uint16_t payloadLen = util::readU16BE(plain.data() + 13);
    if (15u + payloadLen != plain.size()) {
        return std::nullopt;
    }
    out.cmdPayload.assign(plain.begin() + 15, plain.end());
    return out;
}

std::vector<uint8_t> buildRoamPacket(const RoamPacketData& data, Direction dir, const Key32& key) {
    ensureCryptoInit();
    constexpr size_t kAadLen = 14;
    std::vector<uint8_t> packet;
    packet.reserve(kAadLen + 16 + kAeadTagLen);

    const uint8_t ptype = static_cast<uint8_t>(data.type);
    packet.push_back(ptype);
    packet.push_back(0x00);
    util::writeU32BE(packet, data.sessionId);
    util::writeU64BE(packet, data.wireSeq);

    std::vector<uint8_t> plain;
    plain.reserve(16);
    util::writeU64BE(plain, data.clientSendTimeUs);
    util::writeU64BE(plain, data.challengeToken);

    const auto nonce = makeDirSeqNonce(ptype, dir, data.wireSeq);
    aeadEncryptAppend(packet, kAadLen, plain, nonce, key);
    return packet;
}

std::optional<RoamPacketData> parseRoamPacket(std::span<const uint8_t> packet, Direction dir, const Key32& key) {
    ensureCryptoInit();
    constexpr size_t kAadLen = 14;
    if (packet.size() != kAadLen + 16 + kAeadTagLen) {
        return std::nullopt;
    }
    const uint8_t ptype = packet[0];
    if (ptype != static_cast<uint8_t>(PacketType::RoamPing) &&
        ptype != static_cast<uint8_t>(PacketType::RoamPong)) {
        return std::nullopt;
    }
    RoamPacketData out;
    out.type = static_cast<PacketType>(ptype);
    out.sessionId = util::readU32BE(packet.data() + 2);
    out.wireSeq = util::readU64BE(packet.data() + 6);

    const auto nonce = makeDirSeqNonce(ptype, dir, out.wireSeq);
    auto plainOpt = aeadDecrypt(packet.subspan(0, kAadLen), packet.subspan(kAadLen), nonce, key);
    if (!plainOpt || plainOpt->size() != 16) {
        return std::nullopt;
    }
    out.clientSendTimeUs = util::readU64BE(plainOpt->data() + 0);
    out.challengeToken = util::readU64BE(plainOpt->data() + 8);
    return out;
}

std::vector<uint8_t> buildKeepAlivePacket(const KeepAlivePacketData& data, Direction dir, const Key32& key) {
    ensureCryptoInit();
    constexpr size_t kAadLen = 14;
    std::vector<uint8_t> packet;
    packet.reserve(kAadLen + 8 + kAeadTagLen);

    packet.push_back(static_cast<uint8_t>(PacketType::KeepAlive));
    packet.push_back(0x00);
    util::writeU32BE(packet, data.sessionId);
    util::writeU64BE(packet, data.wireSeq);

    std::vector<uint8_t> plain;
    plain.reserve(8);
    util::writeU64BE(plain, data.timestampMs);

    const auto nonce = makeDirSeqNonce(static_cast<uint8_t>(PacketType::KeepAlive), dir, data.wireSeq);
    aeadEncryptAppend(packet, kAadLen, plain, nonce, key);
    return packet;
}

std::optional<KeepAlivePacketData> parseKeepAlivePacket(std::span<const uint8_t> packet, Direction dir, const Key32& key) {
    ensureCryptoInit();
    constexpr size_t kAadLen = 14;
    if (packet.size() != kAadLen + 8 + kAeadTagLen ||
        packet[0] != static_cast<uint8_t>(PacketType::KeepAlive)) {
        return std::nullopt;
    }
    KeepAlivePacketData out;
    out.sessionId = util::readU32BE(packet.data() + 2);
    out.wireSeq = util::readU64BE(packet.data() + 6);

    const auto nonce = makeDirSeqNonce(static_cast<uint8_t>(PacketType::KeepAlive), dir, out.wireSeq);
    auto plainOpt = aeadDecrypt(packet.subspan(0, kAadLen), packet.subspan(kAadLen), nonce, key);
    if (!plainOpt || plainOpt->size() != 8) {
        return std::nullopt;
    }
    out.timestampMs = util::readU64BE(plainOpt->data());
    return out;
}

std::optional<std::vector<uint8_t>> buildVoicePacket(const VoicePacketData& data, const Key32& roomKey) {
    ensureCryptoInit();
    constexpr size_t kAadLen = 22;

    uint8_t flags = static_cast<uint8_t>(data.radioPreset) & VoiceFlags::RadioPresetMask;
    if (data.dtx) flags |= VoiceFlags::Dtx;
    if (data.piggyback) flags |= VoiceFlags::Piggyback;
    if (data.whisper) flags |= VoiceFlags::Whisper;

    std::vector<uint8_t> plain;
    if (!data.piggyback) {
        plain = data.currentOpusFrame;
    } else {
        plain.reserve(2 + data.currentOpusFrame.size() + data.prevOpusFrame.size());
        util::writeU16BE(plain, static_cast<uint16_t>(data.currentOpusFrame.size()));
        plain.insert(plain.end(), data.currentOpusFrame.begin(), data.currentOpusFrame.end());
        plain.insert(plain.end(), data.prevOpusFrame.begin(), data.prevOpusFrame.end());
    }

    if (kAadLen + plain.size() + kAeadTagLen > kMaxUdpDatagramBytes) {
        return std::nullopt;
    }

    std::vector<uint8_t> packet;
    packet.reserve(kAadLen + plain.size() + kAeadTagLen);
    packet.push_back(static_cast<uint8_t>(PacketType::Voice));
    packet.push_back(flags);
    util::writeU32BE(packet, data.sessionId);
    util::writeU32BE(packet, data.senderUserId);
    util::writeU32BE(packet, data.roomId);
    util::writeU32BE(packet, data.keyEpoch);
    util::writeU32BE(packet, data.voiceSeq);

    const auto nonce = makeVoiceNonce(data.senderUserId, data.voiceSeq);
    aeadEncryptAppend(packet, kAadLen, plain, nonce, roomKey);
    return packet;
}

std::optional<VoiceHeaderPeek> peekVoiceHeader(std::span<const uint8_t> packet) {
    if (packet.size() < 22 + kAeadTagLen || packet[0] != static_cast<uint8_t>(PacketType::Voice)) {
        return std::nullopt;
    }
    VoiceHeaderPeek h;
    h.flags = packet[1];
    h.sessionId = util::readU32BE(packet.data() + 2);
    h.senderUserId = util::readU32BE(packet.data() + 6);
    h.roomId = util::readU32BE(packet.data() + 10);
    h.keyEpoch = util::readU32BE(packet.data() + 14);
    h.voiceSeq = util::readU32BE(packet.data() + 18);
    return h;
}

std::optional<VoicePacketData> parseVoicePacket(std::span<const uint8_t> packet, const Key32& roomKey) {
    ensureCryptoInit();
    constexpr size_t kAadLen = 22;
    auto h = peekVoiceHeader(packet);
    if (!h) {
        return std::nullopt;
    }

    const auto nonce = makeVoiceNonce(h->senderUserId, h->voiceSeq);
    auto plainOpt = aeadDecrypt(packet.subspan(0, kAadLen), packet.subspan(kAadLen), nonce, roomKey);
    if (!plainOpt) {
        return std::nullopt;
    }

    VoicePacketData out;
    out.radioPreset = static_cast<RadioPreset>(h->flags & VoiceFlags::RadioPresetMask);
    out.dtx = (h->flags & VoiceFlags::Dtx) != 0;
    out.piggyback = (h->flags & VoiceFlags::Piggyback) != 0;
    out.whisper = (h->flags & VoiceFlags::Whisper) != 0;
    out.sessionId = h->sessionId;
    out.senderUserId = h->senderUserId;
    out.roomId = h->roomId;
    out.keyEpoch = h->keyEpoch;
    out.voiceSeq = h->voiceSeq;

    const auto& plain = *plainOpt;
    if (!out.piggyback) {
        out.currentOpusFrame = plain;
    } else {
        if (plain.size() < 2) {
            return std::nullopt;
        }
        const uint16_t curLen = util::readU16BE(plain.data());
        if (2u + curLen > plain.size()) {
            return std::nullopt;
        }
        out.currentOpusFrame.assign(plain.begin() + 2, plain.begin() + 2 + curLen);
        out.prevOpusFrame.assign(plain.begin() + 2 + curLen, plain.end());
    }
    return out;
}

// -----------------------------------------------------------------------------
// Control command payload codecs
// -----------------------------------------------------------------------------

ChatValidationResult validateChatMessageText(std::string_view text, std::string* errorReason) {
    if (text.empty()) {
        if (errorReason) {
            *errorReason = "Chat message must not be empty";
        }
        return ChatValidationResult::EmptyOrWhitespace;
    }
    if (text.size() > kMaxChatMessageBytes) {
        if (errorReason) {
            *errorReason = "Chat message exceeds 1024 UTF-8 bytes limit";
        }
        return ChatValidationResult::TooLong;
    }

    bool hasNonWhitespace = false;
    size_t i = 0;
    while (i < text.size()) {
        const uint8_t b0 = static_cast<uint8_t>(text[i]);
        uint32_t cp = 0;
        if (b0 < 0x80u) {
            if (b0 < 0x20u && b0 != '\n' && b0 != '\t') {
                if (errorReason) {
                    *errorReason = "Chat message contains forbidden control characters";
                }
                return ChatValidationResult::ForbiddenControlChar;
            }
            cp = b0;
            i += 1;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= text.size()) {
                if (errorReason) {
                    *errorReason = "Chat message contains invalid UTF-8";
                }
                return ChatValidationResult::InvalidUtf8;
            }
            const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
            if ((b1 & 0xC0u) != 0x80u) {
                if (errorReason) {
                    *errorReason = "Chat message contains invalid UTF-8";
                }
                return ChatValidationResult::InvalidUtf8;
            }
            cp = (static_cast<uint32_t>(b0 & 0x1Fu) << 6) | static_cast<uint32_t>(b1 & 0x3Fu);
            i += 2;
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (i + 2 >= text.size()) {
                if (errorReason) {
                    *errorReason = "Chat message contains invalid UTF-8";
                }
                return ChatValidationResult::InvalidUtf8;
            }
            const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(text[i + 2]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u ||
                (b0 == 0xE0u && b1 < 0xA0u) ||
                (b0 == 0xEDu && b1 >= 0xA0u)) {
                if (errorReason) {
                    *errorReason = "Chat message contains invalid UTF-8";
                }
                return ChatValidationResult::InvalidUtf8;
            }
            cp = (static_cast<uint32_t>(b0 & 0x0Fu) << 12) |
                 (static_cast<uint32_t>(b1 & 0x3Fu) << 6) |
                 static_cast<uint32_t>(b2 & 0x3Fu);
            i += 3;
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (i + 3 >= text.size()) {
                if (errorReason) {
                    *errorReason = "Chat message contains invalid UTF-8";
                }
                return ChatValidationResult::InvalidUtf8;
            }
            const uint8_t b1 = static_cast<uint8_t>(text[i + 1]);
            const uint8_t b2 = static_cast<uint8_t>(text[i + 2]);
            const uint8_t b3 = static_cast<uint8_t>(text[i + 3]);
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u ||
                (b0 == 0xF0u && b1 < 0x90u) ||
                (b0 == 0xF4u && b1 > 0x8Fu)) {
                if (errorReason) {
                    *errorReason = "Chat message contains invalid UTF-8";
                }
                return ChatValidationResult::InvalidUtf8;
            }
            cp = (static_cast<uint32_t>(b0 & 0x07u) << 18) |
                 (static_cast<uint32_t>(b1 & 0x3Fu) << 12) |
                 (static_cast<uint32_t>(b2 & 0x3Fu) << 6) |
                 static_cast<uint32_t>(b3 & 0x3Fu);
            i += 4;
        } else {
            if (errorReason) {
                *errorReason = "Chat message contains invalid UTF-8";
            }
            return ChatValidationResult::InvalidUtf8;
        }

        if (!isUnicodeWhitespace(cp)) {
            hasNonWhitespace = true;
        }
    }

    if (!hasNonWhitespace) {
        if (errorReason) {
            *errorReason = "Chat message must not be empty";
        }
        return ChatValidationResult::EmptyOrWhitespace;
    }

    if (errorReason) {
        errorReason->clear();
    }
    return ChatValidationResult::Valid;
}

std::vector<uint8_t> encodeCmdRoomJoin(uint32_t targetRoomId) {
    std::vector<uint8_t> out;
    out.reserve(4);
    util::writeU32BE(out, targetRoomId);
    return out;
}

std::vector<uint8_t> encodeCmdRoomCreate(uint32_t parentId, uint32_t maxUsers, bool isPermanent, std::string_view name) {
    const size_t nlen = std::min<size_t>(name.size(), 64);
    std::vector<uint8_t> out;
    out.reserve(10 + nlen);
    util::writeU32BE(out, parentId);
    util::writeU32BE(out, maxUsers);
    out.push_back(isPermanent ? 0x01 : 0x00);
    out.push_back(static_cast<uint8_t>(nlen));
    out.insert(out.end(), name.begin(), name.begin() + static_cast<ptrdiff_t>(nlen));
    return out;
}

std::vector<uint8_t> encodeCmdRoomDelete(uint32_t roomId) {
    std::vector<uint8_t> out;
    out.reserve(4);
    util::writeU32BE(out, roomId);
    return out;
}

std::vector<uint8_t> encodeCmdUserStateUpdate(uint8_t updateMask, uint8_t stateFlags, std::string_view nickname) {
    const size_t nlen = std::min<size_t>(nickname.size(), 32);
    std::vector<uint8_t> out;
    out.reserve(3 + nlen);
    out.push_back(updateMask);
    out.push_back(stateFlags);
    out.push_back(static_cast<uint8_t>(nlen));
    out.insert(out.end(), nickname.begin(), nickname.begin() + static_cast<ptrdiff_t>(nlen));
    return out;
}

std::vector<uint8_t> encodeCmdTelemetry(uint16_t clientRxLossPermille, uint64_t clientSendTimeMs) {
    std::vector<uint8_t> out;
    out.reserve(10);
    util::writeU16BE(out, clientRxLossPermille);
    util::writeU64BE(out, clientSendTimeMs);
    return out;
}

std::vector<uint8_t> encodeCmdModAction(uint8_t action, uint32_t targetUserId, uint32_t targetRoomId, std::string_view reason) {
    const size_t rlen = std::min<size_t>(reason.size(), 255);
    std::vector<uint8_t> out;
    out.reserve(10 + rlen);
    out.push_back(action);
    util::writeU32BE(out, targetUserId);
    util::writeU32BE(out, targetRoomId);
    out.push_back(static_cast<uint8_t>(rlen));
    out.insert(out.end(), reason.begin(), reason.begin() + static_cast<ptrdiff_t>(rlen));
    return out;
}

std::vector<uint8_t> encodeCmdInviteCreate(uint32_t roleId, uint32_t maxUses, uint32_t ttlSeconds) {
    std::vector<uint8_t> out;
    out.reserve(12);
    util::writeU32BE(out, roleId);
    util::writeU32BE(out, maxUses);
    util::writeU32BE(out, ttlSeconds);
    return out;
}

std::vector<uint8_t> encodeCmdDisconnect(ErrorCode code, std::string_view reason) {
    const size_t rlen = std::min<size_t>(reason.size(), 255);
    std::vector<uint8_t> out;
    out.reserve(3 + rlen);
    util::writeU16BE(out, static_cast<uint16_t>(code));
    out.push_back(static_cast<uint8_t>(rlen));
    out.insert(out.end(), reason.begin(), reason.begin() + static_cast<ptrdiff_t>(rlen));
    return out;
}

std::optional<std::vector<uint8_t>> encodeCmdChatMessage(std::string_view text) {
    if (text.size() < kMinChatMessageBytes || text.size() > kMaxChatMessageBytes) {
        return std::nullopt;
    }
    std::vector<uint8_t> out;
    out.reserve(2 + text.size());
    util::writeU16BE(out, static_cast<uint16_t>(text.size()));
    out.insert(out.end(), text.begin(), text.end());
    return out;
}

std::optional<std::vector<uint8_t>> encodeCmdChatMessageS2C(uint8_t flags, uint32_t roomId, const ChatMessage& msg) {
    const uint8_t wireFlags = msg.isSystem ? static_cast<uint8_t>(flags | ChatFlags::IsSystem) : flags;
    const bool hasSysData = (wireFlags & ChatFlags::HasSystemData) != 0;
    if (hasSysData && (wireFlags & ChatFlags::IsSystem) == 0) {
        return std::nullopt;
    }
    if (msg.senderNick.size() > kMaxNicknameBytes) {
        return std::nullopt;
    }
    const size_t maxTextLen = hasSysData ? kMaxSystemEventTextBytes : kMaxChatMessageBytes;
    if (msg.text.size() < kMinChatMessageBytes || msg.text.size() > maxTextLen) {
        return std::nullopt;
    }
    if (hasSysData) {
        if (msg.systemEvent.actorNick.size() > kMaxNicknameBytes ||
            msg.systemEvent.targetNick.size() > kMaxNicknameBytes ||
            msg.systemEvent.roomName.size() > kMaxRoomNameBytes ||
            msg.systemEvent.fromRoomName.size() > kMaxRoomNameBytes ||
            msg.systemEvent.toRoomName.size() > kMaxRoomNameBytes) {
            return std::nullopt;
        }
    }

    const size_t baseLen = 20 + msg.senderNick.size() + msg.text.size();
    size_t totalLen = baseLen;
    if (hasSysData) {
        totalLen += 7 + msg.systemEvent.actorNick.size() + msg.systemEvent.targetNick.size() +
                    msg.systemEvent.roomName.size() + msg.systemEvent.fromRoomName.size() +
                    msg.systemEvent.toRoomName.size();
        if (totalLen > kMaxChatPayloadBytes) {
            return std::nullopt;
        }
    }

    std::vector<uint8_t> out;
    out.reserve(totalLen);
    out.push_back(wireFlags);
    util::writeU32BE(out, roomId);
    util::writeU32BE(out, msg.senderId);
    util::writeU64BE(out, msg.timestampMs);
    appendLen8Str(out, msg.senderNick);
    util::writeU16BE(out, static_cast<uint16_t>(msg.text.size()));
    out.insert(out.end(), msg.text.begin(), msg.text.end());

    if (hasSysData) {
        out.push_back(static_cast<uint8_t>(msg.systemEvent.eventType));
        out.push_back(msg.systemEvent.flag ? 0x01 : 0x00);
        appendLen8Str(out, msg.systemEvent.actorNick);
        appendLen8Str(out, msg.systemEvent.targetNick);
        appendLen8Str(out, msg.systemEvent.roomName);
        appendLen8Str(out, msg.systemEvent.fromRoomName);
        appendLen8Str(out, msg.systemEvent.toRoomName);
    }
    return out;
}

std::optional<RoomListChunk> decodeCmdRoomList(std::span<const uint8_t> payload) {
    if (payload.size() < 4) return std::nullopt;
    RoomListChunk out;
    out.chunkIndex = payload[0];
    out.totalChunks = payload[1];
    const uint16_t count = util::readU16BE(payload.data() + 2);
    size_t pos = 4;
    out.rooms.reserve(count);
    for (uint16_t i = 0; i < count; ++i) {
        RoomInfo r;
        if (!readRoomRecord(payload, pos, r)) return std::nullopt;
        out.rooms.push_back(std::move(r));
    }
    if (pos != payload.size()) return std::nullopt;
    return out;
}

std::optional<UserListChunk> decodeCmdUserList(std::span<const uint8_t> payload) {
    if (payload.size() < 4) return std::nullopt;
    UserListChunk out;
    out.chunkIndex = payload[0];
    out.totalChunks = payload[1];
    const uint16_t count = util::readU16BE(payload.data() + 2);
    size_t pos = 4;
    out.users.reserve(count);
    for (uint16_t i = 0; i < count; ++i) {
        if (pos + 4 > payload.size()) return std::nullopt;
        UserInfo u;
        u.id = util::readU32BE(payload.data() + pos); pos += 4;
        if (!readUserRecordWithoutId(payload, pos, u)) return std::nullopt;
        out.users.push_back(std::move(u));
    }
    if (pos != payload.size()) return std::nullopt;
    return out;
}

std::optional<RoomJoinBroadcast> decodeCmdRoomJoin(std::span<const uint8_t> payload) {
    if (payload.size() != 8) return std::nullopt;
    RoomJoinBroadcast out;
    out.userId = util::readU32BE(payload.data());
    out.roomId = util::readU32BE(payload.data() + 4);
    return out;
}

std::optional<RoomInfo> decodeCmdRoomCreateResponse(std::span<const uint8_t> payload) {
    RoomInfo r;
    size_t pos = 0;
    if (!readRoomRecord(payload, pos, r) || pos != payload.size()) return std::nullopt;
    return r;
}

std::optional<uint32_t> decodeCmdRoomDelete(std::span<const uint8_t> payload) {
    if (payload.size() != 4) return std::nullopt;
    return util::readU32BE(payload.data());
}

std::optional<RoomRekeyNotice> decodeCmdRoomRekey(std::span<const uint8_t> payload) {
    if (payload.size() != 40) return std::nullopt;
    RoomRekeyNotice out;
    out.roomId = util::readU32BE(payload.data());
    out.keyEpoch = util::readU32BE(payload.data() + 4);
    std::memcpy(out.roomKey.data(), payload.data() + 8, 32);
    return out;
}

std::optional<UserStateEvent> decodeCmdUserStateEvent(std::span<const uint8_t> payload) {
    if (payload.size() < 5) return std::nullopt;
    UserStateEvent out;
    out.eventKind = payload[0];
    out.user.id = util::readU32BE(payload.data() + 1);
    size_t pos = 5;
    if (out.eventKind != 3) {
        if (!readUserRecordWithoutId(payload, pos, out.user)) {
            return std::nullopt;
        }
    }
    if (pos != payload.size()) return std::nullopt;
    return out;
}

std::optional<TelemetryResponse> decodeCmdTelemetryResponse(std::span<const uint8_t> payload) {
    if (payload.size() != 18) return std::nullopt;
    TelemetryResponse out;
    out.serverRxLossPermille = util::readU16BE(payload.data());
    out.echoClientSendTimeMs = util::readU64BE(payload.data() + 2);
    out.serverTimeMs = util::readU64BE(payload.data() + 10);
    return out;
}

std::optional<std::string> decodeCmdInviteCreateResponse(std::span<const uint8_t> payload) {
    if (payload.size() < 2) return std::nullopt;
    const uint16_t len = util::readU16BE(payload.data());
    if (2u + len != payload.size()) return std::nullopt;
    return std::string(reinterpret_cast<const char*>(payload.data() + 2), len);
}

std::optional<CmdErrorData> decodeCmdError(std::span<const uint8_t> payload) {
    if (payload.size() < 4) return std::nullopt;
    CmdErrorData out;
    out.code = mapProtocolErrorCode(util::readU16BE(payload.data()));
    const uint16_t len = util::readU16BE(payload.data() + 2);
    if (4u + len != payload.size()) return std::nullopt;
    out.details.assign(reinterpret_cast<const char*>(payload.data() + 4), len);
    return out;
}

std::optional<CmdDisconnectData> decodeCmdDisconnect(std::span<const uint8_t> payload) {
    if (payload.size() < 3) return std::nullopt;
    CmdDisconnectData out;
    out.code = mapProtocolErrorCode(util::readU16BE(payload.data()));
    const uint8_t len = payload[2];
    if (3u + len != payload.size()) return std::nullopt;
    out.reason.assign(reinterpret_cast<const char*>(payload.data() + 3), len);
    return out;
}

std::optional<ChatMessageNotice> decodeCmdChatMessage(std::span<const uint8_t> payload) {
    // Flags(1) | RoomID(4) | SenderUserID(4) | TimestampMs(8) | NickLen(1) | Nick | TextLen(2) | Text [+ SystemEventBlock]
    if (payload.size() < 21 || payload.size() > kMaxChatPayloadBytes) {
        return std::nullopt;
    }
    ChatMessageNotice out;
    out.flags = payload[0];
    const bool isSystem = (out.flags & ChatFlags::IsSystem) != 0;
    const bool hasSysData = (out.flags & ChatFlags::HasSystemData) != 0;
    if (hasSysData && !isSystem) {
        return std::nullopt;
    }

    out.roomId = util::readU32BE(payload.data() + 1);
    out.message.senderId = util::readU32BE(payload.data() + 5);
    out.message.timestampMs = util::readU64BE(payload.data() + 9);
    const uint8_t nickLen = payload[17];
    if (nickLen > kMaxNicknameBytes || 18u + nickLen + 2u > payload.size()) {
        return std::nullopt;
    }
    size_t pos = 18;
    out.message.senderNick.assign(reinterpret_cast<const char*>(payload.data() + pos), nickLen);
    pos += nickLen;

    const uint16_t textLen = util::readU16BE(payload.data() + pos);
    pos += 2;
    const size_t maxTextLen = hasSysData ? kMaxSystemEventTextBytes : kMaxChatMessageBytes;
    if (textLen < kMinChatMessageBytes || textLen > maxTextLen || pos + textLen > payload.size()) {
        return std::nullopt;
    }
    out.message.text.assign(reinterpret_cast<const char*>(payload.data() + pos), textLen);
    pos += textLen;
    out.message.isSystem = isSystem;

    if (hasSysData) {
        if (pos + 2 > payload.size()) {
            return std::nullopt;
        }
        const uint8_t rawEventType = payload[pos++];
        const uint8_t flagByte = payload[pos++];
        if (flagByte > 1) {
            return std::nullopt;
        }
        out.message.systemEvent.eventType =
            (rawEventType <= static_cast<uint8_t>(SystemEventType::UserBanned))
                ? static_cast<SystemEventType>(rawEventType)
                : SystemEventType::None;
        out.message.systemEvent.flag = (flagByte == 1);

        if (!readLen8Str(payload, pos, kMaxNicknameBytes, out.message.systemEvent.actorNick) ||
            !readLen8Str(payload, pos, kMaxNicknameBytes, out.message.systemEvent.targetNick) ||
            !readLen8Str(payload, pos, kMaxRoomNameBytes, out.message.systemEvent.roomName) ||
            !readLen8Str(payload, pos, kMaxRoomNameBytes, out.message.systemEvent.fromRoomName) ||
            !readLen8Str(payload, pos, kMaxRoomNameBytes, out.message.systemEvent.toRoomName)) {
            return std::nullopt;
        }
    }

    if (pos != payload.size()) {
        return std::nullopt;
    }
    return out;
}

} // namespace kvp::net
