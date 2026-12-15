#include <catch2/catch_test_macros.hpp>

#include "core/ByteOrder.h"
#include "core/VoiceCoreEngineImpl.h"
#include "net/KvpCrypto.h"

#include <sodium.h>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace kvp;
using namespace kvp::net;

namespace {

std::vector<uint8_t> buildChatTestServerHello(std::span<const uint8_t> clientHelloPkt,
                                              const Key32& serverStaticPriv,
                                              const Key32& serverStaticPub,
                                              SessionKeys* outKeys,
                                              uint32_t sessionId = 0x24681357u,
                                              uint32_t selfUserId = 7u,
                                              uint32_t assignedRoomId = 1u) {
    REQUIRE(clientHelloPkt.size() >= 68 + 16);
    Key32 eClientPub{};
    std::memcpy(eClientPub.data(), clientHelloPkt.data() + 4, 32);

    auto dhEs = computeX25519Shared(serverStaticPriv, eClientPub);
    REQUIRE(dhEs.has_value());
    const Key32 kInit = deriveKInit(*dhEs, eClientPub, serverStaticPub);

    const std::array<uint8_t, 12> chNonce = {0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    std::vector<uint8_t> chPlain(clientHelloPkt.size() - 68 - 16);
    unsigned long long chPlainLen = 0;
    REQUIRE(crypto_aead_chacha20poly1305_ietf_decrypt(
                chPlain.data(), &chPlainLen, nullptr,
                clientHelloPkt.data() + 68, clientHelloPkt.size() - 68,
                clientHelloPkt.data(), 68,
                chNonce.data(), kInit.data()) == 0);
    REQUIRE(chPlainLen >= 32);

    Key32 clientSignPub{};
    std::memcpy(clientSignPub.data(), chPlain.data(), 32);

    auto [eServerPub, eServerPriv] = generateX25519Keypair();
    auto dhEe = computeX25519Shared(eServerPriv, eClientPub);
    REQUIRE(dhEe.has_value());

    const SessionKeys keys = deriveSessionKeys(
        *dhEe, *dhEs, eClientPub, eServerPub, serverStaticPub, clientSignPub, sessionId);
    if (outKeys) {
        *outKeys = keys;
    }

    std::vector<uint8_t> pkt;
    pkt.reserve(72 + 64 + 16);
    pkt.push_back(static_cast<uint8_t>(PacketType::ServerHello));
    pkt.push_back(0x01); // accepted
    pkt.push_back(kProtoVersion);
    pkt.push_back(0x00);
    util::writeU32BE(pkt, sessionId);
    pkt.insert(pkt.end(), eServerPub.begin(), eServerPub.end());
    pkt.insert(pkt.end(), eClientPub.begin(), eClientPub.end());

    std::vector<uint8_t> inner;
    util::writeU16BE(inner, 0u); // statusCode
    util::writeU32BE(inner, selfUserId);
    util::writeU64BE(inner, 127ull);
    util::writeU32BE(inner, assignedRoomId);
    util::writeU32BE(inner, 1u); // keyEpoch
    Key32 roomKey{};
    roomKey.fill(0x33);
    inner.insert(inner.end(), roomKey.begin(), roomKey.end());
    util::writeU64BE(inner, 1795866515000ULL);
    inner.push_back(0x00); // reasonLen = 0

    const std::array<uint8_t, 12> shNonce = {0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    const size_t offset = pkt.size();
    pkt.resize(offset + inner.size() + 16);
    unsigned long long cLen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(
        pkt.data() + offset, &cLen,
        inner.data(), inner.size(),
        pkt.data(), 72,
        nullptr, shNonce.data(), keys.kS2c.data());
    pkt.resize(offset + static_cast<size_t>(cLen));
    return pkt;
}

class ChatTestListener final : public IVoiceCoreListener {
public:
    void onConnectionStateChanged(ConnectionState st) override {
        std::lock_guard<std::mutex> lock(mu);
        states.push_back(st);
        cv.notify_all();
    }
    void onError(ErrorCode code, const std::string& details) override {
        std::lock_guard<std::mutex> lock(mu);
        errors.emplace_back(code, details);
        cv.notify_all();
    }
    void onServerWelcome(uint32_t uid, uint64_t) override {
        std::lock_guard<std::mutex> lock(mu);
        welcomedUserId = uid;
        cv.notify_all();
    }
    void onRoomListUpdated(const std::vector<RoomInfo>&) override {}
    void onUserListUpdated(const std::vector<UserInfo>&) override {}
    void onUserJoined(const UserInfo&) override {}
    void onUserLeft(uint32_t) override {}
    void onUserUpdated(const UserInfo&) override {}
    void onUserSpeakingChanged(uint32_t, bool, RadioPreset) override {}
    void onChatMessage(const ChatMessage& msg) override {
        std::lock_guard<std::mutex> lock(mu);
        chatMessages.push_back(msg);
        cv.notify_all();
    }
    void onInputLevelMeter(float, bool) override {}
    void onTelemetryUpdated(const NetworkTelemetry&) override {}
    void onInviteCreated(const std::string&) override {}
    void onAudioDevicesChanged() override {}

    std::mutex mu;
    std::condition_variable cv;
    uint32_t welcomedUserId = 0;
    std::vector<ConnectionState> states;
    std::vector<std::pair<ErrorCode, std::string>> errors;
    std::vector<ChatMessage> chatMessages;
};

} // namespace

TEST_CASE("CR-005 / CR-006: Chat validation, C2S/S2C wire codecs, SystemEventBlock, and edge cases", "[net][chat][cr-005][cr-006]") {
    SECTION("validateChatMessageText enforces UTF-8, whitespace, control-chars, and 1..1024 byte bounds") {
        std::string reason;
        CHECK(validateChatMessageText("x", &reason) == ChatValidationResult::Valid);
        CHECK(reason.empty());

        const std::string maxAscii(kMaxChatMessageBytes, 'A');
        CHECK(validateChatMessageText(maxAscii, &reason) == ChatValidationResult::Valid);

        // Multi-byte UTF-8 exactly 1024 bytes (256 * 4-byte emoji)
        std::string maxUtf8;
        maxUtf8.reserve(1024);
        for (int i = 0; i < 256; ++i) {
            maxUtf8 += "\xF0\x9F\x9A\x80";
        }
        REQUIRE(maxUtf8.size() == 1024);
        CHECK(validateChatMessageText(maxUtf8, &reason) == ChatValidationResult::Valid);

        // Allowed control whitespace (\n and \t) alongside non-whitespace content
        CHECK(validateChatMessageText("line1\n\tline2", &reason) == ChatValidationResult::Valid);

        // Empty or whitespace-only
        CHECK(validateChatMessageText("", &reason) == ChatValidationResult::EmptyOrWhitespace);
        CHECK(validateChatMessageText("   \t\n  ", &reason) == ChatValidationResult::EmptyOrWhitespace);
        CHECK(validateChatMessageText("\xC2\xA0\xE2\x80\x83\xE3\x80\x80", &reason) ==
              ChatValidationResult::EmptyOrWhitespace);

        // Oversized (> 1024 bytes)
        CHECK(validateChatMessageText(std::string(1025, 'B'), &reason) == ChatValidationResult::TooLong);
        CHECK_FALSE(reason.empty());

        // Forbidden control chars (< 0x20 except \n and \t)
        CHECK(validateChatMessageText(std::string("hi\0there", 8), &reason) ==
              ChatValidationResult::ForbiddenControlChar);
        CHECK(validateChatMessageText("   \t\n\r  ", &reason) == ChatValidationResult::ForbiddenControlChar);
        CHECK(validateChatMessageText("hi\rthere", &reason) == ChatValidationResult::ForbiddenControlChar);
        CHECK(validateChatMessageText("hi\x01there", &reason) == ChatValidationResult::ForbiddenControlChar);
        CHECK(validateChatMessageText("hi\x1Fthere", &reason) == ChatValidationResult::ForbiddenControlChar);

        // Invalid UTF-8 sequences (lone continuation, truncated, overlong, surrogate)
        CHECK(validateChatMessageText("\x80", &reason) == ChatValidationResult::InvalidUtf8);
        CHECK(validateChatMessageText("\xD0", &reason) == ChatValidationResult::InvalidUtf8);
        CHECK(validateChatMessageText("\xE0\x80\x80", &reason) == ChatValidationResult::InvalidUtf8);
        CHECK(validateChatMessageText("\xED\xA0\x80", &reason) == ChatValidationResult::InvalidUtf8);
        CHECK(validateChatMessageText("\xF4\x90\x80\x80", &reason) == ChatValidationResult::InvalidUtf8);
    }

    SECTION("encodeCmdChatMessage / encodeCmdChatMessageS2C / decodeCmdChatMessage round-trip and malformed inputs") {
        CHECK_FALSE(encodeCmdChatMessage("").has_value());
        CHECK_FALSE(encodeCmdChatMessage(std::string(kMaxChatMessageBytes + 1, 'Z')).has_value());

        auto c2s = encodeCmdChatMessage("Hello\nChat!");
        REQUIRE(c2s.has_value());
        REQUIRE(c2s->size() == 2 + 11);
        CHECK(util::readU16BE(c2s->data()) == 11);

        ChatMessage userMsg;
        userMsg.senderId = 1001;
        userMsg.senderNick = "AlphaWolf";
        userMsg.text = "Привет, Alpha squad!";
        userMsg.timestampMs = 1795866515500ULL;
        userMsg.isSystem = false;

        auto s2cUser = encodeCmdChatMessageS2C(0x00, 42u, userMsg);
        REQUIRE(s2cUser.has_value());
        auto decUser = decodeCmdChatMessage(*s2cUser);
        REQUIRE(decUser.has_value());
        CHECK(decUser->flags == 0x00);
        CHECK(decUser->roomId == 42u);
        CHECK(decUser->message.senderId == 1001u);
        CHECK(decUser->message.senderNick == "AlphaWolf");
        CHECK(decUser->message.text == userMsg.text);
        CHECK(decUser->message.timestampMs == 1795866515500ULL);
        CHECK_FALSE(decUser->message.isSystem);

        ChatMessage sysMsg;
        sysMsg.senderId = 0;
        sysMsg.senderNick = "";
        sysMsg.text = "Room \"Tactical\" created (permanent)";
        sysMsg.timestampMs = 1795866515999ULL;
        sysMsg.isSystem = true;

        auto s2cSys = encodeCmdChatMessageS2C(ChatFlags::IsSystem, 99u, sysMsg);
        REQUIRE(s2cSys.has_value());
        auto decSys = decodeCmdChatMessage(*s2cSys);
        REQUIRE(decSys.has_value());
        CHECK(decSys->flags == ChatFlags::IsSystem);
        CHECK(decSys->roomId == 99u);
        CHECK(decSys->message.senderId == 0u);
        CHECK(decSys->message.senderNick.empty());
        CHECK(decSys->message.text == sysMsg.text);
        CHECK(decSys->message.timestampMs == 1795866515999ULL);
        CHECK(decSys->message.isSystem);

        // Malformed S2C cases
        CHECK_FALSE(decodeCmdChatMessage(std::vector<uint8_t>(20, 0x00)).has_value());

        auto truncated = *s2cUser;
        truncated.pop_back();
        CHECK_FALSE(decodeCmdChatMessage(truncated).has_value());

        auto trailing = *s2cUser;
        trailing.push_back(0xAA);
        CHECK_FALSE(decodeCmdChatMessage(trailing).has_value());

        auto badNickLen = *s2cUser;
        badNickLen[17] = 33; // > kMaxNicknameBytes (32)
        CHECK_FALSE(decodeCmdChatMessage(badNickLen).has_value());

        // TextLen == 0 must fail
        std::vector<uint8_t> zeroText(20, 0x00);
        CHECK_FALSE(decodeCmdChatMessage(zeroText).has_value());
    }

    SECTION("CR-006 SystemEventBlock round-trip for all SystemEventType values and malformed bounds") {
        struct EventCase {
            SystemEventType type;
            bool flag;
            std::string actorNick;
            std::string targetNick;
            std::string roomName;
            std::string fromRoomName;
            std::string toRoomName;
            std::string fallbackText;
        };

        const std::vector<EventCase> cases = {
            {SystemEventType::None, false, "", "", "", "", "", "Generic untyped event"},
            {SystemEventType::UserJoined, false, "", "AlphaWolf", "Lobby", "", "", "AlphaWolf joined Lobby"},
            {SystemEventType::UserLeft, true, "", "BravoFox", "Штаб", "", "", "BravoFox left Штаб (timed out)"},
            {SystemEventType::UserMovedRoom, false, "Cmdr", "AlphaWolf", "", "Lobby", "Command", "AlphaWolf moved to Command"},
            {SystemEventType::UserMovedRoom, true, "Cmdr", "AlphaWolf", "", "Lobby", "Command", "AlphaWolf joined Command from Lobby"},
            {SystemEventType::UserNickChanged, false, "OldNick", "NewNick", "", "", "", "OldNick changed nickname to NewNick"},
            {SystemEventType::RoomCreated, true, "Командир", "", "Тактика-1", "", "", "Created permanent room \"Тактика-1\""},
            {SystemEventType::RoomDeleted, false, "", "", "TempSquad", "", "", "Room \"TempSquad\" deleted"},
            {SystemEventType::PrioritySpeakerChanged, true, "Commander", "AlphaWolf", "Command", "", "", "AlphaWolf is now Priority Speaker"},
            {SystemEventType::UserKicked, false, "Moderator", "Trooper", "Lobby", "", "", "Trooper was kicked from Lobby by Moderator"},
            {SystemEventType::UserBanned, false, "Admin", "Griefer", "Lobby", "", "", "Griefer was banned from Lobby by Admin"},
        };

        for (size_t idx = 0; idx < cases.size(); ++idx) {
            const auto& c = cases[idx];
            ChatMessage m;
            m.senderId = 0;
            m.senderNick = "";
            m.text = c.fallbackText;
            m.timestampMs = 1795866520000ULL + idx;
            m.isSystem = true;
            m.systemEvent.eventType = c.type;
            m.systemEvent.flag = c.flag;
            m.systemEvent.actorNick = c.actorNick;
            m.systemEvent.targetNick = c.targetNick;
            m.systemEvent.roomName = c.roomName;
            m.systemEvent.fromRoomName = c.fromRoomName;
            m.systemEvent.toRoomName = c.toRoomName;

            auto encoded = encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData,
                                                   static_cast<uint32_t>(10 + idx), m);
            REQUIRE(encoded.has_value());

            auto decoded = decodeCmdChatMessage(*encoded);
            REQUIRE(decoded.has_value());
            CHECK(decoded->flags == (ChatFlags::IsSystem | ChatFlags::HasSystemData));
            CHECK(decoded->roomId == static_cast<uint32_t>(10 + idx));
            CHECK(decoded->message.isSystem == true);
            CHECK(decoded->message.senderId == 0u);
            CHECK(decoded->message.senderNick.empty());
            CHECK(decoded->message.text == c.fallbackText);
            CHECK(decoded->message.timestampMs == 1795866520000ULL + idx);
            CHECK(decoded->message.systemEvent.eventType == c.type);
            CHECK(decoded->message.systemEvent.flag == c.flag);
            CHECK(decoded->message.systemEvent.actorNick == c.actorNick);
            CHECK(decoded->message.systemEvent.targetNick == c.targetNick);
            CHECK(decoded->message.systemEvent.roomName == c.roomName);
            CHECK(decoded->message.systemEvent.fromRoomName == c.fromRoomName);
            CHECK(decoded->message.systemEvent.toRoomName == c.toRoomName);
        }

        // Unknown future EventType falls back to SystemEventType::None while preserving fallback text
        ChatMessage baseSys;
        baseSys.isSystem = true;
        baseSys.text = "Future system event";
        baseSys.timestampMs = 1795866530000ULL;
        baseSys.systemEvent.eventType = SystemEventType::UserJoined;
        baseSys.systemEvent.targetNick = "Scout";
        auto validSysPkt = encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData, 1u, baseSys);
        REQUIRE(validSysPkt.has_value());
        const size_t blockOffset = 20 + baseSys.senderNick.size() + baseSys.text.size();

        {
            auto unknownTypePkt = *validSysPkt;
            unknownTypePkt[blockOffset] = 250;
            auto decUnknown = decodeCmdChatMessage(unknownTypePkt);
            REQUIRE(decUnknown.has_value());
            CHECK(decUnknown->message.isSystem == true);
            CHECK(decUnknown->message.text == "Future system event");
            CHECK(decUnknown->message.systemEvent.eventType == SystemEventType::None);
        }

        // Malformed CR-006 checks:
        // 1) HasSystemData without IsSystem (Flags = 0x02) must fail in encode and decode
        {
            ChatMessage nonSys;
            nonSys.isSystem = false;
            nonSys.text = "not system";
            CHECK_FALSE(encodeCmdChatMessageS2C(ChatFlags::HasSystemData, 1u, nonSys).has_value());

            auto badFlagsPkt = *validSysPkt;
            badFlagsPkt[0] = ChatFlags::HasSystemData;
            CHECK_FALSE(decodeCmdChatMessage(badFlagsPkt).has_value());
        }

        // 2) EventFlag > 1 must fail decode
        {
            auto badEventFlag = *validSysPkt;
            badEventFlag[blockOffset + 1] = 2;
            CHECK_FALSE(decodeCmdChatMessage(badEventFlag).has_value());
        }

        // 3) TextLen > kMaxSystemEventTextBytes (512) with HasSystemData must fail encode and decode
        {
            ChatMessage longSys = baseSys;
            longSys.text.assign(kMaxSystemEventTextBytes, 'A');
            REQUIRE(encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData, 1u, longSys).has_value());

            longSys.text.assign(kMaxSystemEventTextBytes + 1, 'A');
            CHECK_FALSE(encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData, 1u, longSys).has_value());

            // Construct a wire packet with TextLen=513 and Flags=0x03
            ChatMessage longPlain;
            longPlain.isSystem = true;
            longPlain.text.assign(kMaxSystemEventTextBytes + 1, 'A');
            auto rawPlain = encodeCmdChatMessageS2C(ChatFlags::IsSystem, 1u, longPlain);
            REQUIRE(rawPlain.has_value());
            (*rawPlain)[0] = ChatFlags::IsSystem | ChatFlags::HasSystemData;
            rawPlain->insert(rawPlain->end(), {1, 0, 0, 0, 0, 0, 0}); // minimal SystemEventBlock
            CHECK_FALSE(decodeCmdChatMessage(*rawPlain).has_value());
        }

        // 4) Field length bounds: ActorNick/TargetNick <= 32, Room/FromRoom/ToRoom <= 64
        {
            ChatMessage badActor = baseSys;
            badActor.systemEvent.actorNick.assign(kMaxNicknameBytes + 1, 'a');
            CHECK_FALSE(encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData, 1u, badActor).has_value());

            ChatMessage badTarget = baseSys;
            badTarget.systemEvent.targetNick.assign(kMaxNicknameBytes + 1, 't');
            CHECK_FALSE(encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData, 1u, badTarget).has_value());

            ChatMessage badRoom = baseSys;
            badRoom.systemEvent.roomName.assign(kMaxRoomNameBytes + 1, 'r');
            CHECK_FALSE(encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData, 1u, badRoom).has_value());

            ChatMessage badFrom = baseSys;
            badFrom.systemEvent.fromRoomName.assign(kMaxRoomNameBytes + 1, 'f');
            CHECK_FALSE(encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData, 1u, badFrom).has_value());

            ChatMessage badTo = baseSys;
            badTo.systemEvent.toRoomName.assign(kMaxRoomNameBytes + 1, 'x');
            CHECK_FALSE(encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData, 1u, badTo).has_value());
        }

        // 5) Truncated and trailing bytes in SystemEventBlock must fail decode
        {
            auto trunc = *validSysPkt;
            trunc.pop_back();
            CHECK_FALSE(decodeCmdChatMessage(trunc).has_value());

            auto extra = *validSysPkt;
            extra.push_back(0x00);
            CHECK_FALSE(decodeCmdChatMessage(extra).has_value());
        }
    }
}

TEST_CASE("CR-005 / CR-006: VoiceCoreEngineImpl sendChatMessage, incoming chat/structured system events, and rate-limit error forwarding",
          "[core][net][chat][cr-005][cr-006]") {
    ensureCryptoInit();

    const auto tempDir = std::filesystem::temp_directory_path() / "kvp_cr005_chat_test";
    std::filesystem::remove_all(tempDir);

    auto [srvPub, srvPriv] = generateX25519Keypair();

#if defined(_WIN32)
    WSADATA wsa{};
    REQUIRE(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    SOCKET srvSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    REQUIRE(srvSock != INVALID_SOCKET);
#else
    int srvSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    REQUIRE(srvSock >= 0);
#endif
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    REQUIRE(bind(srvSock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);

    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    REQUIRE(getsockname(srvSock, reinterpret_cast<sockaddr*>(&bound), &len) == 0);
    const uint16_t srvPort = ntohs(bound.sin_port);

#if defined(_WIN32)
    DWORD rcvTimeoutMs = 50;
    setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));
#else
    struct timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 50000;
    setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    std::atomic<bool> stopServer{false};
    std::mutex srvMu;
    std::vector<std::string> rxChatTexts;
    const std::string rateLimitText = "TRIGGER_RATE_LIMIT";

    std::thread serverThread([&]() {
        SessionKeys keys{};
        bool handshaked = false;
        const uint32_t sessionId = 0x33445566u;
        uint64_t s2cWireSeq = 1;
        uint32_t s2cRelSeq = 1;
        uint32_t lastClientRelSeq = 0;
        std::vector<uint8_t> buf(2048);
        sockaddr_in peer{};
        socklen_t peerLen = sizeof(peer);

        auto sendCtrl = [&](CmdType cmd, std::vector<uint8_t> payload) {
            ControlPacketData c;
            c.flags = ControlFlags::HasMessage;
            c.sessionId = sessionId;
            c.wireSeq = s2cWireSeq++;
            c.ackReliableSeq = lastClientRelSeq;
            c.reliableSeq = s2cRelSeq++;
            c.cmdType = cmd;
            c.cmdPayload = std::move(payload);
            auto pkt = buildControlPacket(c, Direction::ServerToClient, keys.kS2c);
            sendto(srvSock, reinterpret_cast<const char*>(pkt.data()), static_cast<int>(pkt.size()),
                   0, reinterpret_cast<const sockaddr*>(&peer), peerLen);
        };

        while (!stopServer.load(std::memory_order_acquire)) {
            peerLen = sizeof(peer);
            const int n = recvfrom(srvSock,
                                   reinterpret_cast<char*>(buf.data()),
                                   static_cast<int>(buf.size()),
                                   0,
                                   reinterpret_cast<sockaddr*>(&peer),
                                   &peerLen);
            if (n <= 0) {
                continue;
            }
            const std::span<const uint8_t> pkt(buf.data(), static_cast<size_t>(n));
            if (!handshaked && pkt[0] == static_cast<uint8_t>(PacketType::ClientHello)) {
                auto sh = buildChatTestServerHello(pkt, srvPriv, srvPub, &keys, sessionId, 7u, 1u);
                sendto(srvSock, reinterpret_cast<const char*>(sh.data()), static_cast<int>(sh.size()),
                       0, reinterpret_cast<const sockaddr*>(&peer), peerLen);
                handshaked = true;

                auto pushSys = [&](uint32_t rid, const ChatMessage& ev) {
                    auto enc = encodeCmdChatMessageS2C(ChatFlags::IsSystem | ChatFlags::HasSystemData, rid, ev);
                    REQUIRE(enc.has_value());
                    sendCtrl(CmdType::ChatMessage, std::move(*enc));
                };

                // Push all structured CR-006 system event types right after join (within ARQ window 32)
                ChatMessage ev1;
                ev1.isSystem = true;
                ev1.timestampMs = 1795866515100ULL;
                ev1.text = "Alpha joined Lobby";
                ev1.systemEvent.eventType = SystemEventType::UserJoined;
                ev1.systemEvent.targetNick = "Alpha";
                ev1.systemEvent.roomName = "Lobby";
                pushSys(1u, ev1);

                // Server-wide ROOM_CREATED for another room (roomId = 99) -> must NOT be filtered by currentRoomId_
                ChatMessage ev2;
                ev2.isSystem = true;
                ev2.timestampMs = 1795866515200ULL;
                ev2.text = "Room \"Command\" created (permanent)";
                ev2.systemEvent.eventType = SystemEventType::RoomCreated;
                ev2.systemEvent.flag = true;
                ev2.systemEvent.actorNick = "Commander";
                ev2.systemEvent.roomName = "Command";
                pushSys(99u, ev2);

                ChatMessage ev3;
                ev3.isSystem = true;
                ev3.timestampMs = 1795866515210ULL;
                ev3.text = "Bravo left Lobby (timed out)";
                ev3.systemEvent.eventType = SystemEventType::UserLeft;
                ev3.systemEvent.flag = true;
                ev3.systemEvent.targetNick = "Bravo";
                ev3.systemEvent.roomName = "Lobby";
                pushSys(1u, ev3);

                ChatMessage ev4;
                ev4.isSystem = true;
                ev4.timestampMs = 1795866515220ULL;
                ev4.text = "Charlie joined Command from Lobby";
                ev4.systemEvent.eventType = SystemEventType::UserMovedRoom;
                ev4.systemEvent.flag = true;
                ev4.systemEvent.actorNick = "Commander";
                ev4.systemEvent.targetNick = "Charlie";
                ev4.systemEvent.fromRoomName = "Lobby";
                ev4.systemEvent.toRoomName = "Command";
                pushSys(99u, ev4);

                ChatMessage ev5;
                ev5.isSystem = true;
                ev5.timestampMs = 1795866515230ULL;
                ev5.text = "Delta changed nickname to Delta2";
                ev5.systemEvent.eventType = SystemEventType::UserNickChanged;
                ev5.systemEvent.actorNick = "Delta";
                ev5.systemEvent.targetNick = "Delta2";
                pushSys(1u, ev5);

                ChatMessage ev6;
                ev6.isSystem = true;
                ev6.timestampMs = 1795866515240ULL;
                ev6.text = "Room \"Temp1\" deleted";
                ev6.systemEvent.eventType = SystemEventType::RoomDeleted;
                ev6.systemEvent.flag = false;
                ev6.systemEvent.roomName = "Temp1";
                pushSys(55u, ev6);

                ChatMessage ev7;
                ev7.isSystem = true;
                ev7.timestampMs = 1795866515250ULL;
                ev7.text = "Echo is now Priority Speaker";
                ev7.systemEvent.eventType = SystemEventType::PrioritySpeakerChanged;
                ev7.systemEvent.flag = true;
                ev7.systemEvent.actorNick = "Commander";
                ev7.systemEvent.targetNick = "Echo";
                pushSys(1u, ev7);

                ChatMessage ev8;
                ev8.isSystem = true;
                ev8.timestampMs = 1795866515260ULL;
                ev8.text = "Foxtrot was kicked from Lobby by Commander";
                ev8.systemEvent.eventType = SystemEventType::UserKicked;
                ev8.systemEvent.actorNick = "Commander";
                ev8.systemEvent.targetNick = "Foxtrot";
                ev8.systemEvent.roomName = "Lobby";
                pushSys(1u, ev8);

                ChatMessage ev9;
                ev9.isSystem = true;
                ev9.timestampMs = 1795866515270ULL;
                ev9.text = "Golf was banned from Lobby by Admin";
                ev9.systemEvent.eventType = SystemEventType::UserBanned;
                ev9.systemEvent.actorNick = "Admin";
                ev9.systemEvent.targetNick = "Golf";
                ev9.systemEvent.roomName = "Lobby";
                pushSys(1u, ev9);
                continue;
            }
            if (handshaked && pkt[0] == static_cast<uint8_t>(PacketType::Control)) {
                auto ctrl = parseControlPacket(pkt, Direction::ClientToServer, keys.kC2s);
                if (!ctrl) continue;
                if ((ctrl->flags & ControlFlags::HasMessage) != 0 && ctrl->reliableSeq > lastClientRelSeq) {
                    lastClientRelSeq = ctrl->reliableSeq;

                    ControlPacketData ack;
                    ack.flags = ControlFlags::AckOnly;
                    ack.sessionId = sessionId;
                    ack.wireSeq = s2cWireSeq++;
                    ack.ackReliableSeq = lastClientRelSeq;
                    auto ackPkt = buildControlPacket(ack, Direction::ServerToClient, keys.kS2c);
                    sendto(srvSock, reinterpret_cast<const char*>(ackPkt.data()), static_cast<int>(ackPkt.size()),
                           0, reinterpret_cast<const sockaddr*>(&peer), peerLen);

                    if (ctrl->cmdType == CmdType::ChatMessage && ctrl->cmdPayload.size() >= 3) {
                        const uint16_t tlen = util::readU16BE(ctrl->cmdPayload.data());
                        REQUIRE(2u + tlen == ctrl->cmdPayload.size());
                        const std::string text(
                            reinterpret_cast<const char*>(ctrl->cmdPayload.data() + 2), tlen);
                        {
                            std::lock_guard<std::mutex> lock(srvMu);
                            rxChatTexts.push_back(text);
                        }

                        if (text == rateLimitText) {
                            std::vector<uint8_t> errPayload;
                            util::writeU16BE(errPayload, static_cast<uint16_t>(ErrorCode::InternalError));
                            const std::string msg = "chat rate limit exceeded";
                            util::writeU16BE(errPayload, static_cast<uint16_t>(msg.size()));
                            errPayload.insert(errPayload.end(), msg.begin(), msg.end());
                            sendCtrl(CmdType::Error, std::move(errPayload));
                        } else {
                            ChatMessage echo;
                            echo.senderId = 7u;
                            echo.senderNick = "Alpha";
                            echo.text = text;
                            echo.timestampMs = 1795866515500ULL;
                            echo.isSystem = false;
                            auto s2c = encodeCmdChatMessageS2C(0x00, 1u, echo);
                            REQUIRE(s2c.has_value());
                            sendCtrl(CmdType::ChatMessage, std::move(*s2c));
                        }
                    }
                }
            }
        }
    });

    core::VoiceCoreEngineImpl engine;
    REQUIRE(engine.initialize(tempDir.string()));
    engine.audioDeviceForTest().setVirtualDevicesForTest(true, true);
    engine.clearPendingAudioErrorForTest();
    REQUIRE(engine.createNewIdentity("Alpha").has_value());

    ChatTestListener listener;
    engine.setListener(&listener);

    ConnectParams cp;
    cp.host = "127.0.0.1";
    cp.port = srvPort;
    cp.serverPubKeyBase64Url = util::encodeBase64Url(srvPub);
    engine.connect(cp);

    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return listener.welcomedUserId == 7u && listener.chatMessages.size() >= 9;
        }));
        // 0: UserJoined
        CHECK(listener.chatMessages[0].isSystem == true);
        CHECK(listener.chatMessages[0].senderId == 0u);
        CHECK(listener.chatMessages[0].senderNick.empty());
        CHECK(listener.chatMessages[0].text == "Alpha joined Lobby");
        CHECK(listener.chatMessages[0].timestampMs == 1795866515100ULL);
        CHECK(listener.chatMessages[0].systemEvent.eventType == SystemEventType::UserJoined);
        CHECK(listener.chatMessages[0].systemEvent.targetNick == "Alpha");
        CHECK(listener.chatMessages[0].systemEvent.roomName == "Lobby");

        // 1: RoomCreated (cross-room)
        CHECK(listener.chatMessages[1].isSystem == true);
        CHECK(listener.chatMessages[1].text == "Room \"Command\" created (permanent)");
        CHECK(listener.chatMessages[1].systemEvent.eventType == SystemEventType::RoomCreated);
        CHECK(listener.chatMessages[1].systemEvent.flag == true);
        CHECK(listener.chatMessages[1].systemEvent.actorNick == "Commander");
        CHECK(listener.chatMessages[1].systemEvent.roomName == "Command");

        // 2: UserLeft (timeout flag=true)
        CHECK(listener.chatMessages[2].systemEvent.eventType == SystemEventType::UserLeft);
        CHECK(listener.chatMessages[2].systemEvent.flag == true);
        CHECK(listener.chatMessages[2].systemEvent.targetNick == "Bravo");
        CHECK(listener.chatMessages[2].systemEvent.roomName == "Lobby");

        // 3: UserMovedRoom
        CHECK(listener.chatMessages[3].systemEvent.eventType == SystemEventType::UserMovedRoom);
        CHECK(listener.chatMessages[3].systemEvent.flag == true);
        CHECK(listener.chatMessages[3].systemEvent.actorNick == "Commander");
        CHECK(listener.chatMessages[3].systemEvent.targetNick == "Charlie");
        CHECK(listener.chatMessages[3].systemEvent.fromRoomName == "Lobby");
        CHECK(listener.chatMessages[3].systemEvent.toRoomName == "Command");

        // 4: UserNickChanged
        CHECK(listener.chatMessages[4].systemEvent.eventType == SystemEventType::UserNickChanged);
        CHECK(listener.chatMessages[4].systemEvent.actorNick == "Delta");
        CHECK(listener.chatMessages[4].systemEvent.targetNick == "Delta2");

        // 5: RoomDeleted (auto-delete flag=false)
        CHECK(listener.chatMessages[5].systemEvent.eventType == SystemEventType::RoomDeleted);
        CHECK(listener.chatMessages[5].systemEvent.flag == false);
        CHECK(listener.chatMessages[5].systemEvent.roomName == "Temp1");

        // 6: PrioritySpeakerChanged
        CHECK(listener.chatMessages[6].systemEvent.eventType == SystemEventType::PrioritySpeakerChanged);
        CHECK(listener.chatMessages[6].systemEvent.flag == true);
        CHECK(listener.chatMessages[6].systemEvent.actorNick == "Commander");
        CHECK(listener.chatMessages[6].systemEvent.targetNick == "Echo");

        // 7: UserKicked
        CHECK(listener.chatMessages[7].systemEvent.eventType == SystemEventType::UserKicked);
        CHECK(listener.chatMessages[7].systemEvent.actorNick == "Commander");
        CHECK(listener.chatMessages[7].systemEvent.targetNick == "Foxtrot");
        CHECK(listener.chatMessages[7].systemEvent.roomName == "Lobby");

        // 8: UserBanned
        CHECK(listener.chatMessages[8].systemEvent.eventType == SystemEventType::UserBanned);
        CHECK(listener.chatMessages[8].systemEvent.actorNick == "Admin");
        CHECK(listener.chatMessages[8].systemEvent.targetNick == "Golf");
        CHECK(listener.chatMessages[8].systemEvent.roomName == "Lobby");
    }

    // Local rejections must NOT transmit any packet
    engine.sendChatMessage("");
    engine.sendChatMessage("   \t\n  ");
    {
        std::lock_guard<std::mutex> lock(listener.mu);
        CHECK(listener.errors.empty()); // Empty/whitespace does not emit error spam
    }

    engine.sendChatMessage(std::string(kMaxChatMessageBytes + 1, 'X'));
    {
        std::lock_guard<std::mutex> lock(listener.mu);
        REQUIRE(listener.errors.size() == 1);
        CHECK(listener.errors.back().first == ErrorCode::InternalError);
        CHECK(listener.errors.back().second.find("1024") != std::string::npos);
    }

    engine.sendChatMessage(std::string("bad\0nul", 7));
    engine.sendChatMessage("\xFF\xFE");
    {
        std::lock_guard<std::mutex> lock(listener.mu);
        REQUIRE(listener.errors.size() == 3);
        CHECK(listener.errors[1].first == ErrorCode::InternalError);
        CHECK(listener.errors[2].first == ErrorCode::InternalError);
    }

    // Valid UTF-8 message with newline and tab
    const std::string sentText = "Привет, чат!\nСтрока 2\tок";
    engine.sendChatMessage(sentText);
    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return listener.chatMessages.size() >= 10;
        }));
        const auto& m = listener.chatMessages[9];
        CHECK_FALSE(m.isSystem);
        CHECK(m.systemEvent.eventType == SystemEventType::None);
        CHECK(m.senderId == 7u);
        CHECK(m.senderNick == "Alpha");
        CHECK(m.text == sentText);
        CHECK(m.timestampMs == 1795866515500ULL);
    }

    // Rate-limit CMD_ERROR must surface via onError and keep session Connected
    engine.sendChatMessage(rateLimitText);
    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return listener.errors.size() >= 4;
        }));
        CHECK(listener.errors.back().first == ErrorCode::InternalError);
        CHECK(listener.errors.back().second.find("chat rate limit exceeded") != std::string::npos);
    }
    CHECK(engine.getConnectionState() == ConnectionState::Connected);

    engine.disconnect();
    stopServer.store(true, std::memory_order_release);
    serverThread.join();

    engine.setListener(nullptr);
    engine.shutdown();

#if defined(_WIN32)
    closesocket(srvSock);
    WSACleanup();
#else
    close(srvSock);
#endif
    std::filesystem::remove_all(tempDir);

    std::lock_guard<std::mutex> lock(srvMu);
    REQUIRE(rxChatTexts.size() == 2);
    CHECK(rxChatTexts[0] == sentText);
    CHECK(rxChatTexts[1] == rateLimitText);
}
