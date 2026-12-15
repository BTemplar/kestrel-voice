#include <catch2/catch_test_macros.hpp>

#include "core/ByteOrder.h"
#include "core/IdentityManager.h"
#include "core/InviteLink.h"
#include "core/VoiceCoreEngineImpl.h"
#include "net/UdpSocket.h"
#include "net/KvpClientSession.h"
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

uint16_t allocateAndCloseUdpPortIPv4() {
#if defined(_WIN32)
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    REQUIRE(s != INVALID_SOCKET);
#else
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    REQUIRE(s >= 0);
#endif
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    REQUIRE(bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);

    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    REQUIRE(getsockname(s, reinterpret_cast<sockaddr*>(&bound), &len) == 0);
    const uint16_t port = ntohs(bound.sin_port);

#if defined(_WIN32)
    closesocket(s);
    WSACleanup();
#else
    close(s);
#endif
    return port;
}

std::vector<uint8_t> buildMockServerHello(std::span<const uint8_t> clientHelloPkt,
                                          const Key32& serverStaticPriv,
                                          const Key32& serverStaticPub,
                                          SessionKeys* outKeys = nullptr,
                                          uint32_t sessionId = 0x12345678u,
                                          bool accepted = true,
                                          uint16_t statusCode = 0,
                                          std::string_view reason = "") {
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
    pkt.reserve(72 + 63 + reason.size() + 16);
    pkt.push_back(static_cast<uint8_t>(PacketType::ServerHello));
    pkt.push_back(accepted ? 0x01 : 0x00);
    pkt.push_back(kProtoVersion);
    pkt.push_back(0x00);
    util::writeU32BE(pkt, sessionId);
    pkt.insert(pkt.end(), eServerPub.begin(), eServerPub.end());
    pkt.insert(pkt.end(), eClientPub.begin(), eClientPub.end());

    std::vector<uint8_t> inner;
    util::writeU16BE(inner, statusCode);
    util::writeU32BE(inner, accepted ? 7u : 0u);   // selfUserId
    util::writeU64BE(inner, accepted ? 127ull : 0ull); // selfPermissions
    util::writeU32BE(inner, accepted ? 1u : 0u);   // assignedRoomId
    util::writeU32BE(inner, accepted ? 1u : 0u);   // keyEpoch
    Key32 roomKey{};
    if (accepted) {
        roomKey.fill(0x42);
    }
    inner.insert(inner.end(), roomKey.begin(), roomKey.end());
    util::writeU64BE(inner, 1700000000000ULL);
    const uint8_t rlen = static_cast<uint8_t>(std::min<size_t>(reason.size(), 255));
    inner.push_back(rlen);
    inner.insert(inner.end(), reason.begin(), reason.begin() + static_cast<ptrdiff_t>(rlen));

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

std::vector<uint8_t> encodeMockRoomRecord(uint32_t id,
                                          uint32_t parentId,
                                          uint32_t maxUsers,
                                          bool isPermanent,
                                          const std::string& name) {
    std::vector<uint8_t> out;
    util::writeU32BE(out, id);
    util::writeU32BE(out, parentId);
    util::writeU32BE(out, maxUsers);
    util::writeU32BE(out, 64000); // bitrateLimitBps
    util::writeI32BE(out, 0);     // minRolePriority
    out.push_back(isPermanent ? 0x01 : 0x00);
    const uint8_t nlen = static_cast<uint8_t>(std::min<size_t>(name.size(), 64));
    out.push_back(nlen);
    out.insert(out.end(), name.begin(), name.begin() + static_cast<ptrdiff_t>(nlen));
    return out;
}

std::vector<uint8_t> encodeMockUserRecordBody(uint32_t roomId,
                                              int32_t rolePriority,
                                              uint64_t permissions,
                                              uint8_t stateFlags,
                                              std::string_view nickname,
                                              std::string_view roleName) {
    std::vector<uint8_t> out;
    util::writeU32BE(out, roomId);
    util::writeI32BE(out, rolePriority);
    util::writeU64BE(out, permissions);
    out.push_back(stateFlags);
    const uint8_t nlen = static_cast<uint8_t>(std::min<size_t>(nickname.size(), 32));
    out.push_back(nlen);
    out.insert(out.end(), nickname.begin(), nickname.begin() + static_cast<ptrdiff_t>(nlen));
    const uint8_t rlen = static_cast<uint8_t>(std::min<size_t>(roleName.size(), 32));
    out.push_back(rlen);
    out.insert(out.end(), roleName.begin(), roleName.begin() + static_cast<ptrdiff_t>(rlen));
    return out;
}

std::vector<uint8_t> encodeMockCmdUserState(uint8_t eventKind,
                                            uint32_t userId,
                                            uint32_t roomId,
                                            int32_t rolePriority,
                                            uint64_t permissions,
                                            uint8_t stateFlags,
                                            std::string_view nickname,
                                            std::string_view roleName) {
    std::vector<uint8_t> out;
    out.push_back(eventKind);
    util::writeU32BE(out, userId);
    if (eventKind != 3) {
        auto body = encodeMockUserRecordBody(roomId, rolePriority, permissions, stateFlags, nickname, roleName);
        out.insert(out.end(), body.begin(), body.end());
    }
    return out;
}

class RecordingEngineListener final : public IVoiceCoreListener {
public:
    void onConnectionStateChanged(ConnectionState) override {}
    void onError(ErrorCode code, const std::string& details) override {
        std::lock_guard<std::mutex> lock(mu);
        errors.emplace_back(code, details);
    }
    void onServerWelcome(uint32_t uid, uint64_t) override {
        std::lock_guard<std::mutex> lock(mu);
        welcomedUserId = uid;
        cv.notify_all();
    }
    void onRoomListUpdated(const std::vector<RoomInfo>& rooms) override {
        std::lock_guard<std::mutex> lock(mu);
        roomSnapshots.push_back(rooms);
        cv.notify_all();
    }
    void onUserListUpdated(const std::vector<UserInfo>&) override {}
    void onUserJoined(const UserInfo&) override {}
    void onUserLeft(uint32_t) override {}
    void onUserUpdated(const UserInfo&) override {}
    void onUserSpeakingChanged(uint32_t, bool, RadioPreset) override {}
    void onChatMessage(const ChatMessage&) override {}
    void onInputLevelMeter(float, bool) override {}
    void onTelemetryUpdated(const NetworkTelemetry&) override {}
    void onInviteCreated(const std::string&) override {}
    void onAudioDevicesChanged() override {}

    std::mutex mu;
    std::condition_variable cv;
    uint32_t welcomedUserId = 0;
    std::vector<std::vector<RoomInfo>> roomSnapshots;
    std::vector<std::pair<ErrorCode, std::string>> errors;
};

} // namespace

TEST_CASE("BUG-C1: Reject all-zero/low-order X25519 keys and report exact handshake failures",
          "[net][handshake][bug-c1]") {
    ensureCryptoInit();

    SECTION("isValidX25519PublicKey rejects all-zero and low-order points") {
        Key32 zero{};
        CHECK_FALSE(isValidX25519PublicKey(zero));

        Key32 orderOne{};
        orderOne[0] = 0x01;
        CHECK_FALSE(isValidX25519PublicKey(orderOne));

        // RFC 7748 low-order point
        Key32 lowOrder = {
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
            0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
            0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
            0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00
        };
        CHECK_FALSE(isValidX25519PublicKey(lowOrder));

        auto [validPub, validPriv] = generateX25519Keypair();
        (void)validPriv;
        CHECK(isValidX25519PublicKey(validPub));
    }

    core::IdentityManager id;
    std::array<uint8_t, 32> seed{};
    seed.fill(0x11);
    REQUIRE(id.loadFromSeed(seed, "DiagnosticUser"));

    SECTION("All-zero PK from default bookmark fails immediately with ErrorCode::InvalidInviteLink") {
        std::mutex cbMu;
        std::vector<std::pair<ErrorCode, std::string>> errs;
        SessionCallbacks cbs;
        cbs.onError = [&](ErrorCode code, const std::string& details) {
            std::lock_guard<std::mutex> lock(cbMu);
            errs.emplace_back(code, details);
        };

        KvpClientSession session(id, std::move(cbs));
        ConnectParams p;
        p.host = "127.0.0.1";
        p.port = 42069;
        p.serverPubKeyBase64Url = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 zero bytes
        session.connect(p);

        CHECK(session.state() == ConnectionState::Disconnected);
        REQUIRE(errs.size() == 1);
        CHECK(errs[0].first == ErrorCode::InvalidInviteLink);
        CHECK(errs[0].second.find("all-zero or low-order") != std::string::npos);
        CHECK(errs[0].second.find("Failed to initiate handshake") == std::string::npos);
    }

    SECTION("Low-order non-zero PK fails immediately with ErrorCode::InvalidInviteLink") {
        Key32 lowOrder{};
        lowOrder[0] = 0x01;
        std::vector<std::pair<ErrorCode, std::string>> errs;
        SessionCallbacks cbs;
        cbs.onError = [&](ErrorCode code, const std::string& details) {
            errs.emplace_back(code, details);
        };

        KvpClientSession session(id, std::move(cbs));
        ConnectParams p;
        p.host = "127.0.0.1";
        p.port = 42069;
        p.serverPubKeyBase64Url = util::encodeBase64Url(lowOrder);
        session.connect(p);

        CHECK(session.state() == ConnectionState::Disconnected);
        REQUIRE(errs.size() == 1);
        CHECK(errs[0].first == ErrorCode::InvalidInviteLink);
        CHECK(errs[0].second.find("all-zero or low-order") != std::string::npos);
    }

    SECTION("Oversized invite code reports exact reason instead of 'Failed to initiate handshake'") {
        auto [srvPub, srvPriv] = generateX25519Keypair();
        (void)srvPriv;

        std::mutex cbMu;
        std::condition_variable cv;
        std::vector<std::pair<ErrorCode, std::string>> errs;
        SessionCallbacks cbs;
        cbs.onError = [&](ErrorCode code, const std::string& details) {
            std::lock_guard<std::mutex> lock(cbMu);
            errs.emplace_back(code, details);
            cv.notify_all();
        };

        KvpClientSession session(id, std::move(cbs));
        ConnectParams p;
        p.host = "127.0.0.1";
        p.port = 42069;
        p.serverPubKeyBase64Url = util::encodeBase64Url(srvPub);
        p.inviteCode = std::string(129, 'X');
        session.connect(p);

        {
            std::unique_lock<std::mutex> lock(cbMu);
            REQUIRE(cv.wait_for(lock, std::chrono::milliseconds(1500), [&]() { return !errs.empty(); }));
        }
        session.disconnect();

        CHECK(errs[0].first == ErrorCode::InvalidInviteLink);
        CHECK(errs[0].second.find("128 bytes") != std::string::npos);
        CHECK(errs[0].second.find("Failed to initiate handshake") == std::string::npos);
    }

    SECTION("Closed UDP port reports connection reset promptly instead of 10s Handshake timed out") {
        auto [srvPub, srvPriv] = generateX25519Keypair();
        (void)srvPriv;
        const uint16_t closedPort = allocateAndCloseUdpPortIPv4();

        std::mutex cbMu;
        std::condition_variable cv;
        std::vector<std::pair<ErrorCode, std::string>> errs;
        SessionCallbacks cbs;
        cbs.onError = [&](ErrorCode code, const std::string& details) {
            std::lock_guard<std::mutex> lock(cbMu);
            errs.emplace_back(code, details);
            cv.notify_all();
        };

        const auto t0 = std::chrono::steady_clock::now();
        KvpClientSession session(id, std::move(cbs));
        ConnectParams p;
        p.host = "127.0.0.1";
        p.port = closedPort;
        p.serverPubKeyBase64Url = util::encodeBase64Url(srvPub);
        session.connect(p);

        bool gotError = false;
        {
            std::unique_lock<std::mutex> lock(cbMu);
            gotError = cv.wait_for(lock, std::chrono::milliseconds(2500), [&]() { return !errs.empty(); });
        }
        const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        session.disconnect();

        REQUIRE(gotError);
        CHECK(elapsedMs < 2500);
        CHECK(errs[0].first == ErrorCode::NetworkTimeout);
        CHECK(errs[0].second.find("Server unreachable") != std::string::npos);
#if defined(_WIN32)
        CHECK(errs[0].second.find("WSAECONNRESET") != std::string::npos);
#else
        CHECK(errs[0].second.find("ECONNREFUSED") != std::string::npos);
#endif
    }
}

TEST_CASE("BUG-C2: UdpSocket and KvpClientSession fall back from IPv6 ::1 to IPv4 127.0.0.1 for localhost",
          "[net][socket][bug-c2]") {
    ensureCryptoInit();

    auto [srvPub, srvPriv] = generateX25519Keypair();

    // Bind an IPv4-only UDP socket on 127.0.0.1:0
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
    DWORD rcvTimeoutMs = 3000;
    setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));
#else
    struct timeval tv{};
    tv.tv_sec = 3;
    setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    // Verify UdpSocket resolves localhost candidates and can switch across them
    {
        UdpSocket probeSock;
        REQUIRE(probeSock.open("localhost", srvPort));
        CHECK(probeSock.candidateCount() >= 1);
        if (probeSock.candidateCount() >= 2) {
            CHECK(probeSock.hasNextCandidate());
            CHECK(probeSock.switchToNextCandidate());
        }
        probeSock.close();
    }

    std::atomic<bool> serverGotClientHello{false};
    std::thread serverThread([&]() {
        std::vector<uint8_t> buf(2048);
        sockaddr_in peer{};
        socklen_t peerLen = sizeof(peer);
        const int n = recvfrom(srvSock,
                               reinterpret_cast<char*>(buf.data()),
                               static_cast<int>(buf.size()),
                               0,
                               reinterpret_cast<sockaddr*>(&peer),
                               &peerLen);
        if (n > 0) {
            serverGotClientHello.store(true, std::memory_order_release);
            auto sh = buildMockServerHello(
                std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)),
                srvPriv, srvPub);
            sendto(srvSock,
                   reinterpret_cast<const char*>(sh.data()),
                   static_cast<int>(sh.size()),
                   0,
                   reinterpret_cast<const sockaddr*>(&peer),
                   peerLen);
        }
    });

    core::IdentityManager id;
    std::array<uint8_t, 32> seed{};
    seed.fill(0x22);
    REQUIRE(id.loadFromSeed(seed, "LocalhostUser"));

    std::mutex mu;
    std::condition_variable cv;
    bool welcomed = false;
    uint32_t selfId = 0;
    std::vector<std::pair<ErrorCode, std::string>> errs;

    SessionCallbacks cbs;
    cbs.onWelcome = [&](uint32_t uid, uint64_t, uint32_t) {
        std::lock_guard<std::mutex> lock(mu);
        welcomed = true;
        selfId = uid;
        cv.notify_all();
    };
    cbs.onError = [&](ErrorCode code, const std::string& details) {
        std::lock_guard<std::mutex> lock(mu);
        errs.emplace_back(code, details);
        cv.notify_all();
    };

    KvpClientSession session(id, std::move(cbs));
    ConnectParams p;
    p.host = "localhost";
    p.port = srvPort;
    p.serverPubKeyBase64Url = util::encodeBase64Url(srvPub);
    session.connect(p);

    {
        std::unique_lock<std::mutex> lock(mu);
        REQUIRE(cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return welcomed || !errs.empty();
        }));
    }

    session.disconnect();
    serverThread.join();

#if defined(_WIN32)
    closesocket(srvSock);
    WSACleanup();
#else
    close(srvSock);
#endif

    CHECK(serverGotClientHello.load(std::memory_order_acquire));
    CHECK(welcomed);
    CHECK(selfId == 7u);
    CHECK(errs.empty());
}

TEST_CASE("BUG-C3: UTF-8 Cyrillic configDir path persistence and IdentityManager/Session concurrency",
          "[core][identity][bug-c3]") {
    const auto baseDir = std::filesystem::temp_directory_path() / "kvp_bug_c3_test";
    std::filesystem::remove_all(baseDir);

    const std::filesystem::path utf16CyrDir = baseDir / std::filesystem::path(u8"Профиль_Тест_Кириллица");
    std::filesystem::create_directories(utf16CyrDir);
    const auto u8 = utf16CyrDir.u8string();
    const std::string utf8ConfigDir(reinterpret_cast<const char*>(u8.data()), u8.size());
    const std::string utf8Nick(reinterpret_cast<const char*>(u8"Оператор_1"));

    std::string expectedFp;
    {
        core::VoiceCoreEngineImpl engine;
        REQUIRE(engine.initialize(utf8ConfigDir));
        auto rec = engine.createNewIdentity(utf8Nick);
        REQUIRE(rec.has_value());
        expectedFp = engine.getIdentity().pubKeyFingerprintHex;
        CHECK(engine.getIdentity().isInitialized);
        CHECK(engine.getIdentity().nickname == utf8Nick);

        AudioSettings s = engine.getAudioSettings();
        s.masterVolumePercent = 135;
        s.rogerBeepEnabled = false;
        engine.applyAudioSettings(s);

        // Verify files were actually written to the real UTF-16 Cyrillic path (not garbled ACP)
        CHECK(std::filesystem::exists(utf16CyrDir / "identity.dat"));
        CHECK(std::filesystem::exists(utf16CyrDir / "audio_settings.cfg"));
        engine.shutdown();
    }

    // Re-initialize from the exact same UTF-8 Cyrillic path and verify identity + settings loaded
    {
        core::VoiceCoreEngineImpl engine2;
        REQUIRE(engine2.initialize(utf8ConfigDir));
        const auto idInfo = engine2.getIdentity();
        CHECK(idInfo.isInitialized);
        CHECK(idInfo.nickname == utf8Nick);
        CHECK(idInfo.pubKeyFingerprintHex == expectedFp);
        CHECK(engine2.getAudioSettings().masterVolumePercent == 135);
        CHECK(engine2.getAudioSettings().rogerBeepEnabled == false);

        // Concurrent access stress between UI thread (setNickname/getIdentity) and session handshake thread
        auto [srvPub, srvPriv] = generateX25519Keypair();
        (void)srvPriv;
        RecordingEngineListener listener;
        engine2.setListener(&listener);

        std::atomic<bool> stopHammer{false};
        std::thread nicknameHammer([&]() {
            int i = 0;
            while (!stopHammer.load(std::memory_order_acquire)) {
                engine2.setNickname("User_" + std::to_string(i++ % 100));
                (void)engine2.getIdentity();
            }
        });

        ConnectParams p;
        p.host = "127.0.0.1";
        p.port = allocateAndCloseUdpPortIPv4();
        p.serverPubKeyBase64Url = util::encodeBase64Url(srvPub);
        for (int attempt = 0; attempt < 3; ++attempt) {
            engine2.connect(p);
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            engine2.disconnect();
        }

        stopHammer.store(true, std::memory_order_release);
        nicknameHammer.join();
        engine2.setListener(nullptr);
        engine2.shutdown();
    }

    std::filesystem::remove_all(baseDir);
}

TEST_CASE("BUG-C4: parseInviteLinkUrl handles line wraps, quotes, banner prefixes, and '+' decoding",
          "[core][invite][bug-c4]") {
    const std::string validPk = "eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo";

    SECTION("Terminal CRLF/LF wrap inside URL") {
        const std::string wrapped =
            "kvp://127.0.0.1:42069?pk=eaYx7t4b-cmPEg\r\nMs3q3Q56B5OY_HhriMyEbsia-FpRo&inv=INV\n123\r\n";
        auto parsed = core::parseInviteLinkUrl(wrapped);
        REQUIRE(parsed.has_value());
        CHECK(parsed->host == "127.0.0.1");
        CHECK(parsed->port == 42069);
        CHECK(parsed->serverPubKeyBase64Url == validPk);
        CHECK(parsed->inviteCode == "INV123");
    }

    SECTION("Surrounding double quotes, single quotes, backticks, and angle brackets") {
        for (const auto& [open, close] : std::vector<std::pair<std::string, std::string>>{
                 {"\"", "\""}, {"'", "'"}, {"`", "`"}, {"<", ">"}}) {
            const std::string raw = open + "kvp://voice.example.org:42070?pk=" + validPk + close;
            auto parsed = core::parseInviteLinkUrl(raw);
            REQUIRE(parsed.has_value());
            CHECK(parsed->host == "voice.example.org");
            CHECK(parsed->port == 42070);
            CHECK(parsed->serverPubKeyBase64Url == validPk);
        }
    }

    SECTION("Multiline console banner prefix before kvp://") {
        const std::string banner =
            "Server ready.\r\nInvite URL:\r\n  \"kvp://[::1]:42069?pk=eaYx7t4b-\r\ncmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo&inv=ADM-1\"\r\n";
        auto parsed = core::parseInviteLinkUrl(banner);
        REQUIRE(parsed.has_value());
        CHECK(parsed->host == "::1");
        CHECK(parsed->port == 42069);
        CHECK(parsed->serverPubKeyBase64Url == validPk);
        CHECK(parsed->inviteCode == "ADM-1");
    }

    SECTION("urlDecode handles '+' as space alongside percent-encoding") {
        const std::string raw =
            "kvp://127.0.0.1:42069?pk=" + validPk + "&inv=TEAM+ALPHA%2B1";
        auto parsed = core::parseInviteLinkUrl(raw);
        REQUIRE(parsed.has_value());
        CHECK(parsed->inviteCode == "TEAM ALPHA+1");
    }

    SECTION("Legacy vc:// scheme is rejected") {
        CHECK_FALSE(core::parseInviteLinkUrl("vc://127.0.0.1:42069?pk=" + validPk).has_value());
    }
}

TEST_CASE("CR-002: VoiceCoreEngineImpl createRoom/createTempRoom/deleteRoom and CMD_ROOM_DELETE room reparenting",
          "[core][net][cr-002]") {
    ensureCryptoInit();

    const auto tempDir = std::filesystem::temp_directory_path() / "kvp_cr002_test";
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
    DWORD rcvTimeoutMs = 200;
    setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));
#else
    struct timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 200000;
    setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    std::atomic<bool> stopServer{false};
    std::mutex srvMu;
    std::vector<std::vector<uint8_t>> rxRoomCreates;
    std::vector<uint32_t> rxRoomDeletes;

    std::thread serverThread([&]() {
        SessionKeys keys{};
        bool handshaked = false;
        const uint32_t sessionId = 0x11223344u;
        uint64_t s2cWireSeq = 1;
        uint32_t lastClientRelSeq = 0;
        std::vector<uint8_t> buf(2048);
        sockaddr_in peer{};
        socklen_t peerLen = sizeof(peer);
        bool sentRoomUpdate = false;
        bool sentRoomDelete = false;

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
                auto sh = buildMockServerHello(pkt, srvPriv, srvPub, &keys, sessionId);
                sendto(srvSock, reinterpret_cast<const char*>(sh.data()), static_cast<int>(sh.size()),
                       0, reinterpret_cast<const sockaddr*>(&peer), peerLen);
                handshaked = true;

                // Push Room #2 (perm, parent=1) and Room #3 (temp, parent=2) immediately
                auto r2 = encodeMockRoomRecord(2, 1, 10, true, "Command");
                ControlPacketData c1;
                c1.flags = ControlFlags::HasMessage;
                c1.sessionId = sessionId;
                c1.wireSeq = s2cWireSeq++;
                c1.reliableSeq = 1;
                c1.cmdType = CmdType::RoomCreate;
                c1.cmdPayload = std::move(r2);
                auto p1 = buildControlPacket(c1, Direction::ServerToClient, keys.kS2c);
                sendto(srvSock, reinterpret_cast<const char*>(p1.data()), static_cast<int>(p1.size()),
                       0, reinterpret_cast<const sockaddr*>(&peer), peerLen);

                auto r3 = encodeMockRoomRecord(3, 2, 5, false, "SubRoom");
                ControlPacketData c2;
                c2.flags = ControlFlags::HasMessage;
                c2.sessionId = sessionId;
                c2.wireSeq = s2cWireSeq++;
                c2.reliableSeq = 2;
                c2.cmdType = CmdType::RoomCreate;
                c2.cmdPayload = std::move(r3);
                auto p2 = buildControlPacket(c2, Direction::ServerToClient, keys.kS2c);
                sendto(srvSock, reinterpret_cast<const char*>(p2.data()), static_cast<int>(p2.size()),
                       0, reinterpret_cast<const sockaddr*>(&peer), peerLen);
                sentRoomUpdate = true;
                continue;
            }
            if (handshaked && pkt[0] == static_cast<uint8_t>(PacketType::Control)) {
                auto ctrl = parseControlPacket(pkt, Direction::ClientToServer, keys.kC2s);
                if (!ctrl) continue;
                if ((ctrl->flags & ControlFlags::HasMessage) != 0 && ctrl->reliableSeq > lastClientRelSeq) {
                    lastClientRelSeq = ctrl->reliableSeq;
                    {
                        std::lock_guard<std::mutex> lock(srvMu);
                        if (ctrl->cmdType == CmdType::RoomCreate) {
                            rxRoomCreates.push_back(ctrl->cmdPayload);
                        } else if (ctrl->cmdType == CmdType::RoomDelete) {
                            if (auto rid = decodeCmdRoomDelete(ctrl->cmdPayload)) {
                                rxRoomDeletes.push_back(*rid);
                            }
                        }
                    }
                    // Send ACK and, once RoomDelete arrives, broadcast CMD_ROOM_DELETE(2) back to client
                    ControlPacketData ack;
                    ack.flags = ControlFlags::AckOnly;
                    ack.sessionId = sessionId;
                    ack.wireSeq = s2cWireSeq++;
                    ack.ackReliableSeq = lastClientRelSeq;
                    auto ackPkt = buildControlPacket(ack, Direction::ServerToClient, keys.kS2c);
                    sendto(srvSock, reinterpret_cast<const char*>(ackPkt.data()), static_cast<int>(ackPkt.size()),
                           0, reinterpret_cast<const sockaddr*>(&peer), peerLen);

                    if (ctrl->cmdType == CmdType::RoomDelete && sentRoomUpdate && !sentRoomDelete) {
                        ControlPacketData del;
                        del.flags = ControlFlags::HasMessage;
                        del.sessionId = sessionId;
                        del.wireSeq = s2cWireSeq++;
                        del.ackReliableSeq = lastClientRelSeq;
                        del.reliableSeq = 3;
                        del.cmdType = CmdType::RoomDelete;
                        del.cmdPayload = encodeCmdRoomDelete(2);
                        auto delPkt = buildControlPacket(del, Direction::ServerToClient, keys.kS2c);
                        sendto(srvSock, reinterpret_cast<const char*>(delPkt.data()), static_cast<int>(delPkt.size()),
                               0, reinterpret_cast<const sockaddr*>(&peer), peerLen);
                        sentRoomDelete = true;
                    }
                }
            }
        }
    });

    core::VoiceCoreEngineImpl engine;
    REQUIRE(engine.initialize(tempDir.string()));
    engine.audioDeviceForTest().setVirtualDevicesForTest(true, true);
    engine.clearPendingAudioErrorForTest();
    REQUIRE(engine.createNewIdentity("OpsAdmin").has_value());

    RecordingEngineListener listener;
    engine.setListener(&listener);

    ConnectParams cp;
    cp.host = "127.0.0.1";
    cp.port = srvPort;
    cp.serverPubKeyBase64Url = util::encodeBase64Url(srvPub);
    engine.connect(cp);

    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return listener.welcomedUserId == 7u && listener.roomSnapshots.size() >= 2;
        }));
    }

    // Exercise createRoom(isPermanent=true), createTempRoom(isPermanent=false), and deleteRoom(2)
    engine.createRoom("CommandOps", 1, 10, true);
    engine.createTempRoom("TempSquad", 1, 4);
    engine.deleteRoom(2);

    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            if (listener.roomSnapshots.empty()) return false;
            const auto& last = listener.roomSnapshots.back();
            return last.size() == 1 && last[0].id == 3 && last[0].parentId == 0;
        }));
    }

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
    REQUIRE(rxRoomCreates.size() == 2);
    CHECK(rxRoomCreates[0] == encodeCmdRoomCreate(1, 10, true, "CommandOps"));
    CHECK(rxRoomCreates[1] == encodeCmdRoomCreate(1, 4, false, "TempSquad"));
    REQUIRE(rxRoomDeletes.size() == 1);
    CHECK(rxRoomDeletes[0] == 2u);
}

TEST_CASE("RoomRekey on room switch updates lower-epoch key and clears previousRoomKey",
          "[net][rekey][bug-room-rekey]") {
    ensureCryptoInit();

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
    DWORD rcvTimeoutMs = 20;
    setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));
#else
    struct timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 20000;
    setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    const uint32_t sessionId = 0x55667788u;
    Key32 keyA1{};
    keyA1.fill(0x42);
    Key32 keyA2{};
    keyA2.fill(0xA2);
    Key32 keyA3{};
    keyA3.fill(0xA3);
    Key32 keyB1{};
    keyB1.fill(0xB1);

    auto encodeRekeyPayload = [](uint32_t roomId, uint32_t keyEpoch, const Key32& key) {
        std::vector<uint8_t> out;
        util::writeU32BE(out, roomId);
        util::writeU32BE(out, keyEpoch);
        out.insert(out.end(), key.begin(), key.end());
        return out;
    };
    auto encodeJoinPayload = [](uint32_t userId, uint32_t roomId) {
        std::vector<uint8_t> out;
        util::writeU32BE(out, userId);
        util::writeU32BE(out, roomId);
        return out;
    };

    std::atomic<bool> stopServer{false};
    std::mutex srvMu;
    std::condition_variable srvCv;
    std::vector<std::vector<uint8_t>> txQueue;
    std::vector<std::vector<uint8_t>> rxRawClientVoicePackets;
    SessionKeys srvSessionKeys{};
    bool handshaked = false;
    uint32_t lastClientAckedRelSeq = 0;
    uint64_t s2cWireSeq = 1;
    uint32_t s2cRelSeq = 1;

    auto enqueueControl = [&](CmdType cmdType, std::vector<uint8_t> payload) -> uint32_t {
        std::lock_guard<std::mutex> lock(srvMu);
        ControlPacketData c;
        c.flags = ControlFlags::HasMessage;
        c.sessionId = sessionId;
        c.wireSeq = s2cWireSeq++;
        c.reliableSeq = s2cRelSeq++;
        c.cmdType = cmdType;
        c.cmdPayload = std::move(payload);
        txQueue.push_back(buildControlPacket(c, Direction::ServerToClient, srvSessionKeys.kS2c));
        return c.reliableSeq;
    };

    auto enqueueVoice = [&](uint32_t senderUserId,
                            uint32_t roomId,
                            uint32_t keyEpoch,
                            uint32_t voiceSeq,
                            const Key32& key,
                            RadioPreset preset,
                            std::vector<uint8_t> opus) {
        VoicePacketData vp;
        vp.radioPreset = preset;
        vp.sessionId = sessionId;
        vp.senderUserId = senderUserId;
        vp.roomId = roomId;
        vp.keyEpoch = keyEpoch;
        vp.voiceSeq = voiceSeq;
        vp.currentOpusFrame = std::move(opus);
        auto pkt = buildVoicePacket(vp, key);
        REQUIRE(pkt.has_value());
        std::lock_guard<std::mutex> lock(srvMu);
        txQueue.push_back(std::move(*pkt));
    };

    std::thread serverThread([&]() {
        std::vector<uint8_t> buf(2048);
        sockaddr_in peer{};
        socklen_t peerLen = sizeof(peer);
        bool hasPeer = false;

        while (!stopServer.load(std::memory_order_acquire)) {
            if (hasPeer) {
                std::vector<std::vector<uint8_t>> toSend;
                {
                    std::lock_guard<std::mutex> lock(srvMu);
                    toSend.swap(txQueue);
                }
                for (const auto& pkt : toSend) {
                    sendto(srvSock,
                           reinterpret_cast<const char*>(pkt.data()),
                           static_cast<int>(pkt.size()),
                           0,
                           reinterpret_cast<const sockaddr*>(&peer),
                           peerLen);
                }
            }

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
            hasPeer = true;
            const std::span<const uint8_t> pkt(buf.data(), static_cast<size_t>(n));
            if (!handshaked && pkt[0] == static_cast<uint8_t>(PacketType::ClientHello)) {
                SessionKeys derived{};
                auto sh = buildMockServerHello(pkt, srvPriv, srvPub, &derived, sessionId);
                sendto(srvSock,
                       reinterpret_cast<const char*>(sh.data()),
                       static_cast<int>(sh.size()),
                       0,
                       reinterpret_cast<const sockaddr*>(&peer),
                       peerLen);
                std::lock_guard<std::mutex> lock(srvMu);
                srvSessionKeys = derived;
                handshaked = true;
                srvCv.notify_all();
                continue;
            }
            if (handshaked && pkt[0] == static_cast<uint8_t>(PacketType::Control)) {
                SessionKeys kCopy{};
                {
                    std::lock_guard<std::mutex> lock(srvMu);
                    kCopy = srvSessionKeys;
                }
                if (auto ctrl = parseControlPacket(pkt, Direction::ClientToServer, kCopy.kC2s)) {
                    std::lock_guard<std::mutex> lock(srvMu);
                    if (ctrl->ackReliableSeq > lastClientAckedRelSeq) {
                        lastClientAckedRelSeq = ctrl->ackReliableSeq;
                        srvCv.notify_all();
                    }
                }
            } else if (handshaked && pkt[0] == static_cast<uint8_t>(PacketType::Voice)) {
                std::lock_guard<std::mutex> lock(srvMu);
                rxRawClientVoicePackets.emplace_back(pkt.begin(), pkt.end());
                srvCv.notify_all();
            }
        }
    });

    core::IdentityManager id;
    std::array<uint8_t, 32> seed{};
    seed.fill(0x55);
    REQUIRE(id.loadFromSeed(seed, "RekeyTester"));

    struct RxVoiceRecord {
        uint32_t senderUserId = 0;
        uint32_t voiceSeq = 0;
        RadioPreset preset = RadioPreset::Clean;
        std::vector<uint8_t> opus;
    };

    std::mutex cbMu;
    std::condition_variable cbCv;
    bool welcomed = false;
    uint32_t movedRoomCount = 0;
    uint32_t lastMovedRoomId = 0;
    std::vector<RxVoiceRecord> rxVoices;

    SessionCallbacks cbs;
    cbs.onWelcome = [&](uint32_t, uint64_t, uint32_t) {
        std::lock_guard<std::mutex> lock(cbMu);
        welcomed = true;
        cbCv.notify_all();
    };
    cbs.onUserMovedRoom = [&](uint32_t uid, uint32_t roomId) {
        if (uid == 7u) {
            std::lock_guard<std::mutex> lock(cbMu);
            ++movedRoomCount;
            lastMovedRoomId = roomId;
            cbCv.notify_all();
        }
    };
    cbs.onVoiceReceived = [&](uint32_t senderUserId,
                              uint32_t voiceSeq,
                              RadioPreset preset,
                              bool,
                              const std::vector<uint8_t>& currentOpus,
                              const std::vector<uint8_t>&) {
        std::lock_guard<std::mutex> lock(cbMu);
        rxVoices.push_back(RxVoiceRecord{senderUserId, voiceSeq, preset, currentOpus});
        cbCv.notify_all();
    };

    KvpClientSession session(id, std::move(cbs));
    ConnectParams p;
    p.host = "127.0.0.1";
    p.port = srvPort;
    p.serverPubKeyBase64Url = util::encodeBase64Url(srvPub);
    session.connect(p);

    {
        std::unique_lock<std::mutex> lock(cbMu);
        REQUIRE(cbCv.wait_for(lock, std::chrono::milliseconds(4000), [&]() { return welcomed; }));
    }
    REQUIRE(session.currentRoomId() == 1u);

    // Phase 1: Same-room rekey in Room A (epoch 1 -> 2 -> 3) retains keyA2 in previousRoomKey_
    (void)enqueueControl(CmdType::RoomRekey, encodeRekeyPayload(1, 2, keyA2));
    const uint32_t seqAfterRoomARekey =
        enqueueControl(CmdType::RoomRekey, encodeRekeyPayload(1, 3, keyA3));
    {
        std::unique_lock<std::mutex> lock(srvMu);
        REQUIRE(srvCv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return lastClientAckedRelSeq >= seqAfterRoomARekey;
        }));
    }

    enqueueVoice(88, 1, 2, 10, keyA2, RadioPreset::Clean, {0x10, 0x02});
    enqueueVoice(88, 1, 3, 11, keyA3, RadioPreset::Clean, {0x10, 0x03});
    {
        std::unique_lock<std::mutex> lock(cbMu);
        REQUIRE(cbCv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            for (const auto& v : rxVoices) {
                if (v.voiceSeq == 11u) return true;
            }
            return false;
        }));
        REQUIRE(rxVoices.size() == 2);
        CHECK(rxVoices[0].voiceSeq == 10u);
        CHECK(rxVoices[0].opus == std::vector<uint8_t>{0x10, 0x02});
        CHECK(rxVoices[1].voiceSeq == 11u);
        CHECK(rxVoices[1].opus == std::vector<uint8_t>{0x10, 0x03});
        rxVoices.clear();
    }

    // Phase 2: Switch from Room A (epoch 3) to Room B (epoch 1 < 3)
    (void)enqueueControl(CmdType::RoomRekey, encodeRekeyPayload(2, 1, keyB1));
    const uint32_t seqAfterRoomBJoin =
        enqueueControl(CmdType::RoomJoin, encodeJoinPayload(7, 2));
    {
        std::unique_lock<std::mutex> lock(cbMu);
        REQUIRE(cbCv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return movedRoomCount >= 1u && lastMovedRoomId == 2u;
        }));
    }
    {
        std::unique_lock<std::mutex> lock(srvMu);
        REQUIRE(srvCv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return lastClientAckedRelSeq >= seqAfterRoomBJoin;
        }));
    }
    CHECK(session.currentRoomId() == 2u);

    // Send stale Room A keys first (epoch 2 prevRoomKey, epoch 3 old currentRoomKey,
    // epoch 1 old keyA1, forged roomId=2 epoch=2 with keyA2), followed by valid Room B epoch=1 keyB1.
    enqueueVoice(99, 1, 2, 20, keyA2, RadioPreset::Clean, {0xFA, 0x20});
    enqueueVoice(99, 1, 3, 21, keyA3, RadioPreset::Clean, {0xFA, 0x21});
    enqueueVoice(99, 1, 1, 22, keyA1, RadioPreset::Clean, {0xFA, 0x22});
    enqueueVoice(99, 2, 2, 23, keyA2, RadioPreset::Clean, {0xFA, 0x23});
    enqueueVoice(99, 2, 1, 24, keyB1, RadioPreset::TacticalVHF, {0xDE, 0xAD, 0xBE, 0xEF});

    {
        std::unique_lock<std::mutex> lock(cbMu);
        REQUIRE(cbCv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            for (const auto& v : rxVoices) {
                if (v.voiceSeq == 24u) return true;
            }
            return false;
        }));
        REQUIRE(rxVoices.size() == 1);
        CHECK(rxVoices[0].senderUserId == 99u);
        CHECK(rxVoices[0].voiceSeq == 24u);
        CHECK(rxVoices[0].preset == RadioPreset::TacticalVHF);
        CHECK(rxVoices[0].opus == std::vector<uint8_t>{0xDE, 0xAD, 0xBE, 0xEF});
    }

    // Outgoing voice must also use Room B (roomId=2, keyEpoch=1, keyB1)
    session.sendVoiceFrame({0xCA, 0xFE}, RadioPreset::TacticalVHF, false, std::nullopt);
    {
        std::unique_lock<std::mutex> lock(srvMu);
        REQUIRE(srvCv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return !rxRawClientVoicePackets.empty();
        }));
        const auto& txPkt = rxRawClientVoicePackets.back();
        auto hdr = peekVoiceHeader(txPkt);
        REQUIRE(hdr.has_value());
        CHECK(hdr->roomId == 2u);
        CHECK(hdr->keyEpoch == 1u);
        auto parsed = parseVoicePacket(txPkt, keyB1);
        REQUIRE(parsed.has_value());
        CHECK(parsed->currentOpusFrame == std::vector<uint8_t>{0xCA, 0xFE});
        CHECK_FALSE(parseVoicePacket(txPkt, keyA3).has_value());
    }

    session.disconnect();
    stopServer.store(true, std::memory_order_release);
    serverThread.join();

#if defined(_WIN32)
    closesocket(srvSock);
    WSACleanup();
#else
    close(srvSock);
#endif
}

TEST_CASE("CR-003: Handshake NicknameTaken/NicknameLimitReached and connected priority/nickname commands",
          "[core][net][cr-003]") {
    ensureCryptoInit();

    auto [srvPub, srvPriv] = generateX25519Keypair();

    // Part A: ServerHello handshake rejection mapping (NicknameTaken = 13, NicknameLimitReached = 14)
    for (const auto& [rawCode, expectedCode, expectedSnippet] :
         std::vector<std::tuple<uint16_t, ErrorCode, std::string>>{
             {13u, ErrorCode::NicknameTaken, "already taken"},
             {14u, ErrorCode::NicknameLimitReached, "limit reached"}}) {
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
        DWORD rcvTimeoutMs = 3000;
        setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));
#else
        struct timeval tv{};
        tv.tv_sec = 3;
        setsockopt(srvSock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

        std::thread rejectThread([&]() {
            std::vector<uint8_t> buf(2048);
            sockaddr_in peer{};
            socklen_t peerLen = sizeof(peer);
            const int n = recvfrom(srvSock,
                                   reinterpret_cast<char*>(buf.data()),
                                   static_cast<int>(buf.size()),
                                   0,
                                   reinterpret_cast<sockaddr*>(&peer),
                                   &peerLen);
            if (n > 0) {
                auto sh = buildMockServerHello(
                    std::span<const uint8_t>(buf.data(), static_cast<size_t>(n)),
                    srvPriv, srvPub, nullptr, 0x01020304u, false, rawCode, "nick conflict");
                sendto(srvSock,
                       reinterpret_cast<const char*>(sh.data()),
                       static_cast<int>(sh.size()),
                       0,
                       reinterpret_cast<const sockaddr*>(&peer),
                       peerLen);
            }
        });

        core::IdentityManager id;
        std::array<uint8_t, 32> seed{};
        seed.fill(0x66);
        REQUIRE(id.loadFromSeed(seed, "RejectTest"));

        std::mutex mu;
        std::condition_variable cv;
        std::vector<std::pair<ErrorCode, std::string>> errs;
        SessionCallbacks cbs;
        cbs.onError = [&](ErrorCode code, const std::string& details) {
            std::lock_guard<std::mutex> lock(mu);
            errs.emplace_back(code, details);
            cv.notify_all();
        };

        KvpClientSession session(id, std::move(cbs));
        ConnectParams p;
        p.host = "127.0.0.1";
        p.port = srvPort;
        p.serverPubKeyBase64Url = util::encodeBase64Url(srvPub);
        session.connect(p);

        {
            std::unique_lock<std::mutex> lock(mu);
            REQUIRE(cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() { return !errs.empty(); }));
        }
        session.disconnect();
        rejectThread.join();

#if defined(_WIN32)
        closesocket(srvSock);
        WSACleanup();
#else
        close(srvSock);
#endif

        REQUIRE(errs.size() == 1);
        CHECK(errs[0].first == expectedCode);
        CHECK(errs[0].second.find(expectedSnippet) != std::string::npos);
        CHECK(errs[0].second.find("nick conflict") != std::string::npos);
    }

    // Part B: Connected VoiceCoreEngineImpl priority speaker flags, ModAction, and nickname update/rejects
    const auto tempDir = std::filesystem::temp_directory_path() / "kvp_cr003_test";
    std::filesystem::remove_all(tempDir);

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
    std::vector<std::vector<uint8_t>> rxModActions;
    std::vector<std::string> rxNickRequests;

    std::thread serverThread([&]() {
        SessionKeys keys{};
        bool handshaked = false;
        const uint32_t sessionId = 0x778899AAu;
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
                auto sh = buildMockServerHello(pkt, srvPriv, srvPub, &keys, sessionId);
                sendto(srvSock, reinterpret_cast<const char*>(sh.data()), static_cast<int>(sh.size()),
                       0, reinterpret_cast<const sockaddr*>(&peer), peerLen);
                handshaked = true;

                // Initial USER_LIST with self (#7, Alpha, priority=false) and user (#8, Commander, priority=true)
                std::vector<uint8_t> ulist;
                ulist.push_back(0); // chunkIndex
                ulist.push_back(1); // totalChunks
                util::writeU16BE(ulist, 2);
                util::writeU32BE(ulist, 7u);
                auto b7 = encodeMockUserRecordBody(1, 0, 127, 0x00, "Alpha", "Member");
                ulist.insert(ulist.end(), b7.begin(), b7.end());
                util::writeU32BE(ulist, 8u);
                auto b8 = encodeMockUserRecordBody(1, 10, 255, StateFlags::IsPrioritySpeaker, "Commander", "Officer");
                ulist.insert(ulist.end(), b8.begin(), b8.end());
                sendCtrl(CmdType::UserList, std::move(ulist));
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

                    if (ctrl->cmdType == CmdType::ModAction && ctrl->cmdPayload.size() >= 10) {
                        {
                            std::lock_guard<std::mutex> lock(srvMu);
                            rxModActions.push_back(ctrl->cmdPayload);
                        }
                        const uint8_t action = ctrl->cmdPayload[0];
                        const uint32_t targetId = util::readU32BE(ctrl->cmdPayload.data() + 1);
                        if (targetId == 8u &&
                            (action == ModAction::PrioritySpeakerOn || action == ModAction::PrioritySpeakerOff)) {
                            const uint8_t flags =
                                (action == ModAction::PrioritySpeakerOn) ? StateFlags::IsPrioritySpeaker : 0x00;
                            sendCtrl(CmdType::UserState,
                                     encodeMockCmdUserState(2, 8u, 1, 10, 255, flags, "Commander", "Officer"));
                        }
                    } else if (ctrl->cmdType == CmdType::UserState && ctrl->cmdPayload.size() >= 3) {
                        const uint8_t updateMask = ctrl->cmdPayload[0];
                        if ((updateMask & UserUpdateMask::Nickname) != 0) {
                            const uint8_t nlen = ctrl->cmdPayload[2];
                            if (3u + nlen <= ctrl->cmdPayload.size()) {
                                const std::string nick(
                                    reinterpret_cast<const char*>(ctrl->cmdPayload.data() + 3), nlen);
                                {
                                    std::lock_guard<std::mutex> lock(srvMu);
                                    rxNickRequests.push_back(nick);
                                }
                                auto encodeErr = [](uint16_t code, std::string_view msg) {
                                    std::vector<uint8_t> out;
                                    util::writeU16BE(out, code);
                                    util::writeU16BE(out, static_cast<uint16_t>(msg.size()));
                                    out.insert(out.end(), msg.begin(), msg.end());
                                    return out;
                                };
                                if (nick == "TakenNick") {
                                    sendCtrl(CmdType::Error, encodeErr(13u, "TakenNick"));
                                } else if (nick == "LimitNick") {
                                    sendCtrl(CmdType::Error, encodeErr(14u, "max 5 claimed nicknames"));
                                } else {
                                    sendCtrl(CmdType::UserState,
                                             encodeMockCmdUserState(2, 7u, 1, 0, 127, 0x00, nick, "Member"));
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    class Cr003Listener final : public IVoiceCoreListener {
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
        void onUserListUpdated(const std::vector<UserInfo>& users) override {
            std::lock_guard<std::mutex> lock(mu);
            userSnapshots.push_back(users);
            cv.notify_all();
        }
        void onUserJoined(const UserInfo&) override {}
        void onUserLeft(uint32_t) override {}
        void onUserUpdated(const UserInfo& user) override {
            std::lock_guard<std::mutex> lock(mu);
            updatedUsers.push_back(user);
            cv.notify_all();
        }
        void onUserSpeakingChanged(uint32_t, bool, RadioPreset) override {}
        void onChatMessage(const ChatMessage&) override {}
        void onInputLevelMeter(float, bool) override {}
        void onTelemetryUpdated(const NetworkTelemetry&) override {}
        void onInviteCreated(const std::string&) override {}
        void onAudioDevicesChanged() override {}

        std::mutex mu;
        std::condition_variable cv;
        uint32_t welcomedUserId = 0;
        std::vector<ConnectionState> states;
        std::vector<std::vector<UserInfo>> userSnapshots;
        std::vector<UserInfo> updatedUsers;
        std::vector<std::pair<ErrorCode, std::string>> errors;
    };

    core::VoiceCoreEngineImpl engine;
    REQUIRE(engine.initialize(tempDir.string()));
    engine.audioDeviceForTest().setVirtualDevicesForTest(true, true);
    engine.clearPendingAudioErrorForTest();
    REQUIRE(engine.createNewIdentity("Alpha").has_value());

    Cr003Listener listener;
    engine.setListener(&listener);

    ConnectParams cp;
    cp.host = "127.0.0.1";
    cp.port = srvPort;
    cp.serverPubKeyBase64Url = util::encodeBase64Url(srvPub);
    engine.connect(cp);

    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return listener.welcomedUserId == 7u && !listener.userSnapshots.empty();
        }));
        REQUIRE(listener.userSnapshots.back().size() == 2);
        CHECK(listener.userSnapshots.back()[0].id == 7u);
        CHECK_FALSE(listener.userSnapshots.back()[0].isPrioritySpeaker);
        CHECK(listener.userSnapshots.back()[1].id == 8u);
        CHECK(listener.userSnapshots.back()[1].isPrioritySpeaker);
    }

    // 1. Toggle priority speaker OFF on user 8
    engine.setUserPrioritySpeaker(8u, false);
    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            for (const auto& u : listener.updatedUsers) {
                if (u.id == 8u && !u.isPrioritySpeaker) return true;
            }
            return false;
        }));
    }

    // 2. Reject nickname changes (NicknameTaken & NicknameLimitReached):
    //    error forwarded to UI, session remains Connected, local identity nickname stays "Alpha"!
    engine.setNickname("TakenNick");
    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return !listener.errors.empty();
        }));
        CHECK(listener.errors.back().first == ErrorCode::NicknameTaken);
        CHECK(listener.errors.back().second.find("already taken") != std::string::npos);
        CHECK(listener.errors.back().second.find("TakenNick") != std::string::npos);
    }
    CHECK(engine.getConnectionState() == ConnectionState::Connected);
    CHECK(engine.getIdentity().nickname == "Alpha");

    engine.setNickname("LimitNick");
    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            return listener.errors.size() >= 2;
        }));
        CHECK(listener.errors.back().first == ErrorCode::NicknameLimitReached);
        CHECK(listener.errors.back().second.find("limit reached") != std::string::npos);
    }
    CHECK(engine.getConnectionState() == ConnectionState::Connected);
    CHECK(engine.getIdentity().nickname == "Alpha");

    // 3. Accepted nickname change: only confirmed by server USER_STATE(Updated)
    engine.setNickname("Bravo");
    {
        std::unique_lock<std::mutex> lock(listener.mu);
        REQUIRE(listener.cv.wait_for(lock, std::chrono::milliseconds(4000), [&]() {
            for (const auto& u : listener.updatedUsers) {
                if (u.id == 7u && u.nickname == "Bravo") return true;
            }
            return false;
        }));
    }
    CHECK(engine.getIdentity().nickname == "Bravo");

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
    REQUIRE(rxModActions.size() == 1);
    CHECK(rxModActions[0] == encodeCmdModAction(ModAction::PrioritySpeakerOff, 8u, 0u, ""));
    REQUIRE(rxNickRequests.size() == 3);
    CHECK(rxNickRequests[0] == "TakenNick");
    CHECK(rxNickRequests[1] == "LimitNick");
    CHECK(rxNickRequests[2] == "Bravo");
}
