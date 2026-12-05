#include "audio/JitterBuffer.h"
#include "audio/OpusCodec.h"
#include "audio/RadioDspEffect.h"
#include "core/ByteOrder.h"
#include "core/IdentityManager.h"
#include "core/InviteLink.h"
#include "core/VoiceCoreEngine.h"
#include "net/ControlArq.h"
#include "net/UdpSocket.h"
#include "net/KvpClientSession.h"
#include "net/KvpCrypto.h"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

constexpr float kPi = 3.14159265358979323846f;

uint64_t steadyMs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

uint64_t steadyUs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

uint64_t wallMs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
}

std::array<float, kvp::audio::kFrameSamples> generateSineFrame(float freqHz, float amp, float& phase) {
    std::array<float, kvp::audio::kFrameSamples> pcm{};
    const float step = 2.0f * kPi * freqHz / static_cast<float>(kvp::audio::kSampleRateHz);
    for (size_t i = 0; i < pcm.size(); ++i) {
        pcm[i] = amp * std::sin(phase);
        phase += step;
        if (phase > 2.0f * kPi) {
            phase -= 2.0f * kPi;
        }
    }
    return pcm;
}

struct BotArgs {
    std::string mode = "bot"; // bot | roam-probe | rekey-probe | room-delete-rekey-probe
    std::string url;
    std::string configDir;
    std::string nick = "KvpBot";
    std::string recoveryKey;
    bool exportRecovery = false;
    bool headerMasking = false;
    bool talk = false;
    int durationMs = 3000;
    int preset = 1; // TacticalVHF
    uint32_t kickTargetId = 0;
    uint32_t joinRoomId = 0;
    float toneHz = 440.0f;
    std::string outPacketHexFile;
};

void printUsage() {
    std::cerr << "Usage: kvp_bot --url <kvp://...> --config-dir <dir> [options]\n"
              << "  --mode <bot|roam-probe|rekey-probe|room-delete-rekey-probe>\n"
              << "  --nick <name>\n"
              << "  --recovery-key <XXXX-...>\n"
              << "  --export-rk\n"
              << "  --header-masking\n"
              << "  --talk\n"
              << "  --preset <0..3>\n"
              << "  --duration-ms <ms>\n"
              << "  --kick-user <id>\n"
              << "  --join-room <id>\n"
              << "  --tone-hz <freq>\n";
}

bool parseArgs(int argc, char* argv[], BotArgs& args) {
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto needVal = [&](const char* flag) -> std::optional<std::string> {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << flag << "\n";
                return std::nullopt;
            }
            return std::string(argv[++i]);
        };
        if (a == "--mode") {
            auto v = needVal("--mode");
            if (!v) return false;
            args.mode = *v;
        } else if (a == "--url") {
            auto v = needVal("--url");
            if (!v) return false;
            args.url = *v;
        } else if (a == "--config-dir") {
            auto v = needVal("--config-dir");
            if (!v) return false;
            args.configDir = *v;
        } else if (a == "--nick") {
            auto v = needVal("--nick");
            if (!v) return false;
            args.nick = *v;
        } else if (a == "--recovery-key") {
            auto v = needVal("--recovery-key");
            if (!v) return false;
            args.recoveryKey = *v;
        } else if (a == "--export-rk") {
            args.exportRecovery = true;
        } else if (a == "--header-masking") {
            args.headerMasking = true;
        } else if (a == "--talk") {
            args.talk = true;
        } else if (a == "--preset") {
            auto v = needVal("--preset");
            if (!v) return false;
            args.preset = std::stoi(*v);
        } else if (a == "--duration-ms") {
            auto v = needVal("--duration-ms");
            if (!v) return false;
            args.durationMs = std::stoi(*v);
        } else if (a == "--kick-user") {
            auto v = needVal("--kick-user");
            if (!v) return false;
            args.kickTargetId = static_cast<uint32_t>(std::stoul(*v));
        } else if (a == "--join-room") {
            auto v = needVal("--join-room");
            if (!v) return false;
            args.joinRoomId = static_cast<uint32_t>(std::stoul(*v));
        } else if (a == "--tone-hz") {
            auto v = needVal("--tone-hz");
            if (!v) return false;
            args.toneHz = std::stof(*v);
        } else if (a == "--help" || a == "-h") {
            printUsage();
            return false;
        } else {
            std::cerr << "Unknown arg: " << a << "\n";
            return false;
        }
    }
    return !args.url.empty() && !args.configDir.empty();
}

bool initIdentity(kvp::core::IdentityManager& identity, const BotArgs& args) {
    if (!identity.initialize(args.configDir)) {
        std::cerr << "ERROR_INIT_DIR\n";
        return false;
    }
    if (!args.recoveryKey.empty()) {
        if (!identity.restoreFromRecoveryKey(args.recoveryKey, args.nick)) {
            std::cerr << "ERROR_INVALID_RECOVERY_KEY\n";
            return false;
        }
    } else if (!identity.isInitialized()) {
        auto rk = identity.createNewIdentity(args.nick);
        if (!rk) {
            std::cerr << "ERROR_CREATE_IDENTITY\n";
            return false;
        }
        if (args.exportRecovery) {
            std::cout << "RECOVERY_KEY=" << *rk << "\n";
        }
    } else {
        identity.setNickname(args.nick);
        if (args.exportRecovery) {
            if (auto rk = identity.exportRecoveryKey()) {
                std::cout << "RECOVERY_KEY=" << *rk << "\n";
            }
        }
    }
    return true;
}

// -----------------------------------------------------------------------------
// Mode 1: Standard headless bot using KvpClientSession + OpusEncoderWrapper +
//         JitterBuffer + RadioDspEffect (NO MiniAudioDevice / NO WASAPI / NO Qt)
// -----------------------------------------------------------------------------
int runStandardBot(const BotArgs& args, const kvp::ParsedInviteLink& parsed) {
    kvp::core::IdentityManager identity;
    if (!initIdentity(identity, args)) {
        return 2;
    }

    std::mutex mu;
    std::condition_variable cv;
    bool welcomed = false;
    bool disconnected = false;
    kvp::ErrorCode lastErr = kvp::ErrorCode::None;
    std::string lastErrDetails;
    uint32_t selfUserId = 0;
    uint64_t rxVoicePackets = 0;
    uint64_t rxPiggybackPackets = 0;
    uint64_t txVoicePackets = 0;
    uint64_t rxDecodedSamples = 0;
    uint32_t lastRttMs = 0;
    float maxRxLossPct = 0.0f;
    kvp::AntiLossLevel maxAntiLoss = kvp::AntiLossLevel::Normal;

    struct RxUserPipe {
        std::unique_ptr<kvp::audio::JitterBuffer> jb;
        kvp::audio::RadioDspEffect dsp;
        std::array<float, kvp::audio::kFrameSamples> pcm{};
    };
    std::mutex rxMu;
    std::unordered_map<uint32_t, RxUserPipe> rxPipes;

    kvp::net::SessionCallbacks cbs;
    cbs.onStateChanged = [&](kvp::ConnectionState st) {
        std::lock_guard<std::mutex> lk(mu);
        if (st == kvp::ConnectionState::Disconnected) {
            disconnected = true;
            cv.notify_all();
        }
    };
    cbs.onError = [&](kvp::ErrorCode code, const std::string& details) {
        std::lock_guard<std::mutex> lk(mu);
        lastErr = code;
        lastErrDetails = details;
        std::cout << "ERROR code=" << static_cast<uint16_t>(code) << " details=" << details << "\n" << std::flush;
        cv.notify_all();
    };
    cbs.onWelcome = [&](uint32_t uid, uint64_t perms, uint32_t roomId) {
        std::lock_guard<std::mutex> lk(mu);
        selfUserId = uid;
        welcomed = true;
        std::cout << "WELCOME user_id=" << uid << " room_id=" << roomId << " perms=" << perms << "\n" << std::flush;
        cv.notify_all();
    };
    cbs.onTelemetry = [&](const kvp::NetworkTelemetry& t) {
        std::lock_guard<std::mutex> lk(mu);
        lastRttMs = t.rttMs;
        if (t.rxLossPercent > maxRxLossPct) maxRxLossPct = t.rxLossPercent;
        if (static_cast<int>(t.antiLossLevel) > static_cast<int>(maxAntiLoss)) {
            maxAntiLoss = t.antiLossLevel;
        }
    };
    cbs.onVoiceReceived = [&](uint32_t senderId,
                              uint32_t voiceSeq,
                              kvp::RadioPreset preset,
                              bool dtx,
                              const std::vector<uint8_t>& curOpus,
                              const std::vector<uint8_t>& prevOpus) {
        std::lock_guard<std::mutex> rlk(rxMu);
        auto& pipe = rxPipes[senderId];
        if (!pipe.jb) {
            pipe.jb = std::make_unique<kvp::audio::JitterBuffer>(60);
        }
        pipe.jb->pushPacket(voiceSeq, preset, dtx, curOpus, prevOpus);
        ++rxVoicePackets;
        if (!prevOpus.empty()) {
            ++rxPiggybackPackets;
        }
    };

    kvp::net::KvpClientSession session(identity, std::move(cbs));

    kvp::ConnectParams cp;
    cp.host = parsed.host;
    cp.port = parsed.port;
    cp.serverPubKeyBase64Url = parsed.serverPubKeyBase64Url;
    cp.inviteCode = parsed.inviteCode;
    cp.enableHeaderMasking = args.headerMasking;

    session.connect(cp);

    {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait_for(lk, std::chrono::milliseconds(5000), [&]() {
            return welcomed || disconnected || lastErr != kvp::ErrorCode::None;
        });
        if (!welcomed) {
            std::cerr << "CONNECT_FAILED err=" << static_cast<uint16_t>(lastErr)
                      << " details=" << lastErrDetails << "\n";
            session.disconnect();
            return 3;
        }
    }

    if (args.joinRoomId != 0) {
        session.sendControlCommand(kvp::net::CmdType::RoomJoin, kvp::net::encodeCmdRoomJoin(args.joinRoomId));
    }
    if (args.kickTargetId != 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        session.sendControlCommand(kvp::net::CmdType::ModAction,
                                   kvp::net::encodeCmdModAction(1, args.kickTargetId, 0, "e2e-kick"));
    }

    kvp::audio::OpusEncoderWrapper encoder;
    if (!encoder.init(32000, true)) {
        std::cerr << "OPUS_INIT_FAILED\n";
        session.disconnect();
        return 4;
    }

    const auto preset = static_cast<kvp::RadioPreset>(std::clamp(args.preset, 0, 3));
    float phase = 0.0f;
    const uint64_t endMs = steadyMs() + static_cast<uint64_t>(std::max(100, args.durationMs));
    uint64_t nextTickMs = steadyMs();

    while (steadyMs() < endMs) {
        {
            std::lock_guard<std::mutex> lk(mu);
            if (disconnected) {
                break;
            }
        }

        const uint64_t now = steadyMs();
        if (now >= nextTickMs) {
            if (now - nextTickMs > 200) {
                nextTickMs = now;
            }
            nextTickMs += 20;

            // Pop and DSP-process any incoming frames to update rxLossPermille_
            float worstLoss = 0.0f;
            {
                std::lock_guard<std::mutex> rlk(rxMu);
                for (auto& [uid, pipe] : rxPipes) {
                    (void)uid;
                    if (!pipe.jb) continue;
                    const auto pop = pipe.jb->popFrame(pipe.pcm);
                    const float lossPct = pipe.jb->packetLossPercent();
                    if (lossPct > worstLoss) worstLoss = lossPct;
                    if (pop.hasAudio || pop.dtxEnd) {
                        const bool active = pipe.dsp.processFrame(
                            pipe.pcm, pop.radioPreset, pop.hasAudio, pop.dtxEnd, 0.35f, lossPct, true);
                        if (active) {
                            rxDecodedSamples += kvp::audio::kFrameSamples;
                        }
                    }
                }
            }
            session.setRxLossPermille(static_cast<uint16_t>(std::clamp(worstLoss * 10.0f, 0.0f, 1000.0f)));

            if (args.talk) {
                const auto al = session.antiLossLevel();
                if (al == kvp::AntiLossLevel::OpusFEC) {
                    encoder.setInBandFec(true, 6);
                } else if (al == kvp::AntiLossLevel::Piggyback) {
                    encoder.setInBandFec(true, 15);
                } else {
                    encoder.setInBandFec(false, 0);
                }

                auto pcm = generateSineFrame(args.toneHz, 0.35f, phase);
                auto opus = encoder.encode(pcm);
                if (!opus.empty()) {
                    session.sendVoiceFrame(opus, preset, false, std::nullopt);
                    ++txVoicePackets;
                }
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    if (args.talk && !disconnected) {
        std::array<float, kvp::audio::kFrameSamples> zeroPcm{};
        auto dtxOpus = encoder.encode(zeroPcm);
        if (!dtxOpus.empty()) {
            session.sendVoiceFrame(dtxOpus, preset, true, std::nullopt);
            ++txVoicePackets;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }

    const int finalAntiLoss = std::max(static_cast<int>(maxAntiLoss), static_cast<int>(session.antiLossLevel()));
    session.disconnect();

    std::cout << "SUMMARY user_id=" << selfUserId
              << " tx_voice=" << txVoicePackets
              << " rx_voice=" << rxVoicePackets
              << " rx_piggyback=" << rxPiggybackPackets
              << " rx_decoded_samples=" << rxDecodedSamples
              << " max_rx_loss_pct=" << maxRxLossPct
              << " max_antiloss=" << finalAntiLoss
              << " rtt_ms=" << lastRttMs
              << " err=" << static_cast<uint16_t>(lastErr)
              << "\n" << std::flush;

    return (lastErr == kvp::ErrorCode::SessionReplaced) ? 10 : 0;
}

// Helper: perform raw 1-RTT handshake using UdpSocket + KvpCrypto so probe modes
// can inspect RoomKey / KeyEpoch / local UDP port rebind timing directly.
struct RawClient {
    kvp::net::UdpSocket sock;
    kvp::net::Key32 serverPub{};
    kvp::net::Key32 maskKey{};
    bool masking = false;
    uint32_t sessionId = 0;
    uint32_t selfUserId = 0;
    uint32_t roomId = 1;
    uint32_t keyEpoch = 0;
    kvp::net::Key32 roomKey{};
    kvp::net::SessionKeys keys{};
    kvp::net::ControlArq arq;
    uint64_t wireSeq = 1;
    uint32_t voiceSeq = 1;

    bool sendPkt(std::vector<uint8_t> pkt) {
        if (masking) {
            if (!kvp::net::applyHeaderMask(pkt, maskKey)) return false;
        }
        return sock.send(pkt);
    }

    bool connectRaw(const kvp::core::IdentityManager& identity,
                    const kvp::ParsedInviteLink& parsed,
                    bool enableMasking) {
        auto pkBytes = kvp::util::decodeBase64Url(parsed.serverPubKeyBase64Url);
        if (!pkBytes || pkBytes->size() != 32) return false;
        std::memcpy(serverPub.data(), pkBytes->data(), 32);
        masking = enableMasking;
        maskKey = kvp::net::computeHeaderMaskKey(serverPub);

        if (!sock.open(parsed.host, parsed.port)) return false;

        auto [ePub, ePriv] = kvp::net::generateX25519Keypair();
        auto dhEs = kvp::net::computeX25519Shared(ePriv, serverPub);
        if (!dhEs) return false;
        const auto kInit = kvp::net::deriveKInit(*dhEs, ePub, serverPub);

        kvp::net::Nonce16 cNonce{};
        randombytes_buf(cNonce.data(), cNonce.size());
        const uint64_t tsMs = wallMs();
        const kvp::net::AuthMode authMode = parsed.inviteCode.empty()
            ? kvp::net::AuthMode::OpenOrRegistered
            : kvp::net::AuthMode::InviteCode;
        const std::string nick = identity.getIdentityInfo().nickname;
        const auto transcript = kvp::net::buildAuthTranscript(
            serverPub, ePub, tsMs, cNonce, authMode, nick, parsed.inviteCode);
        auto sig = identity.signDetached(transcript);
        if (!sig) return false;

        kvp::net::ClientHelloParams hp;
        hp.hasCookie = false;
        hp.eClientPub = ePub;
        hp.eClientPriv = ePriv;
        hp.serverStaticPub = serverPub;
        hp.clientSignPub = identity.publicKey();
        hp.timestampMs = tsMs;
        hp.clientNonce = cNonce;
        hp.authMode = authMode;
        hp.nickname = nick;
        hp.authSecret = parsed.inviteCode;
        hp.signature = *sig;

        auto ch1 = kvp::net::buildClientHello(hp, kInit);
        if (!ch1 || !sendPkt(*ch1)) return false;

        std::vector<uint8_t> buf(2048);
        const uint64_t deadline = steadyMs() + 5000;
        while (steadyMs() < deadline) {
            if (!sock.waitReadable(50)) continue;
            const int n = sock.receive(buf);
            if (n < 4) continue;
            std::span<uint8_t> pkt(buf.data(), static_cast<size_t>(n));
            if (masking && !kvp::net::removeHeaderMask(pkt, maskKey)) continue;
            const auto pt = static_cast<kvp::net::PacketType>(pkt[0]);
            if (pt == kvp::net::PacketType::CookieChallenge) {
                auto cc = kvp::net::parseCookieChallenge(pkt);
                if (!cc) continue;
                hp.hasCookie = true;
                hp.cookie = cc->cookie;
                auto ch2 = kvp::net::buildClientHello(hp, kInit);
                if (!ch2 || !sendPkt(*ch2)) return false;
            } else if (pt == kvp::net::PacketType::ServerHello) {
                auto sh = kvp::net::parseServerHello(pkt, ePriv, ePub, *dhEs, serverPub, identity.publicKey(), keys);
                if (!sh || !sh->accepted || sh->statusCode != 0) return false;
                sessionId = sh->sessionId;
                selfUserId = sh->selfUserId;
                roomId = sh->assignedRoomId;
                keyEpoch = sh->keyEpoch;
                roomKey = sh->roomKey;
                return true;
            }
        }
        return false;
    }

    void flushArq(uint64_t nowMs) {
        bool timedOut = false;
        auto frames = arq.pollTransmit(nowMs, 20, sessionId, wireSeq, timedOut);
        for (const auto& f : frames) {
            (void)sendPkt(kvp::net::buildControlPacket(f, kvp::net::Direction::ClientToServer, keys.kC2s));
        }
    }
};

// -----------------------------------------------------------------------------
// Mode 2: Roaming probe — binds local UDP port P1, receives voice, calls
//         sock.rebind() -> new UDP port P2, sends RoamPing, measures recovery
//         latency until RoamPong AND next Voice packet arrive on P2 (< 100 ms).
// -----------------------------------------------------------------------------
int runRoamProbe(const BotArgs& args, const kvp::ParsedInviteLink& parsed) {
    kvp::core::IdentityManager identity;
    if (!initIdentity(identity, args)) return 2;

    RawClient rc;
    if (!rc.connectRaw(identity, parsed, args.headerMasking)) {
        std::cerr << "ROAM_CONNECT_FAILED\n";
        return 3;
    }
    const std::string epBefore = rc.sock.localEndpointKey();
    std::cout << "WELCOME user_id=" << rc.selfUserId << " ep_before=" << epBefore << "\n" << std::flush;

    // Wait for at least 1 incoming voice packet on P1 before rebinding
    std::vector<uint8_t> buf(2048);
    bool gotVoiceBefore = false;
    uint64_t deadline = steadyMs() + 5000;
    while (steadyMs() < deadline && !gotVoiceBefore) {
        if (rc.sock.waitReadable(20)) {
            int n = rc.sock.receive(buf);
            if (n >= 4) {
                std::span<uint8_t> pkt(buf.data(), static_cast<size_t>(n));
                if (!rc.masking || kvp::net::removeHeaderMask(pkt, rc.maskKey)) {
                    const auto pt = static_cast<kvp::net::PacketType>(pkt[0]);
                    if (pt == kvp::net::PacketType::Control) {
                        if (auto cp = kvp::net::parseControlPacket(pkt, kvp::net::Direction::ServerToClient, rc.keys.kS2c)) {
                            rc.arq.onReceive(*cp, steadyMs());
                            rc.flushArq(steadyMs());
                        }
                    } else if (pt == kvp::net::PacketType::Voice) {
                        if (auto vp = kvp::net::parseVoicePacket(pkt, rc.roomKey)) {
                            gotVoiceBefore = true;
                        }
                    }
                }
            }
        }
    }
    if (!gotVoiceBefore) {
        std::cerr << "ROAM_NO_VOICE_BEFORE_REBIND\n";
        return 4;
    }

    // Rebind local UDP socket to a brand-new OS port and send RoamPing
    const uint64_t tStartUs = steadyUs();
    if (!rc.sock.rebind()) {
        std::cerr << "ROAM_REBIND_FAILED\n";
        return 5;
    }
    const std::string epAfter = rc.sock.localEndpointKey();
    if (epAfter == epBefore) {
        std::cerr << "ROAM_PORT_DID_NOT_CHANGE ep=" << epAfter << "\n";
        return 6;
    }

    const uint64_t token = 0xCAFEBABE12345678ULL;
    kvp::net::RoamPacketData ping;
    ping.type = kvp::net::PacketType::RoamPing;
    ping.sessionId = rc.sessionId;
    ping.wireSeq = rc.wireSeq++;
    ping.clientSendTimeUs = tStartUs;
    ping.challengeToken = token;
    if (!rc.sendPkt(kvp::net::buildRoamPacket(ping, kvp::net::Direction::ClientToServer, rc.keys.kC2s))) {
        std::cerr << "ROAM_SEND_PING_FAILED\n";
        return 7;
    }

    uint64_t pongUs = 0;
    uint64_t firstVoiceAfterUs = 0;
    deadline = steadyMs() + 2000;
    while (steadyMs() < deadline && (pongUs == 0 || firstVoiceAfterUs == 0)) {
        if (!rc.sock.waitReadable(10)) continue;
        const int n = rc.sock.receive(buf);
        if (n < 4) continue;
        std::span<uint8_t> pkt(buf.data(), static_cast<size_t>(n));
        if (rc.masking && !kvp::net::removeHeaderMask(pkt, rc.maskKey)) continue;
        const auto pt = static_cast<kvp::net::PacketType>(pkt[0]);
        if (pt == kvp::net::PacketType::RoamPong) {
            auto pong = kvp::net::parseRoamPacket(pkt, kvp::net::Direction::ServerToClient, rc.keys.kS2c);
            if (pong && pong->challengeToken == token && pongUs == 0) {
                pongUs = steadyUs();
            }
        } else if (pt == kvp::net::PacketType::Voice) {
            if (auto vp = kvp::net::parseVoicePacket(pkt, rc.roomKey)) {
                if (pongUs != 0 && firstVoiceAfterUs == 0) {
                    firstVoiceAfterUs = steadyUs();
                }
            }
        }
    }

    if (pongUs == 0 || firstVoiceAfterUs == 0) {
        std::cerr << "ROAM_TIMEOUT pongUs=" << pongUs << " voiceUs=" << firstVoiceAfterUs << "\n";
        return 8;
    }

    const double pongMs = static_cast<double>(pongUs - tStartUs) / 1000.0;
    const double voiceRecoverMs = static_cast<double>(firstVoiceAfterUs - tStartUs) / 1000.0;
    std::cout << "ROAM_OK ep_before=" << epBefore
              << " ep_after=" << epAfter
              << " pong_ms=" << pongMs
              << " voice_recover_ms=" << voiceRecoverMs << "\n" << std::flush;

    return (voiceRecoverMs < 100.0 && pongMs < 100.0) ? 0 : 9;
}

// -----------------------------------------------------------------------------
// Mode 3: Rekey probe — joins room, captures RoomKey epoch 1, waits for
//         CMD_ROOM_REKEY (epoch > 1) after another member is kicked, captures
//         new Voice packet from epoch 2, and asserts old epoch-1 RoomKey FAILS
//         to decrypt the new Voice packet while epoch-2 RoomKey SUCCEEDS.
// -----------------------------------------------------------------------------
int runRekeyProbe(const BotArgs& args, const kvp::ParsedInviteLink& parsed) {
    kvp::core::IdentityManager identity;
    if (!initIdentity(identity, args)) return 2;

    RawClient rc;
    if (!rc.connectRaw(identity, parsed, args.headerMasking)) {
        std::cerr << "REKEY_CONNECT_FAILED\n";
        return 3;
    }

    const uint32_t oldEpoch = rc.keyEpoch;
    const kvp::net::Key32 oldKey = rc.roomKey;
    std::cout << "WELCOME user_id=" << rc.selfUserId << " initial_epoch=" << oldEpoch << "\n" << std::flush;

    bool gotRekey = false;
    bool oldKeyRejectedNewPkt = false;
    bool newKeyAcceptedNewPkt = false;
    uint32_t newEpoch = oldEpoch;
    kvp::net::Key32 newKey{};

    std::vector<uint8_t> buf(2048);
    const uint64_t deadline = steadyMs() + static_cast<uint64_t>(std::max(2000, args.durationMs));
    while (steadyMs() < deadline) {
        if (!rc.sock.waitReadable(20)) {
            rc.flushArq(steadyMs());
            continue;
        }
        const int n = rc.sock.receive(buf);
        if (n < 4) continue;
        std::span<uint8_t> pkt(buf.data(), static_cast<size_t>(n));
        if (rc.masking && !kvp::net::removeHeaderMask(pkt, rc.maskKey)) continue;
        const auto pt = static_cast<kvp::net::PacketType>(pkt[0]);
        if (pt == kvp::net::PacketType::Control) {
            auto cp = kvp::net::parseControlPacket(pkt, kvp::net::Direction::ServerToClient, rc.keys.kS2c);
            if (!cp) continue;
            auto cmds = rc.arq.onReceive(*cp, steadyMs());
            for (const auto& cmd : cmds) {
                if (cmd.cmdType == kvp::net::CmdType::RoomRekey) {
                    if (auto rk = kvp::net::decodeCmdRoomRekey(cmd.payload)) {
                        if (rk->keyEpoch > oldEpoch) {
                            newEpoch = rk->keyEpoch;
                            newKey = rk->roomKey;
                            gotRekey = true;
                            std::cout << "REKEY_RECEIVED old_epoch=" << oldEpoch
                                      << " new_epoch=" << newEpoch << "\n" << std::flush;
                        }
                    }
                }
            }
            rc.flushArq(steadyMs());
        } else if (pt == kvp::net::PacketType::Voice && gotRekey) {
            auto hdr = kvp::net::peekVoiceHeader(pkt);
            if (hdr && hdr->keyEpoch == newEpoch) {
                const auto oldTry = kvp::net::parseVoicePacket(pkt, oldKey);
                const auto newTry = kvp::net::parseVoicePacket(pkt, newKey);
                oldKeyRejectedNewPkt = !oldTry.has_value();
                newKeyAcceptedNewPkt = newTry.has_value();
                if (oldKeyRejectedNewPkt && newKeyAcceptedNewPkt) {
                    break;
                }
            }
        }
    }

    std::cout << "REKEY_VERIFY got_rekey=" << (gotRekey ? 1 : 0)
              << " old_key_rejected=" << (oldKeyRejectedNewPkt ? 1 : 0)
              << " new_key_accepted=" << (newKeyAcceptedNewPkt ? 1 : 0)
              << " new_epoch=" << newEpoch << "\n" << std::flush;

    return (gotRekey && oldKeyRejectedNewPkt && newKeyAcceptedNewPkt) ? 0 : 11;
}

// -----------------------------------------------------------------------------
// Mode 4: CR-002 Room-Delete Rekey probe — joins --join-room <id>, captures
//         target room's RoomKey, waits for admin to delete that room, verifies:
//         1) CMD_ROOM_REKEY(roomId=1, lobbyEpoch, lobbyKey)
//         2) CMD_ROOM_JOIN(selfUserId, roomId=1)
//         3) CMD_ROOM_DELETE(targetRoomId)
//         4) Voice packets in Lobby (roomId=1) reject targetRoomKey and accept lobbyKey.
// -----------------------------------------------------------------------------
int runRoomDeleteRekeyProbe(const BotArgs& args, const kvp::ParsedInviteLink& parsed) {
    if (args.joinRoomId <= 1) {
        std::cerr << "ROOM_DELETE_PROBE_REQUIRES_JOIN_ROOM_GT_1\n";
        return 1;
    }

    kvp::core::IdentityManager identity;
    if (!initIdentity(identity, args)) return 2;

    RawClient rc;
    if (!rc.connectRaw(identity, parsed, args.headerMasking)) {
        std::cerr << "DELETE_REKEY_CONNECT_FAILED\n";
        return 3;
    }
    std::cout << "WELCOME user_id=" << rc.selfUserId
              << " room_id=" << rc.roomId
              << " initial_epoch=" << rc.keyEpoch << "\n" << std::flush;

    rc.arq.enqueue(kvp::net::CmdType::RoomJoin, kvp::net::encodeCmdRoomJoin(args.joinRoomId));
    rc.flushArq(steadyMs());

    bool joinedTarget = false;
    bool gotRekey = false;
    bool gotMovedToLobby = false;
    bool gotRoomDelete = false;
    bool oldRoomKeyRejected = false;
    bool newLobbyKeyAccepted = false;

    kvp::net::Key32 targetRoomKey{};
    uint32_t targetEpoch = 0;
    kvp::net::Key32 lobbyKey{};
    uint32_t lobbyEpoch = 0;

    std::vector<uint8_t> buf(2048);
    const uint64_t deadline = steadyMs() + static_cast<uint64_t>(std::max(3000, args.durationMs));
    uint64_t lastKeepAliveMs = steadyMs();

    while (steadyMs() < deadline) {
        const uint64_t nowMs = steadyMs();
        if (nowMs - lastKeepAliveMs >= 1000) {
            kvp::net::KeepAlivePacketData ka;
            ka.sessionId = rc.sessionId;
            ka.wireSeq = rc.wireSeq++;
            ka.timestampMs = wallMs();
            (void)rc.sendPkt(kvp::net::buildKeepAlivePacket(ka, kvp::net::Direction::ClientToServer, rc.keys.kC2s));
            lastKeepAliveMs = nowMs;
        }

        if (!rc.sock.waitReadable(20)) {
            rc.flushArq(steadyMs());
            continue;
        }
        const int n = rc.sock.receive(buf);
        if (n < 4) continue;
        std::span<uint8_t> pkt(buf.data(), static_cast<size_t>(n));
        if (rc.masking && !kvp::net::removeHeaderMask(pkt, rc.maskKey)) continue;
        const auto pt = static_cast<kvp::net::PacketType>(pkt[0]);
        if (pt == kvp::net::PacketType::Control) {
            auto cp = kvp::net::parseControlPacket(pkt, kvp::net::Direction::ServerToClient, rc.keys.kS2c);
            if (!cp) continue;
            auto cmds = rc.arq.onReceive(*cp, steadyMs());
            for (const auto& cmd : cmds) {
                if (cmd.cmdType == kvp::net::CmdType::RoomRekey) {
                    if (auto rk = kvp::net::decodeCmdRoomRekey(cmd.payload)) {
                        if (!joinedTarget && rk->roomId == args.joinRoomId) {
                            joinedTarget = true;
                            targetEpoch = rk->keyEpoch;
                            targetRoomKey = rk->roomKey;
                            std::cout << "JOINED_TARGET room_id=" << rk->roomId
                                      << " epoch=" << targetEpoch << "\n" << std::flush;
                        } else if (joinedTarget && rk->roomId == 1) {
                            gotRekey = true;
                            lobbyEpoch = rk->keyEpoch;
                            lobbyKey = rk->roomKey;
                            std::cout << "LOBBY_REKEY_RECEIVED room_id=" << rk->roomId
                                      << " epoch=" << lobbyEpoch << "\n" << std::flush;
                        }
                    }
                } else if (cmd.cmdType == kvp::net::CmdType::RoomJoin) {
                    if (auto rj = kvp::net::decodeCmdRoomJoin(cmd.payload)) {
                        if (joinedTarget && rj->userId == rc.selfUserId && rj->roomId == 1) {
                            gotMovedToLobby = true;
                            std::cout << "MOVED_TO_LOBBY user_id=" << rj->userId
                                      << " room_id=" << rj->roomId << "\n" << std::flush;
                        }
                    }
                } else if (cmd.cmdType == kvp::net::CmdType::RoomDelete) {
                    if (auto delId = kvp::net::decodeCmdRoomDelete(cmd.payload)) {
                        if (joinedTarget && *delId == args.joinRoomId) {
                            gotRoomDelete = true;
                            std::cout << "ROOM_DELETE_RECEIVED room_id=" << *delId << "\n" << std::flush;
                        }
                    }
                }
            }
            rc.flushArq(steadyMs());
        } else if (pt == kvp::net::PacketType::Voice && gotRekey) {
            auto hdr = kvp::net::peekVoiceHeader(pkt);
            if (hdr && hdr->roomId == 1 && hdr->keyEpoch == lobbyEpoch) {
                const auto oldTry = kvp::net::parseVoicePacket(pkt, targetRoomKey);
                const auto newTry = kvp::net::parseVoicePacket(pkt, lobbyKey);
                oldRoomKeyRejected = !oldTry.has_value();
                newLobbyKeyAccepted = newTry.has_value();
                if (joinedTarget && gotRekey && gotMovedToLobby && gotRoomDelete &&
                    oldRoomKeyRejected && newLobbyKeyAccepted) {
                    break;
                }
            }
        }
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    rc.flushArq(steadyMs());

    std::cout << "DELETE_REKEY_VERIFY joined_target=" << (joinedTarget ? 1 : 0)
              << " got_rekey=" << (gotRekey ? 1 : 0)
              << " got_moved_to_lobby=" << (gotMovedToLobby ? 1 : 0)
              << " got_room_delete=" << (gotRoomDelete ? 1 : 0)
              << " old_room_key_rejected=" << (oldRoomKeyRejected ? 1 : 0)
              << " new_lobby_key_accepted=" << (newLobbyKeyAccepted ? 1 : 0)
              << " target_epoch=" << targetEpoch
              << " new_room_id=1"
              << " new_epoch=" << lobbyEpoch << "\n" << std::flush;

    return (joinedTarget && gotRekey && gotMovedToLobby && gotRoomDelete &&
            oldRoomKeyRejected && newLobbyKeyAccepted) ? 0 : 12;
}

} // namespace

int main(int argc, char* argv[]) {
    if (sodium_init() < 0) {
        std::cerr << "SODIUM_INIT_FAILED\n";
        return 1;
    }

    BotArgs args;
    if (!parseArgs(argc, argv, args)) {
        return 1;
    }

    auto parsed = kvp::core::parseInviteLinkUrl(args.url);
    if (!parsed) {
        std::cerr << "INVALID_KVP_URL\n";
        return 1;
    }

    if (args.mode == "bot") {
        return runStandardBot(args, *parsed);
    }
    if (args.mode == "roam-probe") {
        return runRoamProbe(args, *parsed);
    }
    if (args.mode == "rekey-probe") {
        return runRekeyProbe(args, *parsed);
    }
    if (args.mode == "room-delete-rekey-probe") {
        return runRoomDeleteRekeyProbe(args, *parsed);
    }

    std::cerr << "Unknown mode: " << args.mode << "\n";
    return 1;
}
