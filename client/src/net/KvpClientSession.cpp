#include "net/KvpClientSession.h"
#include "core/ByteOrder.h"

#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstring>

namespace kvp::net {

namespace {
constexpr uint64_t kHandshakeRetryMs = 500;
constexpr uint64_t kCandidateFallbackMs = 1500;
constexpr uint64_t kHandshakeTimeoutMs = 10000;
constexpr uint64_t kKeepAliveIntervalMs = 5000;
constexpr uint64_t kGhostTimeoutMs = 30000;
constexpr uint64_t kTelemetryIntervalMs = 1000;
constexpr uint64_t kRoamCheckIntervalMs = 3000;
constexpr uint64_t kPrevRoomKeyGraceMs = 3000;
} // namespace

uint64_t KvpClientSession::steadyNowMs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

uint64_t KvpClientSession::steadyNowUs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

uint64_t KvpClientSession::wallNowMs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
}

KvpClientSession::KvpClientSession(const core::IdentityManager& identity,
                                   SessionCallbacks callbacks,
                                   std::mutex* identityMutex)
    : identity_(identity), identityMutex_(identityMutex), callbacks_(std::move(callbacks)) {}

KvpClientSession::~KvpClientSession() {
    disconnect();
}

void KvpClientSession::setState(ConnectionState st) {
    const auto prev = state_.exchange(st, std::memory_order_acq_rel);
    if (prev != st && callbacks_.onStateChanged) {
        callbacks_.onStateChanged(st);
    }
}

void KvpClientSession::connect(const ConnectParams& params) {
    disconnect();

    bool idReady = false;
    if (identityMutex_) {
        std::lock_guard<std::mutex> lock(*identityMutex_);
        idReady = identity_.isInitialized();
    } else {
        idReady = identity_.isInitialized();
    }
    if (!idReady) {
        if (callbacks_.onError) {
            callbacks_.onError(ErrorCode::IdentityNotInitialized, "Identity is not initialized");
        }
        return;
    }

    ensureCryptoInit();
    auto pkBytes = util::decodeBase64Url(params.serverPubKeyBase64Url);
    if (!pkBytes || pkBytes->size() != 32) {
        if (callbacks_.onError) {
            callbacks_.onError(ErrorCode::InvalidInviteLink,
                               "Invalid server public key (expected 32-byte Base64URL key)");
        }
        return;
    }

    std::memcpy(serverStaticPub_.data(), pkBytes->data(), 32);
    if (!isValidX25519PublicKey(serverStaticPub_)) {
        if (callbacks_.onError) {
            callbacks_.onError(
                ErrorCode::InvalidInviteLink,
                "Server public key is all-zero or low-order (select a valid server or import kvp:// link)");
        }
        return;
    }

    params_ = params;
    headerMaskingEnabled_ = params.enableHeaderMasking;
    headerMaskKey_ = computeHeaderMaskKey(serverStaticPub_);

    if (!socket_.open(params_.host, params_.port)) {
        if (callbacks_.onError) {
            std::string details = "Failed to open UDP socket to " + params_.host + ":" +
                                  std::to_string(params_.port);
            if (!socket_.lastErrorMessage().empty()) {
                details += " (" + socket_.lastErrorMessage() + ")";
            }
            callbacks_.onError(ErrorCode::NetworkTimeout, details);
        }
        return;
    }

    {
        std::lock_guard<std::mutex> lock(arqMutex_);
        arq_.reset();
    }
    {
        std::lock_guard<std::mutex> lock(keyMutex_);
        currentKeyEpoch_ = 0;
        hasPrevRoomKey_ = false;
        prevKeyEpoch_ = 0;
        prevKeyExpireMs_ = 0;
    }
    {
        std::lock_guard<std::mutex> lock(txVoiceMutex_);
        lastSentOpus_.clear();
    }

    sessionId_ = 0;
    selfUserId_.store(0, std::memory_order_release);
    currentRoomId_.store(0, std::memory_order_release);
    antiLossLevel_.store(AntiLossLevel::Normal, std::memory_order_release);
    nextWireSeq_ = 1;
    nextVoiceSeq_ = 1;
    hasCookie_ = false;
    cookie_.fill(0);
    roomChunks_.clear();
    userChunks_.clear();
    lastLocalEndpoint_ = socket_.localEndpointKey();

    stopRequested_.store(false, std::memory_order_release);
    setState(ConnectionState::Handshaking);

    netThread_ = std::thread(&KvpClientSession::networkLoop, this);
}

void KvpClientSession::disconnect() {
    const auto st = state_.load(std::memory_order_acquire);
    if (st == ConnectionState::Connected || st == ConnectionState::Roaming) {
        sendControlCommand(CmdType::Disconnect, encodeCmdDisconnect(ErrorCode::None, "Client disconnected"));
        // Give ARQ a tiny chance to flush disconnect packet
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }

    stopRequested_.store(true, std::memory_order_release);
    if (netThread_.joinable()) {
        netThread_.join();
    }
    socket_.close();
    selfUserId_.store(0, std::memory_order_release);
    currentRoomId_.store(0, std::memory_order_release);
    setState(ConnectionState::Disconnected);
}

void KvpClientSession::sendControlCommand(CmdType type, std::vector<uint8_t> payload) {
    const auto st = state_.load(std::memory_order_acquire);
    if (st != ConnectionState::Connected && st != ConnectionState::Roaming) {
        return;
    }
    std::lock_guard<std::mutex> lock(arqMutex_);
    arq_.enqueue(type, std::move(payload));
}

void KvpClientSession::createRoom(const std::string& name, uint32_t parentId, uint32_t maxUsers, bool isPermanent) {
    sendControlCommand(CmdType::RoomCreate, encodeCmdRoomCreate(parentId, maxUsers, isPermanent, name));
}

void KvpClientSession::deleteRoom(uint32_t roomId) {
    sendControlCommand(CmdType::RoomDelete, encodeCmdRoomDelete(roomId));
}

void KvpClientSession::sendChatMessage(const std::string& text) {
    std::string errReason;
    const auto validation = validateChatMessageText(text, &errReason);
    if (validation != ChatValidationResult::Valid) {
        if (validation != ChatValidationResult::EmptyOrWhitespace && callbacks_.onError) {
            callbacks_.onError(ErrorCode::InternalError, errReason);
        }
        return;
    }
    auto payload = encodeCmdChatMessage(text);
    if (!payload) {
        return;
    }
    sendControlCommand(CmdType::ChatMessage, std::move(*payload));
}

void KvpClientSession::setUserPrioritySpeaker(uint32_t userId, bool enabled) {
    sendControlCommand(
        CmdType::ModAction,
        encodeCmdModAction(enabled ? ModAction::PrioritySpeakerOn : ModAction::PrioritySpeakerOff,
                           userId, 0, ""));
}

void KvpClientSession::requestNicknameChange(std::string_view nickname, uint8_t currentStateFlags) {
    sendControlCommand(
        CmdType::UserState,
        encodeCmdUserStateUpdate(UserUpdateMask::Nickname, currentStateFlags, nickname));
}

void KvpClientSession::triggerRoamPing() {
    roamRequested_.store(true, std::memory_order_release);
}

bool KvpClientSession::sendDatagram(std::vector<uint8_t> pkt, std::string* errDetails) {
    if (pkt.size() > kMaxUdpDatagramBytes) {
        if (errDetails) {
            *errDetails = "Datagram exceeds 1200B MTU (" + std::to_string(pkt.size()) + " bytes)";
        }
        return false;
    }
    if (headerMaskingEnabled_) {
        if (!applyHeaderMask(pkt, headerMaskKey_)) {
            if (errDetails) {
                *errDetails = "applyHeaderMask failed (packet smaller than 34 bytes: " +
                              std::to_string(pkt.size()) + " bytes)";
            }
            return false;
        }
    }
    std::lock_guard<std::mutex> lock(sendMutex_);
    if (socket_.send(pkt)) {
        lastTxMs_.store(steadyNowMs(), std::memory_order_release);
        return true;
    }
    if (errDetails) {
        *errDetails = socket_.lastErrorMessage().empty()
            ? "socket send failed"
            : socket_.lastErrorMessage();
        if (!socket_.currentPeerEndpoint().empty()) {
            *errDetails += " [peer=" + socket_.currentPeerEndpoint() + "]";
        }
    }
    return false;
}

bool KvpClientSession::startHandshake(uint64_t nowMs, ErrorCode& outErr, std::string& outDetails) {
    core::IdentitySnapshot idSnap;
    if (identityMutex_) {
        std::lock_guard<std::mutex> lock(*identityMutex_);
        idSnap = identity_.snapshot();
    } else {
        idSnap = identity_.snapshot();
    }

    if (!idSnap.initialized) {
        outErr = ErrorCode::IdentityNotInitialized;
        outDetails = "Identity is not initialized";
        return false;
    }
    if (idSnap.nickname.empty() || idSnap.nickname.size() > 32) {
        outErr = ErrorCode::InternalError;
        outDetails = "Nickname length invalid (must be 1..32 bytes, got " +
                     std::to_string(idSnap.nickname.size()) + ")";
        return false;
    }
    if (params_.inviteCode.size() > 128) {
        outErr = ErrorCode::InvalidInviteLink;
        outDetails = "Invite code exceeds 128 bytes (" + std::to_string(params_.inviteCode.size()) + " bytes)";
        return false;
    }
    if (params_.serverPassword.size() > 128) {
        outErr = ErrorCode::AuthFailed;
        outDetails = "Server password exceeds 128 bytes (" + std::to_string(params_.serverPassword.size()) + " bytes)";
        return false;
    }

    auto [pub, priv] = generateX25519Keypair();
    eClientPub_ = pub;
    eClientPriv_ = priv;
    auto dh = computeX25519Shared(eClientPriv_, serverStaticPub_);
    if (!dh) {
        outErr = ErrorCode::InvalidInviteLink;
        outDetails = "computeX25519Shared failed: server public key is all-zero or low-order";
        return false;
    }
    dhEs_ = *dh;
    kInit_ = deriveKInit(dhEs_, eClientPub_, serverStaticPub_);
    randombytes_buf(clientNonce_.data(), clientNonce_.size());
    clientHelloTsMs_ = wallNowMs();

    AuthMode mode = AuthMode::OpenOrRegistered;
    std::string secret;
    if (!params_.inviteCode.empty()) {
        mode = AuthMode::InviteCode;
        secret = params_.inviteCode;
    } else if (!params_.serverPassword.empty()) {
        mode = AuthMode::ServerPassword;
        secret = params_.serverPassword;
    }

    handshakeNickname_ = idSnap.nickname;
    handshakeSignPub_ = idSnap.pubKey;

    const auto transcript = buildAuthTranscript(
        serverStaticPub_, eClientPub_, clientHelloTsMs_, clientNonce_, mode, handshakeNickname_, secret);
    std::optional<Sig64> sigOpt;
    if (identityMutex_) {
        std::lock_guard<std::mutex> lock(*identityMutex_);
        sigOpt = identity_.signDetached(transcript);
    } else {
        sigOpt = identity_.signDetached(transcript);
    }
    if (!sigOpt) {
        outErr = ErrorCode::InternalError;
        outDetails = "Ed25519 signDetached failed (identity not initialized or signing failure)";
        return false;
    }
    clientHelloSig_ = *sigOpt;
    handshakeStartMs_ = nowMs;
    candidateStartMs_ = nowMs;
    lastHelloSentMs_ = nowMs;
    return sendClientHello(false, {}, outErr, outDetails);
}

bool KvpClientSession::sendClientHello(bool hasCookie,
                                       const Key32& cookie,
                                       ErrorCode& outErr,
                                       std::string& outDetails) {
    ClientHelloParams hp;
    hp.hasCookie = hasCookie;
    hp.eClientPub = eClientPub_;
    hp.eClientPriv = eClientPriv_;
    hp.serverStaticPub = serverStaticPub_;
    hp.cookie = cookie;
    hp.clientSignPub = handshakeSignPub_;
    hp.timestampMs = clientHelloTsMs_;
    hp.clientNonce = clientNonce_;
    if (!params_.inviteCode.empty()) {
        hp.authMode = AuthMode::InviteCode;
        hp.authSecret = params_.inviteCode;
    } else if (!params_.serverPassword.empty()) {
        hp.authMode = AuthMode::ServerPassword;
        hp.authSecret = params_.serverPassword;
    } else {
        hp.authMode = AuthMode::OpenOrRegistered;
    }
    hp.nickname = handshakeNickname_;
    hp.signature = clientHelloSig_;

    if (hp.nickname.empty() || hp.nickname.size() > 32) {
        outErr = ErrorCode::InternalError;
        outDetails = "buildClientHello failed: nickname length invalid";
        return false;
    }
    if (hp.authSecret.size() > 128) {
        outErr = (hp.authMode == AuthMode::InviteCode) ? ErrorCode::InvalidInviteLink : ErrorCode::AuthFailed;
        outDetails = "buildClientHello failed: invite/password exceeds 128 bytes";
        return false;
    }

    auto pkt = buildClientHello(hp, kInit_);
    if (!pkt) {
        outErr = ErrorCode::InternalError;
        outDetails = "buildClientHello failed: datagram exceeds 1200B MTU";
        return false;
    }

    std::string sendErrDetails;
    if (!sendDatagram(std::move(*pkt), &sendErrDetails)) {
        outErr = (sendErrDetails.rfind("socket send failed", 0) == 0)
            ? ErrorCode::NetworkTimeout
            : ErrorCode::InternalError;
        outDetails = std::move(sendErrDetails);
        return false;
    }
    return true;
}

bool KvpClientSession::tryFallbackToNextCandidate(uint64_t nowMs,
                                                  ErrorCode& outErr,
                                                  std::string& outDetails) {
    const std::string prevEndpoint = socket_.currentPeerEndpoint();
    const std::string prevErr = socket_.lastErrorMessage();

    while (socket_.hasNextCandidate()) {
        if (!socket_.switchToNextCandidate()) {
            outErr = ErrorCode::NetworkTimeout;
            outDetails = "Failed to switch UDP candidate after " + prevEndpoint +
                         (socket_.lastErrorMessage().empty() ? "" : (" (" + socket_.lastErrorMessage() + ")"));
            return false;
        }
        lastLocalEndpoint_ = socket_.localEndpointKey();
        candidateStartMs_ = nowMs;
        lastHelloSentMs_ = nowMs;
        if (sendClientHello(hasCookie_, cookie_, outErr, outDetails)) {
            return true;
        }
        if (!socket_.isConnectionResetError()) {
            return false;
        }
    }

    outErr = ErrorCode::NetworkTimeout;
    outDetails = "Server unreachable at " + (prevEndpoint.empty() ? params_.host : prevEndpoint);
    if (!prevErr.empty()) {
        outDetails += " (" + prevErr + ")";
    }
    return false;
}

void KvpClientSession::sendVoiceFrame(const std::vector<uint8_t>& opusFrame,
                                      RadioPreset preset,
                                      bool dtxEnd,
                                      std::optional<uint32_t> whisperRoomId) {
    const auto st = state_.load(std::memory_order_acquire);
    if (st != ConnectionState::Connected && st != ConnectionState::Roaming) {
        return;
    }
    if (opusFrame.empty()) {
        return;
    }

    uint32_t epoch = 0;
    uint32_t roomId = 0;
    Key32 rKey{};
    {
        std::lock_guard<std::mutex> lock(keyMutex_);
        if (currentKeyEpoch_ == 0) return;
        epoch = currentKeyEpoch_;
        roomId = currentRoomId_.load(std::memory_order_acquire);
        rKey = currentRoomKey_;
    }

    VoicePacketData vp;
    vp.radioPreset = preset;
    vp.dtx = dtxEnd;
    vp.whisper = whisperRoomId.has_value();
    vp.sessionId = sessionId_;
    vp.senderUserId = selfUserId_.load(std::memory_order_acquire);
    vp.roomId = whisperRoomId.value_or(roomId);
    vp.keyEpoch = epoch;
    vp.currentOpusFrame = opusFrame;

    {
        std::lock_guard<std::mutex> lock(txVoiceMutex_);
        vp.voiceSeq = nextVoiceSeq_++;
        if (antiLossLevel_.load(std::memory_order_acquire) == AntiLossLevel::Piggyback &&
            !dtxEnd && !lastSentOpus_.empty()) {
            vp.piggyback = true;
            vp.prevOpusFrame = lastSentOpus_;
        }
        if (dtxEnd) {
            lastSentOpus_.clear();
        } else {
            lastSentOpus_ = opusFrame;
        }
    }

    txVoiceFramesCount_.fetch_add(1, std::memory_order_relaxed);
    auto pkt = buildVoicePacket(vp, rKey);
    if (pkt) {
        // If piggyback exceeded 1200B MTU, fall back to single frame
        sendDatagram(std::move(*pkt));
    } else if (vp.piggyback) {
        vp.piggyback = false;
        vp.prevOpusFrame.clear();
        if (auto singlePkt = buildVoicePacket(vp, rKey)) {
            sendDatagram(std::move(*singlePkt));
        }
    }
}

void KvpClientSession::networkLoop() {
    const uint64_t initNow = steadyNowMs();
    ErrorCode initErr = ErrorCode::InternalError;
    std::string initDetails;
    if (!startHandshake(initNow, initErr, initDetails)) {
        if (initErr == ErrorCode::NetworkTimeout && socket_.isConnectionResetError() &&
            tryFallbackToNextCandidate(initNow, initErr, initDetails)) {
            // Switched to viable fallback candidate
        } else {
            if (callbacks_.onError) {
                callbacks_.onError(initErr, initDetails);
            }
            setState(ConnectionState::Disconnected);
            return;
        }
    }

    lastRxMs_ = initNow;
    lastTxMs_.store(initNow, std::memory_order_release);
    lastTelemetryTxMs_ = initNow;
    lastRoamPingMs_ = initNow;

    std::vector<uint8_t> rxBuf(2048);

    while (!stopRequested_.load(std::memory_order_acquire)) {
        socket_.waitReadable(10);

        const uint64_t nowMs = steadyNowMs();

        // Drain all available UDP datagrams
        for (;;) {
            const int n = socket_.receive(rxBuf);
            if (n == 0) break;
            if (n < 0) {
                if (state_.load(std::memory_order_acquire) == ConnectionState::Handshaking &&
                    socket_.isConnectionResetError()) {
                    ErrorCode fbErr = ErrorCode::NetworkTimeout;
                    std::string fbDetails;
                    if (tryFallbackToNextCandidate(nowMs, fbErr, fbDetails)) {
                        break;
                    }
                    if (callbacks_.onError) {
                        callbacks_.onError(fbErr, fbDetails);
                    }
                    setState(ConnectionState::Disconnected);
                    return;
                }
                break;
            }
            handleIncomingPacket(std::span<uint8_t>(rxBuf.data(), static_cast<size_t>(n)), nowMs);
            if (stopRequested_.load(std::memory_order_acquire)) {
                return;
            }
        }

        const auto st = state_.load(std::memory_order_acquire);

        if (st == ConnectionState::Handshaking) {
            if (nowMs - handshakeStartMs_ >= kHandshakeTimeoutMs) {
                if (callbacks_.onError) {
                    const std::string ep = socket_.currentPeerEndpoint();
                    callbacks_.onError(ErrorCode::NetworkTimeout,
                                       ep.empty() ? "Handshake timed out"
                                                  : ("Handshake timed out (no response from " + ep + ")"));
                }
                setState(ConnectionState::Disconnected);
                return;
            }
            if (socket_.hasNextCandidate() && nowMs - candidateStartMs_ >= kCandidateFallbackMs) {
                ErrorCode fbErr = ErrorCode::NetworkTimeout;
                std::string fbDetails;
                if (!tryFallbackToNextCandidate(nowMs, fbErr, fbDetails)) {
                    if (callbacks_.onError) {
                        callbacks_.onError(fbErr, fbDetails);
                    }
                    setState(ConnectionState::Disconnected);
                    return;
                }
                continue;
            }
            if (nowMs - lastHelloSentMs_ >= kHandshakeRetryMs) {
                lastHelloSentMs_ = nowMs;
                ErrorCode sendErr = ErrorCode::InternalError;
                std::string sendDetails;
                if (!sendClientHello(hasCookie_, cookie_, sendErr, sendDetails)) {
                    if (socket_.isConnectionResetError() &&
                        tryFallbackToNextCandidate(nowMs, sendErr, sendDetails)) {
                        continue;
                    }
                    if (callbacks_.onError) {
                        callbacks_.onError(sendErr, sendDetails);
                    }
                    setState(ConnectionState::Disconnected);
                    return;
                }
            }
            continue;
        }

        if (st != ConnectionState::Connected && st != ConnectionState::Roaming) {
            break;
        }

        // Ghost timeout check (30 s)
        if (nowMs - lastRxMs_ >= kGhostTimeoutMs) {
            if (callbacks_.onError) {
                callbacks_.onError(ErrorCode::NetworkTimeout, "Session timed out (ghost timeout)");
            }
            setState(ConnectionState::Disconnected);
            return;
        }

        // Expire old previous RoomKey after 3000 ms grace period
        {
            std::lock_guard<std::mutex> lock(keyMutex_);
            if (hasPrevRoomKey_ && nowMs > prevKeyExpireMs_) {
                hasPrevRoomKey_ = false;
                sodium_memzero(prevRoomKey_.data(), prevRoomKey_.size());
            }
        }

        // Poll Control ARQ outgoing & retransmissions
        bool arqTimedOut = false;
        std::vector<ControlPacketData> ctrlToSend;
        {
            std::lock_guard<std::mutex> lock(arqMutex_);
            ctrlToSend = arq_.pollTransmit(nowMs, rttMs_, sessionId_, nextWireSeq_, arqTimedOut);
        }
        if (arqTimedOut) {
            if (callbacks_.onError) {
                callbacks_.onError(ErrorCode::NetworkTimeout, "Control ARQ acknowledgment timed out");
            }
            setState(ConnectionState::Disconnected);
            return;
        }
        for (const auto& cp : ctrlToSend) {
            sendDatagram(buildControlPacket(cp, Direction::ClientToServer, keys_.kC2s));
        }

        // Periodic Telemetry (1 s)
        if (nowMs - lastTelemetryTxMs_ >= kTelemetryIntervalMs) {
            lastTelemetryTxMs_ = nowMs;
            sendControlCommand(CmdType::Telemetry,
                               encodeCmdTelemetry(rxLossPermille_.load(std::memory_order_relaxed), nowMs));
        }

        // Detect network interface/endpoint change or periodic RoamPing
        const std::string curEp = socket_.localEndpointKey();
        const bool endpointChanged = (!curEp.empty() && !lastLocalEndpoint_.empty() && curEp != lastLocalEndpoint_);
        if (endpointChanged) {
            lastLocalEndpoint_ = curEp;
            roamRequested_.store(true, std::memory_order_release);
            setState(ConnectionState::Roaming);
        }

        if (roamRequested_.exchange(false, std::memory_order_acq_rel) ||
            (nowMs - lastRoamPingMs_ >= kRoamCheckIntervalMs && nowMs - lastRxMs_ >= 1500)) {
            lastRoamPingMs_ = nowMs;
            randombytes_buf(&roamChallengeToken_, sizeof(roamChallengeToken_));
            RoamPacketData ping;
            ping.type = PacketType::RoamPing;
            ping.sessionId = sessionId_;
            ping.wireSeq = nextWireSeq_++;
            ping.clientSendTimeUs = steadyNowUs();
            ping.challengeToken = roamChallengeToken_;
            sendDatagram(buildRoamPacket(ping, Direction::ClientToServer, keys_.kC2s));
        }

        // KeepAlive every 5 s when idle
        if (nowMs - lastTxMs_.load(std::memory_order_acquire) >= kKeepAliveIntervalMs) {
            KeepAlivePacketData ka;
            ka.sessionId = sessionId_;
            ka.wireSeq = nextWireSeq_++;
            ka.timestampMs = wallNowMs();
            sendDatagram(buildKeepAlivePacket(ka, Direction::ClientToServer, keys_.kC2s));
        }
    }
}

void KvpClientSession::handleIncomingPacket(std::span<uint8_t> pkt, uint64_t nowMs) {
    if (pkt.size() < 4) return;
    if (headerMaskingEnabled_) {
        if (!removeHeaderMask(pkt, headerMaskKey_)) {
            return;
        }
    }

    const auto ptype = static_cast<PacketType>(pkt[0]);
    const auto st = state_.load(std::memory_order_acquire);

    if (st == ConnectionState::Handshaking) {
        if (ptype == PacketType::CookieChallenge) {
            auto cc = parseCookieChallenge(pkt);
            if (!cc) return;
            if (sodium_memcmp(cc->echoEClientPub.data(), eClientPub_.data(), 32) != 0) {
                return;
            }
            cookie_ = cc->cookie;
            hasCookie_ = true;
            lastRxMs_ = nowMs;
            lastHelloSentMs_ = nowMs;
            ErrorCode sendErr = ErrorCode::InternalError;
            std::string sendDetails;
            if (!sendClientHello(true, cookie_, sendErr, sendDetails)) {
                if (callbacks_.onError) {
                    callbacks_.onError(sendErr, sendDetails);
                }
                setState(ConnectionState::Disconnected);
                stopRequested_.store(true, std::memory_order_release);
            }
        } else if (ptype == PacketType::ServerHello) {
            SessionKeys derivedKeys{};
            auto sh = parseServerHello(pkt, eClientPriv_, eClientPub_, dhEs_,
                                       serverStaticPub_, handshakeSignPub_, derivedKeys);
            if (!sh) return;
            lastRxMs_ = nowMs;
            if (!sh->accepted || sh->statusCode != 0) {
                const ErrorCode code = (sh->statusCode != 0)
                    ? mapProtocolErrorCode(sh->statusCode)
                    : ErrorCode::AuthFailed;
                if (callbacks_.onError) {
                    const std::string details = sh->reason.empty() && sh->statusCode == 0
                        ? "Handshake rejected"
                        : formatProtocolErrorDetails(code, sh->reason);
                    callbacks_.onError(code, details);
                }
                setState(ConnectionState::Disconnected);
                stopRequested_.store(true, std::memory_order_release);
                return;
            }

            sessionId_ = sh->sessionId;
            keys_ = derivedKeys;
            selfUserId_.store(sh->selfUserId, std::memory_order_release);
            currentRoomId_.store(sh->assignedRoomId, std::memory_order_release);
            {
                std::lock_guard<std::mutex> lock(keyMutex_);
                currentKeyEpoch_ = sh->keyEpoch;
                currentRoomKey_ = sh->roomKey;
                hasPrevRoomKey_ = false;
            }
            sodium_memzero(eClientPriv_.data(), eClientPriv_.size());
            sodium_memzero(dhEs_.data(), dhEs_.size());
            sodium_memzero(kInit_.data(), kInit_.size());

            setState(ConnectionState::Connected);
            if (callbacks_.onWelcome) {
                callbacks_.onWelcome(sh->selfUserId, sh->selfPermissions, sh->assignedRoomId);
            }
        }
        return;
    }

    if (st != ConnectionState::Connected && st != ConnectionState::Roaming) {
        return;
    }

    switch (ptype) {
        case PacketType::Control: {
            auto cp = parseControlPacket(pkt, Direction::ServerToClient, keys_.kS2c);
            if (!cp || cp->sessionId != sessionId_) return;
            lastRxMs_ = nowMs;
            std::vector<ControlArq::ReceivedCommand> cmds;
            {
                std::lock_guard<std::mutex> lock(arqMutex_);
                cmds = arq_.onReceive(*cp, nowMs);
            }
            for (const auto& cmd : cmds) {
                handleControlCommand(cmd, nowMs);
            }
            break;
        }
        case PacketType::RoamPong: {
            auto pong = parseRoamPacket(pkt, Direction::ServerToClient, keys_.kS2c);
            if (!pong || pong->type != PacketType::RoamPong || pong->sessionId != sessionId_) return;
            lastRxMs_ = nowMs;
            if (pong->challengeToken == roamChallengeToken_) {
                const uint64_t nowUs = steadyNowUs();
                if (nowUs >= pong->clientSendTimeUs) {
                    rttMs_ = static_cast<uint32_t>((nowUs - pong->clientSendTimeUs) / 1000ULL);
                }
            }
            if (state_.load(std::memory_order_acquire) == ConnectionState::Roaming) {
                setState(ConnectionState::Connected);
            }
            break;
        }
        case PacketType::KeepAlive: {
            auto ka = parseKeepAlivePacket(pkt, Direction::ServerToClient, keys_.kS2c);
            if (!ka || ka->sessionId != sessionId_) return;
            lastRxMs_ = nowMs;
            break;
        }
        case PacketType::Voice: {
            auto hdr = peekVoiceHeader(pkt);
            if (!hdr) return;
            Key32 keyToUse{};
            bool keyFound = false;
            {
                std::lock_guard<std::mutex> lock(keyMutex_);
                if (hdr->keyEpoch == currentKeyEpoch_ && currentKeyEpoch_ != 0) {
                    keyToUse = currentRoomKey_;
                    keyFound = true;
                } else if (hasPrevRoomKey_ && hdr->keyEpoch == prevKeyEpoch_ && nowMs <= prevKeyExpireMs_) {
                    keyToUse = prevRoomKey_;
                    keyFound = true;
                }
            }
            if (!keyFound) return;
            auto vp = parseVoicePacket(pkt, keyToUse);
            if (!vp) return;
            lastRxMs_ = nowMs;
            if (callbacks_.onVoiceReceived) {
                callbacks_.onVoiceReceived(vp->senderUserId, vp->voiceSeq, vp->radioPreset,
                                           vp->dtx, vp->currentOpusFrame, vp->prevOpusFrame);
            }
            break;
        }
        default:
            break;
    }
}

void KvpClientSession::handleControlCommand(const ControlArq::ReceivedCommand& cmd, uint64_t nowMs) {
    switch (cmd.cmdType) {
        case CmdType::RoomList: {
            auto chunk = decodeCmdRoomList(cmd.payload);
            if (!chunk || chunk->totalChunks == 0) return;
            expectedRoomChunks_ = chunk->totalChunks;
            roomChunks_[chunk->chunkIndex] = std::move(chunk->rooms);
            if (roomChunks_.size() >= expectedRoomChunks_) {
                std::vector<RoomInfo> all;
                for (uint8_t i = 0; i < expectedRoomChunks_; ++i) {
                    auto it = roomChunks_.find(i);
                    if (it == roomChunks_.end()) return;
                    all.insert(all.end(), it->second.begin(), it->second.end());
                }
                roomChunks_.clear();
                if (callbacks_.onRoomList) callbacks_.onRoomList(all);
            }
            break;
        }
        case CmdType::UserList: {
            auto chunk = decodeCmdUserList(cmd.payload);
            if (!chunk || chunk->totalChunks == 0) return;
            expectedUserChunks_ = chunk->totalChunks;
            const uint32_t selfId = selfUserId_.load(std::memory_order_acquire);
            for (auto& u : chunk->users) {
                u.isSelf = (u.id == selfId);
            }
            userChunks_[chunk->chunkIndex] = std::move(chunk->users);
            if (userChunks_.size() >= expectedUserChunks_) {
                std::vector<UserInfo> all;
                for (uint8_t i = 0; i < expectedUserChunks_; ++i) {
                    auto it = userChunks_.find(i);
                    if (it == userChunks_.end()) return;
                    all.insert(all.end(), it->second.begin(), it->second.end());
                }
                userChunks_.clear();
                if (callbacks_.onUserList) callbacks_.onUserList(all);
            }
            break;
        }
        case CmdType::RoomJoin: {
            auto rj = decodeCmdRoomJoin(cmd.payload);
            if (!rj) return;
            if (rj->userId == selfUserId_.load(std::memory_order_acquire)) {
                currentRoomId_.store(rj->roomId, std::memory_order_release);
            }
            if (callbacks_.onUserMovedRoom) {
                callbacks_.onUserMovedRoom(rj->userId, rj->roomId);
            }
            break;
        }
        case CmdType::RoomCreate: {
            auto room = decodeCmdRoomCreateResponse(cmd.payload);
            if (room && callbacks_.onRoomCreated) {
                callbacks_.onRoomCreated(*room);
            }
            break;
        }
        case CmdType::RoomDelete: {
            auto roomId = decodeCmdRoomDelete(cmd.payload);
            if (roomId && callbacks_.onRoomDeleted) {
                callbacks_.onRoomDeleted(*roomId);
            }
            break;
        }
        case CmdType::ChatMessage: {
            auto notice = decodeCmdChatMessage(cmd.payload);
            if (notice && callbacks_.onChatMessage) {
                callbacks_.onChatMessage(notice->message);
            }
            break;
        }
        case CmdType::RoomRekey: {
            auto rk = decodeCmdRoomRekey(cmd.payload);
            if (!rk) return;
            std::lock_guard<std::mutex> lock(keyMutex_);
            const uint32_t prevRoomId = currentRoomId_.load(std::memory_order_acquire);
            const bool roomChanged = (rk->roomId != prevRoomId);
            if (roomChanged) {
                hasPrevRoomKey_ = false;
                prevKeyEpoch_ = 0;
                prevKeyExpireMs_ = 0;
                sodium_memzero(prevRoomKey_.data(), prevRoomKey_.size());
                currentRoomKey_ = rk->roomKey;
                currentKeyEpoch_ = rk->keyEpoch;
                currentRoomId_.store(rk->roomId, std::memory_order_release);
            } else if (rk->keyEpoch > currentKeyEpoch_) {
                if (currentKeyEpoch_ != 0) {
                    prevRoomKey_ = currentRoomKey_;
                    prevKeyEpoch_ = currentKeyEpoch_;
                    hasPrevRoomKey_ = true;
                    prevKeyExpireMs_ = nowMs + kPrevRoomKeyGraceMs;
                }
                currentRoomKey_ = rk->roomKey;
                currentKeyEpoch_ = rk->keyEpoch;
            }
            break;
        }
        case CmdType::UserState: {
            auto ev = decodeCmdUserStateEvent(cmd.payload);
            if (!ev) return;
            ev->user.isSelf = (ev->user.id == selfUserId_.load(std::memory_order_acquire));
            if (ev->eventKind == 1 && callbacks_.onUserJoined) {
                callbacks_.onUserJoined(ev->user);
            } else if (ev->eventKind == 2 && callbacks_.onUserUpdated) {
                callbacks_.onUserUpdated(ev->user);
            } else if (ev->eventKind == 3 && callbacks_.onUserLeft) {
                callbacks_.onUserLeft(ev->user.id);
            }
            break;
        }
        case CmdType::Telemetry: {
            auto tr = decodeCmdTelemetryResponse(cmd.payload);
            if (!tr) return;
            if (nowMs >= tr->echoClientSendTimeMs) {
                rttMs_ = static_cast<uint32_t>(nowMs - tr->echoClientSendTimeMs);
            }
            txLossPercent_ = static_cast<float>(tr->serverRxLossPermille) / 10.0f;
            updateAntiLoss();
            if (callbacks_.onTelemetry) {
                NetworkTelemetry t;
                t.rttMs = rttMs_;
                t.txLossPercent = txLossPercent_;
                t.rxLossPercent = static_cast<float>(rxLossPermille_.load(std::memory_order_relaxed)) / 10.0f;
                t.antiLossLevel = antiLossLevel_.load(std::memory_order_acquire);
                t.currentBitrateBps = currentBitrateBps_.load(std::memory_order_relaxed);
                callbacks_.onTelemetry(t);
            }
            break;
        }
        case CmdType::InviteCreate: {
            auto url = decodeCmdInviteCreateResponse(cmd.payload);
            if (url && callbacks_.onInviteCreated) {
                callbacks_.onInviteCreated(*url);
            }
            break;
        }
        case CmdType::Error: {
            auto err = decodeCmdError(cmd.payload);
            if (!err) return;
            if (callbacks_.onError) {
                callbacks_.onError(err->code, formatProtocolErrorDetails(err->code, err->details));
            }
            if (err->code == ErrorCode::SessionReplaced || err->code == ErrorCode::UserBanned) {
                setState(ConnectionState::Disconnected);
                stopRequested_.store(true, std::memory_order_release);
            }
            break;
        }
        case CmdType::Disconnect: {
            auto dc = decodeCmdDisconnect(cmd.payload);
            if (dc && dc->code != ErrorCode::None && callbacks_.onError) {
                callbacks_.onError(dc->code, formatProtocolErrorDetails(dc->code, dc->reason));
            }
            setState(ConnectionState::Disconnected);
            stopRequested_.store(true, std::memory_order_release);
            break;
        }
        default:
            break;
    }
}

void KvpClientSession::updateAntiLoss() {
    const float rxLoss = static_cast<float>(rxLossPermille_.load(std::memory_order_relaxed)) / 10.0f;
    const float maxLoss = std::max(txLossPercent_, rxLoss);
    AntiLossLevel level = AntiLossLevel::Normal;
    if (maxLoss > 8.0f) {
        level = AntiLossLevel::Piggyback;
    } else if (maxLoss >= 3.0f) {
        level = AntiLossLevel::OpusFEC;
    }
    antiLossLevel_.store(level, std::memory_order_release);
}

void KvpClientSession::setConnectedStateForTest(uint32_t selfUserId, uint32_t roomId, uint32_t keyEpoch, const Key32& roomKey) {
    selfUserId_.store(selfUserId, std::memory_order_release);
    currentRoomId_.store(roomId, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(keyMutex_);
        currentKeyEpoch_ = keyEpoch;
        currentRoomKey_ = roomKey;
        hasPrevRoomKey_ = false;
    }
    state_.store(ConnectionState::Connected, std::memory_order_release);
}

} // namespace kvp::net
