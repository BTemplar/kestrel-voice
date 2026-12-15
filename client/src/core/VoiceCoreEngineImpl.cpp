#include "core/VoiceCoreEngineImpl.h"
#include "core/InviteLink.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <string_view>

namespace kvp {

#ifdef KVP_PROTOCOL_VERSION
static_assert(std::string_view(kProtocolVersion) == KVP_PROTOCOL_VERSION,
              "kProtocolVersion in VoiceCoreEngine.h must match KVP_PROTOCOL_VERSION");
#endif
#ifdef KVP_CORE_VERSION
static_assert(std::string_view(kCoreVersion) == KVP_CORE_VERSION,
              "kCoreVersion in VoiceCoreEngine.h must match KVP_CORE_VERSION");
#endif

std::unique_ptr<IVoiceCoreEngine> createVoiceCoreEngine() {
    return std::make_unique<core::VoiceCoreEngineImpl>();
}

} // namespace kvp

namespace kvp::core {

namespace {

uint64_t steadyMs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

std::string sanitizeNicknameForWire(const std::string& nick) {
    std::string out = nick;
    out.erase(std::remove_if(out.begin(), out.end(), [](unsigned char c) {
        return c < 0x20;
    }), out.end());

    auto isSpace = [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    };
    while (!out.empty() && isSpace(static_cast<unsigned char>(out.front()))) {
        out.erase(out.begin());
    }
    while (!out.empty() && isSpace(static_cast<unsigned char>(out.back()))) {
        out.pop_back();
    }

    if (out.size() > 32) {
        size_t cut = 32;
        while (cut > 0 && (static_cast<unsigned char>(out[cut]) & 0xC0u) == 0x80u) {
            --cut;
        }
        if (cut == 0) {
            cut = 32;
        }
        out.resize(cut);
    }
    return out;
}

} // namespace

VoiceCoreEngineImpl::VoiceCoreEngineImpl() = default;

VoiceCoreEngineImpl::~VoiceCoreEngineImpl() {
    shutdown();
}

void VoiceCoreEngineImpl::notifyListener(const std::function<void(IVoiceCoreListener&)>& fn) {
    IVoiceCoreListener* cb = nullptr;
    {
        std::lock_guard<std::mutex> lock(listenerMutex_);
        cb = listener_;
    }
    if (cb) {
        fn(*cb);
    }
}

void VoiceCoreEngineImpl::clearPendingAudioErrorForTest() {
    std::lock_guard<std::mutex> lock(pendingErrorMutex_);
    pendingAudioError_.clear();
}

bool VoiceCoreEngineImpl::ensureAudioDevicesStarted(bool emitError, bool requireBoth) {
    if (audioDevice_.isCaptureRunning() && audioDevice_.isPlaybackRunning()) {
        return true;
    }

    std::string inId;
    std::string outId;
    {
        std::lock_guard<std::mutex> lock(settingsMutex_);
        inId = audioSettings_.inputDeviceId;
        outId = audioSettings_.outputDeviceId;
    }

    auto reportOrDefer = [&](const std::string& rawErr) {
        std::string err = rawErr;
        if (err.empty()) {
            err = "Audio device initialization failed";
            const std::string diagPath = audioDevice_.diagnosticsLogPath();
            if (!diagPath.empty()) {
                err += " | diag log: " + diagPath;
            }
        }
        std::fprintf(stderr, "[VoiceCoreEngine] %s\n", err.c_str());
        if (emitError) {
            notifyListener([&err](IVoiceCoreListener& l) {
                l.onError(ErrorCode::AudioDeviceError, err);
            });
        } else {
            std::lock_guard<std::mutex> lock(pendingErrorMutex_);
            pendingAudioError_ = err;
        }
    };

    if (!audioDevice_.isContextReady()) {
        if (!audioDevice_.initContext()) {
            reportOrDefer(audioDevice_.lastError());
            return false;
        }
    }

    const bool bothStarted = audioDevice_.openAndStart(inId, outId);
    const bool capRunning = audioDevice_.isCaptureRunning();
    const bool pbRunning = audioDevice_.isPlaybackRunning();

    if (bothStarted && capRunning && pbRunning) {
        std::lock_guard<std::mutex> lock(pendingErrorMutex_);
        pendingAudioError_.clear();
        return true;
    }

    if (!requireBoth) {
        if (pbRunning && !capRunning && audioDevice_.lastEnumeratedCaptureCount() == 0) {
            std::lock_guard<std::mutex> lock(pendingErrorMutex_);
            pendingAudioError_.clear();
            return true;
        }
        if (capRunning && !pbRunning && audioDevice_.lastEnumeratedPlaybackCount() == 0) {
            std::lock_guard<std::mutex> lock(pendingErrorMutex_);
            pendingAudioError_.clear();
            return true;
        }
    }

    std::string err = audioDevice_.lastError();
    if (err.empty()) {
        if (!capRunning && !pbRunning) {
            err = "Failed to open capture and playback audio devices";
        } else if (!capRunning) {
            err = audioDevice_.lastCaptureError().empty()
                ? "Failed to open audio capture (microphone) device"
                : audioDevice_.lastCaptureError();
        } else {
            err = audioDevice_.lastPlaybackError().empty()
                ? "Failed to open audio playback (speaker) device"
                : audioDevice_.lastPlaybackError();
        }
        const std::string diagPath = audioDevice_.diagnosticsLogPath();
        if (!diagPath.empty()) {
            err += " | diag log: " + diagPath;
        }
    }
    reportOrDefer(err);
    return requireBoth ? false : (capRunning || pbRunning);
}

bool VoiceCoreEngineImpl::initialize(const std::string& configDirPath) {
    if (initialized_.load(std::memory_order_acquire)) {
        return true;
    }

    AudioSettings loadedSettings;
    {
        std::lock_guard<std::mutex> lock(identityMutex_);
        if (!identity_.initialize(configDirPath)) {
            return false;
        }
        loadedSettings = identity_.loadAudioSettings();
    }
    {
        std::lock_guard<std::mutex> slock(settingsMutex_);
        audioSettings_ = loadedSettings;
    }

    audioDevice_.setDiagnosticsDir(configDirPath);

    captureDsp_.init();
    opusEncoder_.init(loadedSettings.opusBitrateBps, true);
    // Start audio devices immediately (independent of server connection) so VAD meter & loopback work offline.
    // Non-fatal return value during initialize() for headless environments; errors are logged and queued for listener.
    ensureAudioDevicesStarted(false, false);

    net::SessionCallbacks cbs;
    cbs.onStateChanged = [this](ConnectionState st) {
        notifyListener([st](IVoiceCoreListener& l) { l.onConnectionStateChanged(st); });
    };
    cbs.onError = [this](ErrorCode code, const std::string& details) {
        if (code == ErrorCode::NicknameTaken || code == ErrorCode::NicknameLimitReached) {
            std::lock_guard<std::mutex> lock(stateMutex_);
            pendingNickname_.clear();
        }
        notifyListener([code, &details](IVoiceCoreListener& l) { l.onError(code, details); });
    };
    cbs.onWelcome = [this](uint32_t selfUserId, uint64_t selfPermissions, uint32_t /*assignedRoomId*/) {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            selfPermissions_ = selfPermissions;
        }
        notifyListener([selfUserId, selfPermissions](IVoiceCoreListener& l) {
            l.onServerWelcome(selfUserId, selfPermissions);
        });
        // Sync initial self mute/deafen/radio state to server
        sendSelfUserState(net::UserUpdateMask::SelfMuted |
                          net::UserUpdateMask::Deafened |
                          net::UserUpdateMask::RadioPreset);
    };
    cbs.onRoomList = [this](const std::vector<RoomInfo>& rooms) {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            rooms_ = rooms;
        }
        notifyListener([&rooms](IVoiceCoreListener& l) { l.onRoomListUpdated(rooms); });
    };
    cbs.onUserList = [this](const std::vector<UserInfo>& users) {
        std::vector<UserInfo> enriched = users;
        std::string selfNick;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            for (auto& u : enriched) {
                auto ov = userOverrides_.find(u.id);
                if (ov != userOverrides_.end()) {
                    u.localVolumePercent = ov->second.volumePercent;
                    u.localMuted = ov->second.muted;
                    u.localRadioOverride = ov->second.radioOverride;
                }
                if (u.isSelf && !u.nickname.empty()) {
                    selfNick = u.nickname;
                }
            }
            users_ = enriched;
        }
        if (!selfNick.empty()) {
            std::lock_guard<std::mutex> ilock(identityMutex_);
            if (identity_.getIdentityInfo().nickname != selfNick) {
                identity_.setNickname(selfNick);
            }
        }
        notifyListener([&enriched](IVoiceCoreListener& l) { l.onUserListUpdated(enriched); });
    };
    cbs.onUserJoined = [this](const UserInfo& user) {
        UserInfo enriched = user;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            auto ov = userOverrides_.find(enriched.id);
            if (ov != userOverrides_.end()) {
                enriched.localVolumePercent = ov->second.volumePercent;
                enriched.localMuted = ov->second.muted;
                enriched.localRadioOverride = ov->second.radioOverride;
            }
            auto it = std::find_if(users_.begin(), users_.end(),
                                   [&](const UserInfo& x) { return x.id == enriched.id; });
            if (it != users_.end()) {
                *it = enriched;
            } else {
                users_.push_back(enriched);
            }
        }
        if (enriched.isSelf && !enriched.nickname.empty()) {
            std::lock_guard<std::mutex> ilock(identityMutex_);
            if (identity_.getIdentityInfo().nickname != enriched.nickname) {
                identity_.setNickname(enriched.nickname);
            }
        }
        notifyListener([&enriched](IVoiceCoreListener& l) { l.onUserJoined(enriched); });
    };
    cbs.onUserUpdated = [this](const UserInfo& user) {
        UserInfo enriched = user;
        std::string confirmedSelfNick;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            auto ov = userOverrides_.find(enriched.id);
            if (ov != userOverrides_.end()) {
                enriched.localVolumePercent = ov->second.volumePercent;
                enriched.localMuted = ov->second.muted;
                enriched.localRadioOverride = ov->second.radioOverride;
            }
            if (enriched.isSelf) {
                selfPermissions_ = enriched.permissions;
                pendingNickname_.clear();
                confirmedSelfNick = enriched.nickname;
            }
            auto it = std::find_if(users_.begin(), users_.end(),
                                   [&](const UserInfo& x) { return x.id == enriched.id; });
            if (it != users_.end()) {
                enriched.isSpeaking = it->isSpeaking;
                enriched.packetLossPercent = it->packetLossPercent;
                *it = enriched;
            } else {
                users_.push_back(enriched);
            }
        }
        if (enriched.isSelf && !confirmedSelfNick.empty()) {
            std::lock_guard<std::mutex> ilock(identityMutex_);
            if (identity_.getIdentityInfo().nickname != confirmedSelfNick) {
                identity_.setNickname(confirmedSelfNick);
            }
        }
        notifyListener([&enriched](IVoiceCoreListener& l) { l.onUserUpdated(enriched); });
    };
    cbs.onUserLeft = [this](uint32_t userId) {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            users_.erase(std::remove_if(users_.begin(), users_.end(),
                                        [userId](const UserInfo& x) { return x.id == userId; }),
                         users_.end());
        }
        {
            std::lock_guard<std::mutex> rlock(rxStreamsMutex_);
            rxStreams_.erase(userId);
        }
        notifyListener([userId](IVoiceCoreListener& l) { l.onUserLeft(userId); });
    };
    cbs.onUserMovedRoom = [this](uint32_t userId, uint32_t roomId) {
        std::optional<UserInfo> updatedUser;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            for (auto& u : users_) {
                if (u.id == userId) {
                    if (u.roomId != roomId) {
                        u.isPrioritySpeaker = false;
                    }
                    u.roomId = roomId;
                    updatedUser = u;
                    break;
                }
            }
        }
        if (updatedUser) {
            notifyListener([&updatedUser](IVoiceCoreListener& l) { l.onUserUpdated(*updatedUser); });
        }
    };
    cbs.onRoomCreated = [this](const RoomInfo& room) {
        std::vector<RoomInfo> copy;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            auto it = std::find_if(rooms_.begin(), rooms_.end(),
                                   [&](const RoomInfo& r) { return r.id == room.id; });
            if (it != rooms_.end()) *it = room;
            else rooms_.push_back(room);
            copy = rooms_;
        }
        notifyListener([&copy](IVoiceCoreListener& l) { l.onRoomListUpdated(copy); });
    };
    cbs.onRoomDeleted = [this](uint32_t roomId) {
        std::vector<RoomInfo> copy;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            rooms_.erase(std::remove_if(rooms_.begin(), rooms_.end(),
                                        [roomId](const RoomInfo& r) { return r.id == roomId; }),
                         rooms_.end());
            for (auto& r : rooms_) {
                if (r.parentId == roomId) {
                    r.parentId = 0;
                }
            }
            copy = rooms_;
        }
        {
            std::lock_guard<std::mutex> wlock(whisperMutex_);
            if (whisperTargetRoom_ && *whisperTargetRoom_ == roomId) {
                whisperTargetRoom_.reset();
            }
        }
        notifyListener([&copy](IVoiceCoreListener& l) { l.onRoomListUpdated(copy); });
    };
    cbs.onChatMessage = [this](const ChatMessage& msg) {
        notifyListener([&msg](IVoiceCoreListener& l) { l.onChatMessage(msg); });
    };
    cbs.onInviteCreated = [this](const std::string& url) {
        notifyListener([&url](IVoiceCoreListener& l) { l.onInviteCreated(url); });
    };
    cbs.onTelemetry = [this](const NetworkTelemetry& t) {
        notifyListener([&t](IVoiceCoreListener& l) { l.onTelemetryUpdated(t); });
    };
    cbs.onVoiceReceived = [this](uint32_t senderUserId,
                                 uint32_t voiceSeq,
                                 RadioPreset preset,
                                 bool dtx,
                                 const std::vector<uint8_t>& currentOpus,
                                 const std::vector<uint8_t>& prevOpus) {
        if (deafened_.load(std::memory_order_acquire)) {
            return;
        }
        uint16_t jitterMs = 40;
        {
            std::lock_guard<std::mutex> slock(settingsMutex_);
            jitterMs = audioSettings_.jitterTargetMs;
        }
        std::lock_guard<std::mutex> rlock(rxStreamsMutex_);
        auto& stream = rxStreams_[senderUserId];
        if (!stream.jitter) {
            stream.jitter = std::make_unique<audio::JitterBuffer>(jitterMs);
        }
        stream.jitter->pushPacket(voiceSeq, preset, dtx, currentOpus, prevOpus);
    };

    {
        std::lock_guard<std::mutex> lock(identityMutex_);
        session_ = std::make_unique<net::KvpClientSession>(identity_, std::move(cbs), &identityMutex_);
    }

    audioStopRequested_.store(false, std::memory_order_release);
    audioThread_ = std::thread(&VoiceCoreEngineImpl::audioWorkerLoop, this);

    initialized_.store(true, std::memory_order_release);
    return true;
}

void VoiceCoreEngineImpl::shutdown() {
    if (!initialized_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    if (session_) {
        session_->disconnect();
    }
    audioStopRequested_.store(true, std::memory_order_release);
    if (audioThread_.joinable()) {
        audioThread_.join();
    }
    audioDevice_.shutdown();
    session_.reset();
    {
        std::lock_guard<std::mutex> lock(rxStreamsMutex_);
        rxStreams_.clear();
    }
}

void VoiceCoreEngineImpl::setListener(IVoiceCoreListener* listener) {
    {
        std::lock_guard<std::mutex> lock(listenerMutex_);
        listener_ = listener;
    }
    if (listener) {
        std::string err;
        {
            std::lock_guard<std::mutex> elock(pendingErrorMutex_);
            err = std::move(pendingAudioError_);
            pendingAudioError_.clear();
        }
        if (!err.empty() && (!audioDevice_.isCaptureRunning() || !audioDevice_.isPlaybackRunning())) {
            listener->onError(ErrorCode::AudioDeviceError, err);
        }
    }
}

IdentityInfo VoiceCoreEngineImpl::getIdentity() const {
    std::lock_guard<std::mutex> lock(identityMutex_);
    return identity_.getIdentityInfo();
}

std::optional<std::string> VoiceCoreEngineImpl::createNewIdentity(const std::string& nickname) {
    std::lock_guard<std::mutex> lock(identityMutex_);
    return identity_.createNewIdentity(nickname);
}

bool VoiceCoreEngineImpl::restoreIdentityFromRecoveryKey(const std::string& recoveryKey,
                                                          const std::string& nickname) {
    std::lock_guard<std::mutex> lock(identityMutex_);
    const bool ok = identity_.restoreFromRecoveryKey(recoveryKey, nickname);
    if (!ok) {
        notifyListener([](IVoiceCoreListener& l) {
            l.onError(ErrorCode::InvalidRecoveryKey, "Invalid recovery key");
        });
    }
    return ok;
}

std::optional<std::string> VoiceCoreEngineImpl::exportRecoveryKey() const {
    std::lock_guard<std::mutex> lock(identityMutex_);
    return identity_.exportRecoveryKey();
}

void VoiceCoreEngineImpl::setNickname(const std::string& nickname) {
    const auto st = getConnectionState();
    if (st == ConnectionState::Connected || st == ConnectionState::Roaming) {
        const std::string cleanNick = sanitizeNicknameForWire(nickname);
        if (cleanNick.empty()) {
            notifyListener([](IVoiceCoreListener& l) {
                l.onError(ErrorCode::InternalError,
                          "Nickname must be 1..32 UTF-8 bytes after trimming whitespace");
            });
            return;
        }
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            pendingNickname_ = cleanNick;
        }
        if (session_) {
            session_->requestNicknameChange(cleanNick, currentSelfStateFlags());
        }
        return;
    }

    std::lock_guard<std::mutex> lock(identityMutex_);
    identity_.setNickname(nickname);
}

std::optional<ParsedInviteLink> VoiceCoreEngineImpl::parseInviteLink(const std::string& url) const {
    return parseInviteLinkUrl(url);
}

void VoiceCoreEngineImpl::connect(const ConnectParams& params) {
    if (!initialized_.load(std::memory_order_acquire) || !session_) {
        notifyListener([](IVoiceCoreListener& l) {
            l.onError(ErrorCode::InternalError, "Engine not initialized");
        });
        return;
    }
    ensureAudioDevicesStarted(true, false);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        pendingNickname_.clear();
    }
    {
        std::lock_guard<std::mutex> rlock(rxStreamsMutex_);
        rxStreams_.clear();
    }
    session_->connect(params);
}

void VoiceCoreEngineImpl::disconnect() {
    if (session_) {
        session_->disconnect();
    }
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        rooms_.clear();
        users_.clear();
        pendingNickname_.clear();
    }
    {
        std::lock_guard<std::mutex> rlock(rxStreamsMutex_);
        rxStreams_.clear();
    }
}

ConnectionState VoiceCoreEngineImpl::getConnectionState() const {
    return session_ ? session_->state() : ConnectionState::Disconnected;
}

void VoiceCoreEngineImpl::joinRoom(uint32_t roomId) {
    if (session_) {
        session_->sendControlCommand(net::CmdType::RoomJoin, net::encodeCmdRoomJoin(roomId));
    }
}

void VoiceCoreEngineImpl::createRoom(const std::string& name,
                                     uint32_t parentId,
                                     uint32_t maxUsers,
                                     bool isPermanent) {
    if (session_) {
        session_->createRoom(name, parentId, maxUsers, isPermanent);
    }
}

void VoiceCoreEngineImpl::createTempRoom(const std::string& name, uint32_t parentId, uint32_t maxUsers) {
    createRoom(name, parentId, maxUsers, false);
}

void VoiceCoreEngineImpl::deleteRoom(uint32_t roomId) {
    if (session_) {
        session_->deleteRoom(roomId);
    }
}

void VoiceCoreEngineImpl::sendChatMessage(const std::string& text) {
    std::string errReason;
    const auto validation = net::validateChatMessageText(text, &errReason);
    if (validation != net::ChatValidationResult::Valid) {
        if (validation != net::ChatValidationResult::EmptyOrWhitespace) {
            notifyListener([&errReason](IVoiceCoreListener& l) {
                l.onError(ErrorCode::InternalError, errReason);
            });
        }
        return;
    }
    if (session_) {
        session_->sendChatMessage(text);
    }
}

uint8_t VoiceCoreEngineImpl::currentSelfStateFlags() const {
    uint8_t flags = 0;
    if (selfMuted_.load(std::memory_order_acquire)) flags |= net::StateFlags::IsSelfMuted;
    if (deafened_.load(std::memory_order_acquire)) flags |= net::StateFlags::IsDeafened;
    AudioSettings s;
    {
        std::lock_guard<std::mutex> lock(settingsMutex_);
        s = audioSettings_;
    }
    flags |= static_cast<uint8_t>((static_cast<uint8_t>(s.outgoingRadioPreset) & 0x03) << 3);
    return flags;
}

void VoiceCoreEngineImpl::sendSelfUserState(uint8_t updateMask) {
    if (!session_) return;
    const auto st = session_->state();
    if (st != ConnectionState::Connected && st != ConnectionState::Roaming) {
        return;
    }
    std::string nick;
    if (updateMask & net::UserUpdateMask::Nickname) {
        std::lock_guard<std::mutex> lock(identityMutex_);
        nick = identity_.getIdentityInfo().nickname;
    }
    session_->sendControlCommand(
        net::CmdType::UserState,
        net::encodeCmdUserStateUpdate(updateMask, currentSelfStateFlags(), nick));
}

void VoiceCoreEngineImpl::setSelfMuted(bool muted) {
    selfMuted_.store(muted, std::memory_order_release);
    sendSelfUserState(net::UserUpdateMask::SelfMuted);
}

void VoiceCoreEngineImpl::setDeafened(bool deafened) {
    deafened_.store(deafened, std::memory_order_release);
    if (deafened) {
        audioDevice_.clearRings();
    }
    sendSelfUserState(net::UserUpdateMask::Deafened);
}

void VoiceCoreEngineImpl::setPushToTalkActive(bool active) {
    pttActive_.store(active, std::memory_order_release);
}

void VoiceCoreEngineImpl::setWhisperTargetRoom(std::optional<uint32_t> roomId) {
    std::lock_guard<std::mutex> lock(whisperMutex_);
    whisperTargetRoom_ = roomId;
}

void VoiceCoreEngineImpl::setOutgoingRadioPreset(RadioPreset preset) {
    AudioSettings settingsCopy;
    {
        std::lock_guard<std::mutex> lock(settingsMutex_);
        audioSettings_.outgoingRadioPreset = preset;
        settingsCopy = audioSettings_;
    }
    {
        std::lock_guard<std::mutex> ilock(identityMutex_);
        identity_.saveAudioSettings(settingsCopy);
    }
    sendSelfUserState(net::UserUpdateMask::RadioPreset);
}

void VoiceCoreEngineImpl::setUserLocalVolume(uint32_t userId, uint16_t volumePercent) {
    const uint16_t clamped = std::clamp<uint16_t>(volumePercent, 0, 200);
    std::lock_guard<std::mutex> lock(stateMutex_);
    userOverrides_[userId].volumePercent = clamped;
    for (auto& u : users_) {
        if (u.id == userId) {
            u.localVolumePercent = clamped;
            break;
        }
    }
}

void VoiceCoreEngineImpl::setUserLocalMuted(uint32_t userId, bool muted) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    userOverrides_[userId].muted = muted;
    for (auto& u : users_) {
        if (u.id == userId) {
            u.localMuted = muted;
            break;
        }
    }
}

void VoiceCoreEngineImpl::setUserLocalRadioOverride(uint32_t userId, std::optional<RadioPreset> preset) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    userOverrides_[userId].radioOverride = preset;
    for (auto& u : users_) {
        if (u.id == userId) {
            u.localRadioOverride = preset;
            break;
        }
    }
}

void VoiceCoreEngineImpl::kickUser(uint32_t userId, const std::string& reason) {
    if (session_) {
        session_->sendControlCommand(net::CmdType::ModAction,
                                     net::encodeCmdModAction(net::ModAction::Kick, userId, 0, reason));
    }
}

void VoiceCoreEngineImpl::banUser(uint32_t userId, const std::string& reason) {
    if (session_) {
        session_->sendControlCommand(net::CmdType::ModAction,
                                     net::encodeCmdModAction(net::ModAction::Ban, userId, 0, reason));
    }
}

void VoiceCoreEngineImpl::setUserServerMute(uint32_t userId, bool muted) {
    if (session_) {
        session_->sendControlCommand(
            net::CmdType::ModAction,
            net::encodeCmdModAction(muted ? net::ModAction::ServerMute : net::ModAction::ServerUnmute,
                                    userId, 0, ""));
    }
}

void VoiceCoreEngineImpl::setUserPrioritySpeaker(uint32_t userId, bool enabled) {
    if (session_) {
        session_->setUserPrioritySpeaker(userId, enabled);
    }
}

void VoiceCoreEngineImpl::moveUserToRoom(uint32_t userId, uint32_t targetRoomId) {
    if (session_) {
        session_->sendControlCommand(net::CmdType::ModAction,
                                     net::encodeCmdModAction(net::ModAction::MoveRoom, userId, targetRoomId, ""));
    }
}

void VoiceCoreEngineImpl::requestCreateInvite(uint32_t roleId, uint32_t maxUses, uint32_t ttlSeconds) {
    if (session_) {
        session_->sendControlCommand(net::CmdType::InviteCreate,
                                     net::encodeCmdInviteCreate(roleId, maxUses, ttlSeconds));
    }
}

std::vector<AudioDeviceInfo> VoiceCoreEngineImpl::listInputDevices() const {
    return audioDevice_.listInputDevices();
}

std::vector<AudioDeviceInfo> VoiceCoreEngineImpl::listOutputDevices() const {
    return audioDevice_.listOutputDevices();
}

void VoiceCoreEngineImpl::refreshAudioDevices() {
    std::string inId;
    std::string outId;
    {
        std::lock_guard<std::mutex> lock(settingsMutex_);
        inId = audioSettings_.inputDeviceId;
        outId = audioSettings_.outputDeviceId;
    }

    if (!audioDevice_.refreshContext()) {
        const std::string err = audioDevice_.lastError().empty()
            ? "Failed to reinitialize audio context"
            : audioDevice_.lastError();
        std::fprintf(stderr, "[VoiceCoreEngine] %s\n", err.c_str());
        notifyListener([&err](IVoiceCoreListener& l) {
            l.onError(ErrorCode::AudioDeviceError, err);
        });
        notifyListener([](IVoiceCoreListener& l) { l.onAudioDevicesChanged(); });
        return;
    }

    const bool bothOk = audioDevice_.openAndStart(inId, outId);
    const bool capOk = audioDevice_.isCaptureRunning();
    const bool pbOk = audioDevice_.isPlaybackRunning();
    if (bothOk && capOk && pbOk) {
        std::lock_guard<std::mutex> elock(pendingErrorMutex_);
        pendingAudioError_.clear();
    } else if (!(pbOk && !capOk && audioDevice_.lastEnumeratedCaptureCount() == 0)) {
        const std::string err = audioDevice_.lastError().empty()
            ? "Failed to open audio device after refresh"
            : audioDevice_.lastError();
        std::fprintf(stderr, "[VoiceCoreEngine] %s\n", err.c_str());
        notifyListener([&err](IVoiceCoreListener& l) {
            l.onError(ErrorCode::AudioDeviceError, err);
        });
    }

    if (loopbackEnabled_.load(std::memory_order_acquire) && (!capOk || !pbOk)) {
        loopbackEnabled_.store(false, std::memory_order_release);
        loopbackRadioDsp_.reset();
    }

    notifyListener([](IVoiceCoreListener& l) { l.onAudioDevicesChanged(); });
}

AudioSettings VoiceCoreEngineImpl::getAudioSettings() const {
    std::lock_guard<std::mutex> lock(settingsMutex_);
    return audioSettings_;
}

void VoiceCoreEngineImpl::applyAudioSettings(const AudioSettings& settings) {
    bool devicesChanged = false;
    bool presetChanged = false;
    AudioSettings clampedCopy;
    {
        std::lock_guard<std::mutex> lock(settingsMutex_);
        devicesChanged = (settings.inputDeviceId != audioSettings_.inputDeviceId ||
                          settings.outputDeviceId != audioSettings_.outputDeviceId);
        presetChanged = (settings.outgoingRadioPreset != audioSettings_.outgoingRadioPreset);
        audioSettings_ = settings;
        audioSettings_.inputGainDb = std::clamp(audioSettings_.inputGainDb, -12.0f, 24.0f);
        audioSettings_.masterVolumePercent = std::clamp<uint16_t>(audioSettings_.masterVolumePercent, 0, 200);
        audioSettings_.rnnoiseStrength = std::clamp(audioSettings_.rnnoiseStrength, 0.0f, 1.0f);
        audioSettings_.vadThresholdDb = std::clamp(audioSettings_.vadThresholdDb, -60.0f, 0.0f);
        audioSettings_.vadHoldMs = std::clamp<uint16_t>(audioSettings_.vadHoldMs, 100, 600);
        audioSettings_.pttReleaseDelayMs = std::clamp<uint16_t>(audioSettings_.pttReleaseDelayMs, 0, 500);
        audioSettings_.opusBitrateBps = std::clamp<uint32_t>(audioSettings_.opusBitrateBps, 16000, 64000);
        audioSettings_.jitterTargetMs = std::clamp<uint16_t>(audioSettings_.jitterTargetMs, 20, 120);
        audioSettings_.radioNoiseIntensity = std::clamp(audioSettings_.radioNoiseIntensity, 0.0f, 1.0f);
        clampedCopy = audioSettings_;
    }

    {
        std::lock_guard<std::mutex> ilock(identityMutex_);
        identity_.saveAudioSettings(clampedCopy);
    }

    opusEncoder_.setBitrate(clampedCopy.opusBitrateBps);
    if (session_) {
        session_->setCurrentBitrateBps(clampedCopy.opusBitrateBps);
    }

    {
        std::lock_guard<std::mutex> rlock(rxStreamsMutex_);
        for (auto& [uid, stream] : rxStreams_) {
            if (stream.jitter) {
                stream.jitter->setTargetDelayMs(clampedCopy.jitterTargetMs);
            }
        }
    }

    if (devicesChanged || !audioDevice_.isCaptureRunning() || !audioDevice_.isPlaybackRunning()) {
        if (!audioDevice_.isContextReady()) {
            (void)audioDevice_.initContext();
        }
        if (!audioDevice_.openAndStart(clampedCopy.inputDeviceId, clampedCopy.outputDeviceId)) {
            const bool capOk = audioDevice_.isCaptureRunning();
            const bool pbOk = audioDevice_.isPlaybackRunning();
            const bool onlyNoMic = (pbOk && !capOk && audioDevice_.lastEnumeratedCaptureCount() == 0 && !devicesChanged);
            if (!onlyNoMic) {
                const std::string err = audioDevice_.lastError().empty()
                    ? "Failed to open selected audio device"
                    : audioDevice_.lastError();
                std::fprintf(stderr, "[VoiceCoreEngine] %s\n", err.c_str());
                notifyListener([&err](IVoiceCoreListener& l) {
                    l.onError(ErrorCode::AudioDeviceError, err);
                });
            }
            if (loopbackEnabled_.load(std::memory_order_acquire) && (!capOk || !pbOk)) {
                loopbackEnabled_.store(false, std::memory_order_release);
                loopbackRadioDsp_.reset();
            }
        } else {
            std::lock_guard<std::mutex> elock(pendingErrorMutex_);
            pendingAudioError_.clear();
        }
    }

    if (presetChanged) {
        sendSelfUserState(net::UserUpdateMask::RadioPreset);
    }
}

void VoiceCoreEngineImpl::setMicTestLoopbackEnabled(bool enabled, bool previewRadioEffect) {
    loopbackPreviewRadio_.store(previewRadioEffect, std::memory_order_release);
    if (enabled) {
        const bool started = ensureAudioDevicesStarted(true, true);
        if (!started || !audioDevice_.isCaptureRunning() || !audioDevice_.isPlaybackRunning()) {
            loopbackEnabled_.store(false, std::memory_order_release);
            loopbackRadioDsp_.reset();
            return;
        }
        loopbackEnabled_.store(true, std::memory_order_release);
    } else {
        loopbackEnabled_.store(false, std::memory_order_release);
        loopbackRadioDsp_.reset();
    }
}

void VoiceCoreEngineImpl::audioWorkerLoop() {
    mixer_.reset();
    uint64_t lastHotplugPollMs = steadyMs();
    uint64_t nextFallbackTickMs = steadyMs() + 20;
    std::array<float, audio::kFrameSamples> captureBuf{};

    while (!audioStopRequested_.load(std::memory_order_acquire)) {
        bool processed = false;
        const uint64_t nowMs = steadyMs();

        if (audioDevice_.isCaptureRunning()) {
            while (audioDevice_.availableCaptureSamples() >= static_cast<size_t>(audio::kFrameSamples)) {
                if (audioDevice_.readCapture960(captureBuf.data()) == static_cast<size_t>(audio::kFrameSamples)) {
                    processOne20msTick(true, captureBuf, steadyMs());
                    processed = true;
                    nextFallbackTickMs = steadyMs() + 20;
                }
            }
        }

        if (!processed && nowMs >= nextFallbackTickMs) {
            std::fill(captureBuf.begin(), captureBuf.end(), 0.0f);
            processOne20msTick(false, captureBuf, nowMs);
            nextFallbackTickMs = nowMs + 20;
        }

        if (nowMs - lastHotplugPollMs >= 1500) {
            lastHotplugPollMs = nowMs;
            if (audioDevice_.pollDeviceListChanged()) {
                if (!audioDevice_.isCaptureRunning() || !audioDevice_.isPlaybackRunning()) {
                    ensureAudioDevicesStarted(false, false);
                }
                notifyListener([](IVoiceCoreListener& l) { l.onAudioDevicesChanged(); });
            }
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}

void VoiceCoreEngineImpl::processOne20msTick(bool hasCaptureFrame,
                                              std::span<float> capturePcm960,
                                              uint64_t /*nowMs*/) {
    AudioSettings settings;
    {
        std::lock_guard<std::mutex> lock(settingsMutex_);
        settings = audioSettings_;
    }

    const bool muted = selfMuted_.load(std::memory_order_acquire);
    const bool deafened = deafened_.load(std::memory_order_acquire);
    const bool ptt = pttActive_.load(std::memory_order_acquire);
    const bool loopback = loopbackEnabled_.load(std::memory_order_acquire);
    const bool loopbackRadio = loopbackPreviewRadio_.load(std::memory_order_acquire);

    std::vector<audio::MixerInputTrack> mixTracks;
    std::array<float, audio::kFrameSamples> loopbackBuf{};
    bool hasLoopbackTrack = false;

    // 1. Process microphone capture (if capture device produced a 20ms frame)
    if (hasCaptureFrame) {
        const auto capRes = captureDsp_.processFrame(capturePcm960, settings, ptt, muted);

        // ~20-25 Hz meter callback (every 2 frames = 40 ms) while capture is open
        if ((++meterFrameCounter_ % 2) == 0) {
            notifyListener([rms = capRes.rmsDb, vad = capRes.vadTriggered](IVoiceCoreListener& l) {
                l.onInputLevelMeter(rms, vad);
            });
        }

        // Local loopback preview: works offline, regardless of VAD threshold or PTT gate,
        // reflecting the live processed microphone (Gain -> RNNoise -> AGC -> optional RadioDspEffect).
        if (loopback) {
            std::copy(capturePcm960.begin(), capturePcm960.end(), loopbackBuf.begin());
            if (loopbackRadio) {
                const RadioPreset previewPreset =
                    (settings.outgoingRadioPreset != RadioPreset::Clean)
                        ? settings.outgoingRadioPreset
                        : settings.forcedReceivePreset;
                hasLoopbackTrack = loopbackRadioDsp_.processFrame(
                    loopbackBuf, previewPreset, true,
                    false, settings.radioNoiseIntensity, 0.0f, settings.rogerBeepEnabled);
            } else {
                hasLoopbackTrack = true;
            }
            if (hasLoopbackTrack) {
                mixTracks.push_back(audio::MixerInputTrack{loopbackBuf, 100, false, false, true});
            }
        }

        // Network voice TX
        if (session_) {
            const auto connSt = session_->state();
            const uint32_t selfId = session_->selfUserId();
            bool canSpeak = true;
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                canSpeak = (selfPermissions_ & Permission::Speak) != 0;
                for (const auto& u : users_) {
                    if (u.id == selfId && u.isServerMuted) {
                        canSpeak = false;
                        break;
                    }
                }
            }

            if ((connSt == ConnectionState::Connected || connSt == ConnectionState::Roaming) &&
                capRes.shouldTransmit && !deafened && canSpeak) {
                const auto antiLoss = session_->antiLossLevel();
                if (antiLoss == AntiLossLevel::OpusFEC) {
                    opusEncoder_.setInBandFec(true, 6);
                } else if (antiLoss == AntiLossLevel::Piggyback) {
                    opusEncoder_.setInBandFec(true, 15);
                } else {
                    opusEncoder_.setInBandFec(false, 0);
                }

                static const std::array<float, audio::kFrameSamples> kSilenceFrame{};
                const std::span<const float> txPcm = capRes.isDtxEndFrame
                    ? std::span<const float>(kSilenceFrame)
                    : std::span<const float>(capturePcm960);

                auto encoded = opusEncoder_.encode(txPcm);
                if (!encoded.empty()) {
                    std::optional<uint32_t> whisperId;
                    {
                        std::lock_guard<std::mutex> wlock(whisperMutex_);
                        whisperId = whisperTargetRoom_;
                    }
                    session_->sendVoiceFrame(encoded, settings.outgoingRadioPreset,
                                             capRes.isDtxEndFrame, whisperId);
                }

                const bool nowSpeaking = !capRes.isDtxEndFrame;
                if (nowSpeaking != selfSpeaking_ ||
                    (nowSpeaking && settings.outgoingRadioPreset != selfSpeakingPreset_)) {
                    selfSpeaking_ = nowSpeaking;
                    selfSpeakingPreset_ = settings.outgoingRadioPreset;
                    if (selfId != 0) {
                        notifyListener([selfId, nowSpeaking, preset = settings.outgoingRadioPreset](IVoiceCoreListener& l) {
                            l.onUserSpeakingChanged(selfId, nowSpeaking, preset);
                        });
                    }
                }
            } else if (selfSpeaking_) {
                selfSpeaking_ = false;
                if (selfId != 0) {
                    notifyListener([selfId, preset = settings.outgoingRadioPreset](IVoiceCoreListener& l) {
                        l.onUserSpeakingChanged(selfId, false, preset);
                    });
                }
            }
        }
    } else if (selfSpeaking_ && !audioDevice_.isCaptureRunning()) {
        selfSpeaking_ = false;
        const uint32_t selfId = session_ ? session_->selfUserId() : 0;
        if (selfId != 0) {
            notifyListener([selfId, preset = settings.outgoingRadioPreset](IVoiceCoreListener& l) {
                l.onUserSpeakingChanged(selfId, false, preset);
            });
        }
    }

    // 2. Process remote RX streams (JitterBuffer -> Opus decode -> RadioDspEffect -> Mixer)
    std::vector<std::tuple<uint32_t, bool, RadioPreset>> speakingEvents;
    float maxRxLoss = 0.0f;

    if (!deafened) {
        std::lock_guard<std::mutex> rlock(rxStreamsMutex_);
        for (auto& [uid, stream] : rxStreams_) {
            if (!stream.jitter) continue;
            const auto pop = stream.jitter->popFrame(stream.frameBuf);
            const float lossPct = stream.jitter->packetLossPercent();
            maxRxLoss = std::max(maxRxLoss, lossPct);

            LocalUserOverride ov;
            bool isPrioritySpeaker = false;
            {
                std::lock_guard<std::mutex> slock(stateMutex_);
                auto it = userOverrides_.find(uid);
                if (it != userOverrides_.end()) {
                    ov = it->second;
                }
                for (auto& u : users_) {
                    if (u.id == uid) {
                        u.packetLossPercent = lossPct;
                        u.isSpeaking = pop.hasAudio;
                        u.activeRadioPreset = pop.radioPreset;
                        isPrioritySpeaker = u.isPrioritySpeaker;
                        break;
                    }
                }
            }

            const RadioPreset effectivePreset = audio::RadioDspEffect::resolveEffectivePreset(
                pop.radioPreset, settings.radioReceiveMode, settings.forcedReceivePreset, ov.radioOverride);

            const bool audioActive = stream.radioDsp.processFrame(
                stream.frameBuf,
                effectivePreset,
                pop.hasAudio,
                pop.dtxEnd,
                settings.radioNoiseIntensity,
                lossPct,
                settings.rogerBeepEnabled);

            if (pop.hasAudio != stream.isSpeaking ||
                (pop.hasAudio && effectivePreset != stream.lastPreset)) {
                stream.isSpeaking = pop.hasAudio;
                stream.lastPreset = effectivePreset;
                speakingEvents.emplace_back(uid, pop.hasAudio, effectivePreset);
            }

            if (audioActive && !ov.muted && ov.volumePercent > 0) {
                mixTracks.push_back(audio::MixerInputTrack{
                    stream.frameBuf,
                    ov.volumePercent,
                    ov.muted,
                    isPrioritySpeaker,
                    pop.hasAudio
                });
            }
        }
    }

    if (session_) {
        session_->setRxLossPermille(static_cast<uint16_t>(std::clamp(maxRxLoss * 10.0f, 0.0f, 1000.0f)));
    }

    for (const auto& [uid, speaking, preset] : speakingEvents) {
        notifyListener([uid, speaking, preset](IVoiceCoreListener& l) {
            l.onUserSpeakingChanged(uid, speaking, preset);
        });
    }

    // 3. Mix (with Priority Speaker ducking) & write to playback ring buffer
    if (deafened && !hasLoopbackTrack) {
        mixer_.reset();
    } else if (mixTracks.empty()) {
        mixer_.advanceSilentTick();
    } else {
        std::array<float, audio::kFrameSamples> mixed{};
        mixer_.mixFrame(mixTracks, settings.masterVolumePercent, mixed);
        if (audioDevice_.isPlaybackRunning()) {
            audioDevice_.writePlayback960(mixed.data());
        }
    }
}

} // namespace kvp::core
