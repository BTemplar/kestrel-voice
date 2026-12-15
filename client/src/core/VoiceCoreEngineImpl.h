#pragma once

#include "audio/AudioCaptureDsp.h"
#include "audio/JitterBuffer.h"
#include "audio/MiniAudioDevice.h"
#include "audio/Mixer.h"
#include "audio/OpusCodec.h"
#include "audio/RadioDspEffect.h"
#include "core/IdentityManager.h"
#include "core/VoiceCoreEngine.h"
#include "net/KvpClientSession.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <unordered_map>
#include <vector>

namespace kvp::core {

class VoiceCoreEngineImpl final : public IVoiceCoreEngine {
public:
    VoiceCoreEngineImpl();
    ~VoiceCoreEngineImpl() override;

    VoiceCoreEngineImpl(const VoiceCoreEngineImpl&) = delete;
    VoiceCoreEngineImpl& operator=(const VoiceCoreEngineImpl&) = delete;

    // Lifecycle
    bool initialize(const std::string& configDirPath) override;
    void shutdown() override;
    void setListener(IVoiceCoreListener* listener) override;

    // Identity & Recovery
    IdentityInfo getIdentity() const override;
    std::optional<std::string> createNewIdentity(const std::string& nickname) override;
    bool restoreIdentityFromRecoveryKey(const std::string& recoveryKey,
                                        const std::string& nickname) override;
    std::optional<std::string> exportRecoveryKey() const override;
    void setNickname(const std::string& nickname) override;

    // Connection & kvp://
    std::optional<ParsedInviteLink> parseInviteLink(const std::string& url) const override;
    void connect(const ConnectParams& params) override;
    void disconnect() override;
    ConnectionState getConnectionState() const override;

    // Rooms
    void joinRoom(uint32_t roomId) override;
    void createRoom(const std::string& name, uint32_t parentId, uint32_t maxUsers, bool isPermanent) override;
    void createTempRoom(const std::string& name, uint32_t parentId, uint32_t maxUsers) override;
    void deleteRoom(uint32_t roomId) override;

    // Room chat (CR-005)
    void sendChatMessage(const std::string& text) override;

    // Local voice controls
    void setSelfMuted(bool muted) override;
    void setDeafened(bool deafened) override;
    void setPushToTalkActive(bool active) override;
    void setWhisperTargetRoom(std::optional<uint32_t> roomId) override;
    void setOutgoingRadioPreset(RadioPreset preset) override;

    // Per-user playback overrides
    void setUserLocalVolume(uint32_t userId, uint16_t volumePercent) override;
    void setUserLocalMuted(uint32_t userId, bool muted) override;
    void setUserLocalRadioOverride(uint32_t userId, std::optional<RadioPreset> preset) override;

    // Moderation & invites
    void kickUser(uint32_t userId, const std::string& reason) override;
    void banUser(uint32_t userId, const std::string& reason) override;
    void setUserServerMute(uint32_t userId, bool muted) override;
    void setUserPrioritySpeaker(uint32_t userId, bool enabled) override;
    void moveUserToRoom(uint32_t userId, uint32_t targetRoomId) override;
    void requestCreateInvite(uint32_t roleId, uint32_t maxUses, uint32_t ttlSeconds) override;

    // Audio devices & settings
    std::vector<AudioDeviceInfo> listInputDevices() const override;
    std::vector<AudioDeviceInfo> listOutputDevices() const override;
    void refreshAudioDevices() override;
    AudioSettings getAudioSettings() const override;
    void applyAudioSettings(const AudioSettings& settings) override;

    // Local loopback mic test
    void setMicTestLoopbackEnabled(bool enabled, bool previewRadioEffect) override;

    // Test-only accessors (not part of IVoiceCoreEngine ABI)
    audio::MiniAudioDevice& audioDeviceForTest() { return audioDevice_; }
    net::KvpClientSession* sessionForTest() { return session_.get(); }
    void clearPendingAudioErrorForTest();
    bool isLoopbackEnabledForTest() const { return loopbackEnabled_.load(std::memory_order_acquire); }

private:
    struct RemoteUserAudioStream {
        std::unique_ptr<audio::JitterBuffer> jitter;
        audio::RadioDspEffect radioDsp;
        std::array<float, audio::kFrameSamples> frameBuf{};
        bool isSpeaking = false;
        RadioPreset lastPreset = RadioPreset::Clean;
    };

    struct LocalUserOverride {
        uint16_t volumePercent = 100;
        bool muted = false;
        std::optional<RadioPreset> radioOverride;
    };

    void audioWorkerLoop();
    void processOne20msTick(bool hasCaptureFrame,
                            std::span<float> capturePcm960,
                            uint64_t nowMs);
    bool ensureAudioDevicesStarted(bool emitError, bool requireBoth = false);
    void sendSelfUserState(uint8_t updateMask);
    uint8_t currentSelfStateFlags() const;
    void notifyListener(const std::function<void(IVoiceCoreListener&)>& fn);

    mutable std::mutex listenerMutex_;
    IVoiceCoreListener* listener_ = nullptr;

    mutable std::mutex pendingErrorMutex_;
    std::string pendingAudioError_;

    mutable std::mutex identityMutex_;
    IdentityManager identity_;

    mutable std::mutex settingsMutex_;
    AudioSettings audioSettings_;

    mutable std::mutex stateMutex_;
    std::vector<RoomInfo> rooms_;
    std::vector<UserInfo> users_;
    std::unordered_map<uint32_t, LocalUserOverride> userOverrides_;
    uint64_t selfPermissions_ = Permission::Speak;
    std::string pendingNickname_;

    std::atomic<bool> initialized_{false};
    std::atomic<bool> selfMuted_{false};
    std::atomic<bool> deafened_{false};
    std::atomic<bool> pttActive_{false};
    std::atomic<bool> loopbackEnabled_{false};
    std::atomic<bool> loopbackPreviewRadio_{false};
    std::optional<uint32_t> whisperTargetRoom_;
    mutable std::mutex whisperMutex_;

    // Audio subsystem (mixer_ is owned exclusively by audioThread_)
    audio::MiniAudioDevice audioDevice_;
    audio::AudioCaptureDsp captureDsp_;
    audio::OpusEncoderWrapper opusEncoder_;
    audio::RadioDspEffect loopbackRadioDsp_;
    audio::Mixer mixer_;
    bool selfSpeaking_ = false;
    RadioPreset selfSpeakingPreset_ = RadioPreset::Clean;
    uint32_t meterFrameCounter_ = 0;

    mutable std::mutex rxStreamsMutex_;
    std::unordered_map<uint32_t, RemoteUserAudioStream> rxStreams_;

    std::thread audioThread_;
    std::atomic<bool> audioStopRequested_{false};

    // Network subsystem
    std::unique_ptr<net::KvpClientSession> session_;
};

} // namespace kvp::core
