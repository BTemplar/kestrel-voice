#pragma once

#include "core/IdentityManager.h"
#include "core/VoiceCoreEngine.h"
#include "net/ControlArq.h"
#include "net/UdpSocket.h"
#include "net/KvpCrypto.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace kvp::net {

struct SessionCallbacks {
    std::function<void(ConnectionState)> onStateChanged;
    std::function<void(ErrorCode, const std::string&)> onError;
    std::function<void(uint32_t selfUserId, uint64_t selfPermissions, uint32_t assignedRoomId)> onWelcome;
    std::function<void(const std::vector<RoomInfo>&)> onRoomList;
    std::function<void(const std::vector<UserInfo>&)> onUserList;
    std::function<void(const UserInfo&)> onUserJoined;
    std::function<void(const UserInfo&)> onUserUpdated;
    std::function<void(uint32_t userId)> onUserLeft;
    std::function<void(uint32_t userId, uint32_t roomId)> onUserMovedRoom;
    std::function<void(const RoomInfo&)> onRoomCreated;
    std::function<void(uint32_t roomId)> onRoomDeleted;
    std::function<void(const ChatMessage&)> onChatMessage;
    std::function<void(const std::string& inviteUrl)> onInviteCreated;
    std::function<void(const NetworkTelemetry&)> onTelemetry;
    std::function<void(uint32_t senderUserId,
                       uint32_t voiceSeq,
                       RadioPreset preset,
                       bool dtx,
                       const std::vector<uint8_t>& currentOpus,
                       const std::vector<uint8_t>& prevOpus)> onVoiceReceived;
};

class KvpClientSession {
public:
    KvpClientSession(const core::IdentityManager& identity,
                     SessionCallbacks callbacks,
                     std::mutex* identityMutex = nullptr);
    ~KvpClientSession();

    KvpClientSession(const KvpClientSession&) = delete;
    KvpClientSession& operator=(const KvpClientSession&) = delete;

    void connect(const ConnectParams& params);
    void disconnect();

    ConnectionState state() const { return state_.load(std::memory_order_acquire); }
    uint32_t selfUserId() const { return selfUserId_.load(std::memory_order_acquire); }
    uint32_t currentRoomId() const { return currentRoomId_.load(std::memory_order_acquire); }
    AntiLossLevel antiLossLevel() const { return antiLossLevel_.load(std::memory_order_acquire); }

    void sendControlCommand(CmdType type, std::vector<uint8_t> payload);
    void createRoom(const std::string& name, uint32_t parentId, uint32_t maxUsers, bool isPermanent);
    void deleteRoom(uint32_t roomId);
    void sendChatMessage(const std::string& text);
    void setUserPrioritySpeaker(uint32_t userId, bool enabled);
    void requestNicknameChange(std::string_view nickname, uint8_t currentStateFlags);

    // Called from audio worker thread to send an encoded Opus frame
    void sendVoiceFrame(const std::vector<uint8_t>& opusFrame,
                        RadioPreset preset,
                        bool dtxEnd,
                        std::optional<uint32_t> whisperRoomId);

    // Updated by audio engine for telemetry reporting
    void setRxLossPermille(uint16_t permille) { rxLossPermille_.store(permille, std::memory_order_relaxed); }
    void setCurrentBitrateBps(uint32_t bps) { currentBitrateBps_.store(bps, std::memory_order_relaxed); }

    // Trigger immediate RoamPing (e.g. when network change is suspected)
    void triggerRoamPing();

    // Test-only helpers
    void setConnectedStateForTest(uint32_t selfUserId, uint32_t roomId, uint32_t keyEpoch, const Key32& roomKey);
    uint64_t txVoiceFramesForTest() const { return txVoiceFramesCount_.load(std::memory_order_acquire); }

private:
    void networkLoop();
    void setState(ConnectionState st);
    bool sendDatagram(std::vector<uint8_t> pkt, std::string* errDetails = nullptr);
    void handleIncomingPacket(std::span<uint8_t> pkt, uint64_t nowMs);
    void handleControlCommand(const ControlArq::ReceivedCommand& cmd, uint64_t nowMs);
    void updateAntiLoss();
    bool startHandshake(uint64_t nowMs, ErrorCode& outErr, std::string& outDetails);
    bool sendClientHello(bool hasCookie, const Key32& cookie, ErrorCode& outErr, std::string& outDetails);
    bool tryFallbackToNextCandidate(uint64_t nowMs, ErrorCode& outErr, std::string& outDetails);

    static uint64_t steadyNowMs();
    static uint64_t steadyNowUs();
    static uint64_t wallNowMs();

    const core::IdentityManager& identity_;
    std::mutex* identityMutex_ = nullptr;
    SessionCallbacks callbacks_;

    std::atomic<ConnectionState> state_{ConnectionState::Disconnected};
    std::atomic<uint32_t> selfUserId_{0};
    std::atomic<uint32_t> currentRoomId_{0};
    std::atomic<AntiLossLevel> antiLossLevel_{AntiLossLevel::Normal};
    std::atomic<uint16_t> rxLossPermille_{0};
    std::atomic<uint32_t> currentBitrateBps_{32000};
    std::atomic<uint64_t> txVoiceFramesCount_{0};

    std::thread netThread_;
    std::atomic<bool> stopRequested_{false};

    ConnectParams params_;
    UdpSocket socket_;
    std::mutex sendMutex_;
    Key32 serverStaticPub_{};
    bool headerMaskingEnabled_ = false;
    Key32 headerMaskKey_{};

    // Handshake ephemeral state
    Key32 eClientPub_{};
    Key32 eClientPriv_{};
    Key32 dhEs_{};
    Key32 kInit_{};
    Nonce16 clientNonce_{};
    uint64_t clientHelloTsMs_ = 0;
    std::string handshakeNickname_;
    Key32 handshakeSignPub_{};
    Sig64 clientHelloSig_{};
    bool hasCookie_ = false;
    Key32 cookie_{};
    uint64_t handshakeStartMs_ = 0;
    uint64_t candidateStartMs_ = 0;
    uint64_t lastHelloSentMs_ = 0;

    // Active session state
    uint32_t sessionId_ = 0;
    SessionKeys keys_{};
    uint64_t nextWireSeq_ = 1;
    uint32_t nextVoiceSeq_ = 1;
    uint64_t lastRxMs_ = 0;
    std::atomic<uint64_t> lastTxMs_{0};
    uint64_t lastTelemetryTxMs_ = 0;
    uint64_t lastRoamPingMs_ = 0;
    uint64_t roamChallengeToken_ = 0;
    std::string lastLocalEndpoint_;

    // Dual RoomKey (current + previous for 3000 ms grace period)
    mutable std::mutex keyMutex_;
    uint32_t currentKeyEpoch_ = 0;
    Key32 currentRoomKey_{};
    bool hasPrevRoomKey_ = false;
    uint32_t prevKeyEpoch_ = 0;
    Key32 prevRoomKey_{};
    uint64_t prevKeyExpireMs_ = 0;

    // Telemetry state
    uint32_t rttMs_ = 25;
    float txLossPercent_ = 0.0f;

    // Outgoing voice state
    std::mutex txVoiceMutex_;
    std::vector<uint8_t> lastSentOpus_;

    // Outgoing control queue (protected by arqMutex_)
    std::mutex arqMutex_;
    ControlArq arq_;
    std::atomic<bool> roamRequested_{false};

    // Chunked list assembly
    std::unordered_map<uint8_t, std::vector<RoomInfo>> roomChunks_;
    uint8_t expectedRoomChunks_ = 0;
    std::unordered_map<uint8_t, std::vector<UserInfo>> userChunks_;
    uint8_t expectedUserChunks_ = 0;
};

} // namespace kvp::net
