#ifndef KVP_QT_CORE_BRIDGE_H
#define KVP_QT_CORE_BRIDGE_H

#include "core/VoiceCoreEngine.h"
#include "ui/KvpMetaTypes.h"

#include <QObject>
#include <QString>

#include <cstdint>
#include <vector>

namespace kvp::ui {

class QtCoreBridge final : public QObject, public kvp::IVoiceCoreListener {
    Q_OBJECT

public:
    explicit QtCoreBridge(QObject* parent = nullptr);
    ~QtCoreBridge() override = default;

    static void registerMetaTypes();

    // IVoiceCoreListener (вызываются из рабочих потоков ядра -> проброс в GUI через QueuedConnection)
    void onConnectionStateChanged(kvp::ConnectionState state) override;
    void onError(kvp::ErrorCode code, const std::string& details) override;

    void onServerWelcome(uint32_t selfUserId, uint64_t selfPermissions) override;
    void onRoomListUpdated(const std::vector<kvp::RoomInfo>& rooms) override;
    void onUserListUpdated(const std::vector<kvp::UserInfo>& users) override;

    void onUserJoined(const kvp::UserInfo& user) override;
    void onUserLeft(uint32_t userId) override;
    void onUserUpdated(const kvp::UserInfo& user) override;
    void onUserSpeakingChanged(uint32_t userId, bool isSpeaking, kvp::RadioPreset preset) override;

    void onChatMessage(const kvp::ChatMessage& msg) override;

    void onInputLevelMeter(float rmsDb, bool vadTriggered) override;
    void onTelemetryUpdated(const kvp::NetworkTelemetry& telemetry) override;

    void onInviteCreated(const std::string& fullInviteUrl) override;
    void onAudioDevicesChanged() override;

signals:
    void connectionStateChanged(kvp::ConnectionState state);
    void errorOccurred(kvp::ErrorCode code, QString details);

    void serverWelcome(quint32 selfUserId, quint64 selfPermissions);
    void roomListUpdated(std::vector<kvp::RoomInfo> rooms);
    void userListUpdated(std::vector<kvp::UserInfo> users);

    void userJoined(kvp::UserInfo user);
    void userLeft(quint32 userId);
    void userUpdated(kvp::UserInfo user);
    void userSpeakingChanged(quint32 userId, bool isSpeaking, kvp::RadioPreset preset);

    void chatMessageReceived(kvp::ChatMessage msg);

    void inputLevelMeter(float rmsDb, bool vadTriggered);
    void telemetryUpdated(kvp::NetworkTelemetry telemetry);

    void inviteCreated(QString fullInviteUrl);
    void audioDevicesChanged();
};

} // namespace kvp::ui

#endif // KVP_QT_CORE_BRIDGE_H
