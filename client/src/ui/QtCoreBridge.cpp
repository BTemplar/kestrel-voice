#include "ui/QtCoreBridge.h"
#include "ui/AppSettings.h"
#include "ui/UiLocalization.h"

#include <QMetaObject>

namespace kvp::ui {

void QtCoreBridge::registerMetaTypes() {
    static const bool registered = []() {
        qRegisterMetaType<kvp::ConnectionState>("kvp::ConnectionState");
        qRegisterMetaType<kvp::ErrorCode>("kvp::ErrorCode");
        qRegisterMetaType<kvp::RadioPreset>("kvp::RadioPreset");
        qRegisterMetaType<kvp::RadioReceiveMode>("kvp::RadioReceiveMode");
        qRegisterMetaType<kvp::ActivationMode>("kvp::ActivationMode");
        qRegisterMetaType<kvp::AntiLossLevel>("kvp::AntiLossLevel");
        qRegisterMetaType<kvp::SystemEventType>("kvp::SystemEventType");
        qRegisterMetaType<kvp::SystemEventData>("kvp::SystemEventData");
        qRegisterMetaType<kvp::RoomInfo>("kvp::RoomInfo");
        qRegisterMetaType<kvp::UserInfo>("kvp::UserInfo");
        qRegisterMetaType<kvp::AudioSettings>("kvp::AudioSettings");
        qRegisterMetaType<kvp::NetworkTelemetry>("kvp::NetworkTelemetry");
        qRegisterMetaType<kvp::ChatMessage>("kvp::ChatMessage");
        qRegisterMetaType<std::optional<kvp::RadioPreset>>("std::optional<kvp::RadioPreset>");
        qRegisterMetaType<std::vector<kvp::RoomInfo>>("std::vector<kvp::RoomInfo>");
        qRegisterMetaType<std::vector<kvp::UserInfo>>("std::vector<kvp::UserInfo>");
        qRegisterMetaType<kvp::ui::UiLanguage>("kvp::ui::UiLanguage");
        qRegisterMetaType<kvp::ui::ServerBookmark>("kvp::ui::ServerBookmark");
        qRegisterMetaType<kvp::ui::UiPreferences>("kvp::ui::UiPreferences");
        qRegisterMetaType<std::vector<kvp::ui::ServerBookmark>>("std::vector<kvp::ui::ServerBookmark>");
        return true;
    }();
    (void)registered;
}

QtCoreBridge::QtCoreBridge(QObject* parent)
    : QObject(parent) {
    registerMetaTypes();
}

void QtCoreBridge::onConnectionStateChanged(kvp::ConnectionState state) {
    QMetaObject::invokeMethod(this, [this, state]() {
        emit connectionStateChanged(state);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onError(kvp::ErrorCode code, const std::string& details) {
    const QString qDetails = QString::fromUtf8(details.data(), static_cast<qsizetype>(details.size()));
    QMetaObject::invokeMethod(this, [this, code, qDetails]() {
        emit errorOccurred(code, qDetails);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onServerWelcome(uint32_t selfUserId, uint64_t selfPermissions) {
    const quint32 uid = selfUserId;
    const quint64 perms = selfPermissions;
    QMetaObject::invokeMethod(this, [this, uid, perms]() {
        emit serverWelcome(uid, perms);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onRoomListUpdated(const std::vector<kvp::RoomInfo>& rooms) {
    QMetaObject::invokeMethod(this, [this, rooms]() {
        emit roomListUpdated(rooms);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onUserListUpdated(const std::vector<kvp::UserInfo>& users) {
    QMetaObject::invokeMethod(this, [this, users]() {
        emit userListUpdated(users);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onUserJoined(const kvp::UserInfo& user) {
    QMetaObject::invokeMethod(this, [this, user]() {
        emit userJoined(user);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onUserLeft(uint32_t userId) {
    const quint32 uid = userId;
    QMetaObject::invokeMethod(this, [this, uid]() {
        emit userLeft(uid);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onUserUpdated(const kvp::UserInfo& user) {
    QMetaObject::invokeMethod(this, [this, user]() {
        emit userUpdated(user);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onUserSpeakingChanged(uint32_t userId, bool isSpeaking, kvp::RadioPreset preset) {
    const quint32 uid = userId;
    QMetaObject::invokeMethod(this, [this, uid, isSpeaking, preset]() {
        emit userSpeakingChanged(uid, isSpeaking, preset);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onChatMessage(const kvp::ChatMessage& msg) {
    QMetaObject::invokeMethod(this, [this, msg]() {
        emit chatMessageReceived(msg);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onInputLevelMeter(float rmsDb, bool vadTriggered) {
    QMetaObject::invokeMethod(this, [this, rmsDb, vadTriggered]() {
        emit inputLevelMeter(rmsDb, vadTriggered);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onTelemetryUpdated(const kvp::NetworkTelemetry& telemetry) {
    QMetaObject::invokeMethod(this, [this, telemetry]() {
        emit telemetryUpdated(telemetry);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onInviteCreated(const std::string& fullInviteUrl) {
    const QString qUrl = QString::fromUtf8(fullInviteUrl.data(), static_cast<qsizetype>(fullInviteUrl.size()));
    QMetaObject::invokeMethod(this, [this, qUrl]() {
        emit inviteCreated(qUrl);
    }, Qt::QueuedConnection);
}

void QtCoreBridge::onAudioDevicesChanged() {
    QMetaObject::invokeMethod(this, [this]() {
        emit audioDevicesChanged();
    }, Qt::QueuedConnection);
}

} // namespace kvp::ui
