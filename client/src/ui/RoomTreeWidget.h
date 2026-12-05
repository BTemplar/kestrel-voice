#ifndef KVP_ROOM_TREE_WIDGET_H
#define KVP_ROOM_TREE_WIDGET_H

#include "core/VoiceCoreEngine.h"
#include "ui/KvpMetaTypes.h"

#include <QTreeWidget>

#include <cstdint>
#include <optional>
#include <vector>

namespace kvp::ui {

class RoomTreeWidget final : public QTreeWidget {
    Q_OBJECT

public:
    explicit RoomTreeWidget(QWidget* parent = nullptr);
    ~RoomTreeWidget() override = default;

    void setSelfInfo(uint32_t selfUserId, uint64_t selfPermissions);
    void setRooms(const std::vector<kvp::RoomInfo>& rooms);
    void setUsers(const std::vector<kvp::UserInfo>& users);
    void upsertUser(const kvp::UserInfo& user);
    void removeUser(uint32_t userId);
    void setUserSpeaking(uint32_t userId, bool isSpeaking, kvp::RadioPreset preset);
    void clearAll();
    void retranslateUi();

    std::vector<kvp::RoomInfo> rooms() const { return rooms_; }
    std::vector<kvp::UserInfo> users() const { return users_; }

signals:
    void joinRoomRequested(quint32 roomId);
    void createRoomRequested(quint32 parentRoomId, QString name, quint32 maxUsers, bool isPermanent);
    void deleteRoomRequested(quint32 roomId);
    void createInviteRequested(quint32 roleId, quint32 maxUses, quint32 ttlSeconds);

    void userLocalVolumeChanged(quint32 userId, quint16 volumePercent);
    void userLocalMutedToggled(quint32 userId, bool muted);
    void userLocalRadioOverrideChanged(quint32 userId, std::optional<kvp::RadioPreset> preset);

    void userPrioritySpeakerToggled(quint32 userId, bool enabled);
    void userServerMuteToggled(quint32 userId, bool muted);
    void userMoveRequested(quint32 userId, quint32 targetRoomId);
    void userKickRequested(quint32 userId, QString reason);
    void userBanRequested(quint32 userId, QString reason);

private slots:
    void onItemDoubleClicked(QTreeWidgetItem* item, int column);
    void onContextMenuRequested(const QPoint& pos);

private:
    void rebuildTree();
    void showCreateRoomDialog(uint32_t defaultParentId, const QString& defaultParentName);
    void showRoomMenu(const kvp::RoomInfo& room, const QPoint& globalPos);
    void showUserMenu(const kvp::UserInfo& user, const QPoint& globalPos);

    uint32_t selfUserId_ = 0;
    uint64_t selfPermissions_ = kvp::Permission::None;
    std::vector<kvp::RoomInfo> rooms_;
    std::vector<kvp::UserInfo> users_;
};

} // namespace kvp::ui

#endif // KVP_ROOM_TREE_WIDGET_H
