#ifndef KVP_VOICE_OVERLAY_WINDOW_H
#define KVP_VOICE_OVERLAY_WINDOW_H

#include "core/VoiceCoreEngine.h"
#include "ui/AppSettings.h"
#include "ui/KvpMetaTypes.h"

#include <QWidget>

#include <cstdint>
#include <deque>
#include <vector>

class QFrame;
class QLabel;
class QShowEvent;
class QTimer;
class QVBoxLayout;

namespace kvp::ui {

class VoiceOverlayWindow final : public QWidget {
    Q_OBJECT

public:
    explicit VoiceOverlayWindow(QWidget* parent = nullptr);
    ~VoiceOverlayWindow() override = default;

    void configure(OverlayCorner corner,
                   int opacityPercent,
                   bool showChatMessages = true,
                   int chatDurationSec = 3);
    void setLocalStatus(bool selfMuted, bool deafened, bool pttActive, bool whisperActive);
    void setUsers(const std::vector<kvp::UserInfo>& users);
    void updateSpeaking(uint32_t userId, bool isSpeaking, kvp::RadioPreset preset);
    void addChatMessage(const kvp::ChatMessage& msg, uint32_t selfUserId = 0);
    void clearChatMessages();
    void retranslateUi();

protected:
    void paintEvent(QPaintEvent* event) override;
    void showEvent(QShowEvent* event) override;

private:
    static constexpr size_t kMaxOverlayChatMessages = 4;

    struct OverlayChatEntry {
        uint32_t senderId = 0;
        QString senderNick;
        QString fallbackText;
        kvp::SystemEventData systemEvent;
        bool isSystem = false;
        bool isSelf = false;
        qint64 expiresAtMs = 0;
    };

    void pruneExpiredChatMessages();
    void scheduleChatCleanupTimer();
    void rebuildContent();
    void reposition();

    OverlayCorner corner_ = OverlayCorner::TopLeft;
    int opacityPercent_ = 85;
    bool showChatMessages_ = true;
    int chatDurationSec_ = 3;
    bool selfMuted_ = false;
    bool deafened_ = false;
    bool pttActive_ = false;
    bool whisperActive_ = false;
    bool dirty_ = true;
    int lastStatusVisualState_ = -1;

    std::vector<kvp::UserInfo> users_;
    std::deque<OverlayChatEntry> chatMessages_;
    QTimer* chatCleanupTimer_ = nullptr;

    QVBoxLayout* layout_ = nullptr;
    QLabel* statusLabel_ = nullptr;
    QWidget* speakersContainer_ = nullptr;
    QVBoxLayout* speakersLayout_ = nullptr;
    QWidget* chatContainer_ = nullptr;
    QVBoxLayout* chatLayout_ = nullptr;
    QFrame* chatDivider_ = nullptr;
    QVBoxLayout* chatMessagesLayout_ = nullptr;
};

} // namespace kvp::ui

#endif // KVP_VOICE_OVERLAY_WINDOW_H
