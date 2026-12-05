#ifndef KVP_VOICE_OVERLAY_WINDOW_H
#define KVP_VOICE_OVERLAY_WINDOW_H

#include "core/VoiceCoreEngine.h"
#include "ui/AppSettings.h"
#include "ui/KvpMetaTypes.h"

#include <QWidget>

#include <cstdint>
#include <vector>

class QLabel;
class QShowEvent;
class QVBoxLayout;

namespace kvp::ui {

class VoiceOverlayWindow final : public QWidget {
    Q_OBJECT

public:
    explicit VoiceOverlayWindow(QWidget* parent = nullptr);
    ~VoiceOverlayWindow() override = default;

    void configure(OverlayCorner corner, int opacityPercent);
    void setLocalStatus(bool selfMuted, bool deafened, bool pttActive, bool whisperActive);
    void setUsers(const std::vector<kvp::UserInfo>& users);
    void updateSpeaking(uint32_t userId, bool isSpeaking, kvp::RadioPreset preset);
    void retranslateUi();

protected:
    void paintEvent(QPaintEvent* event) override;
    void showEvent(QShowEvent* event) override;

private:
    void rebuildContent();
    void reposition();

    OverlayCorner corner_ = OverlayCorner::TopLeft;
    int opacityPercent_ = 85;
    bool selfMuted_ = false;
    bool deafened_ = false;
    bool pttActive_ = false;
    bool whisperActive_ = false;
    bool dirty_ = true;
    int lastStatusVisualState_ = -1;

    std::vector<kvp::UserInfo> users_;
    QVBoxLayout* layout_ = nullptr;
    QLabel* statusLabel_ = nullptr;
    QWidget* speakersContainer_ = nullptr;
    QVBoxLayout* speakersLayout_ = nullptr;
};

} // namespace kvp::ui

#endif // KVP_VOICE_OVERLAY_WINDOW_H
