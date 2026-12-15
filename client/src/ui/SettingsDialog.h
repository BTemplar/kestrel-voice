#ifndef KVP_SETTINGS_DIALOG_H
#define KVP_SETTINGS_DIALOG_H

#include "core/VoiceCoreEngine.h"
#include "input/GlobalHotkey.h"
#include "ui/AppSettings.h"
#include "ui/KvpMetaTypes.h"

#include <QDialog>
#include <QPushButton>
#include <QWidget>

#include <functional>
#include <vector>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QSlider;
class QSpinBox;
class QTabWidget;

namespace kvp::ui {

class VadMeterWidget final : public QWidget {
    Q_OBJECT

public:
    explicit VadMeterWidget(QWidget* parent = nullptr);

    void setLevel(float rmsDb, bool triggered);
    void setThresholdDb(float thresholdDb);
    void setMuted(bool muted);
    void setCompactMode(bool compact);

    QSize sizeHint() const override { return compact_ ? QSize(130, 20) : QSize(260, 22); }

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    float rmsDb_ = -60.0f;
    float thresholdDb_ = -42.0f;
    bool triggered_ = false;
    bool muted_ = false;
    bool compact_ = false;
};

class HotkeyCaptureButton final : public QPushButton {
    Q_OBJECT

public:
    explicit HotkeyCaptureButton(QWidget* parent = nullptr);

    void setBinding(const kvp::input::HotkeyBinding& binding);
    kvp::input::HotkeyBinding binding() const { return binding_; }
    void retranslateUi();

signals:
    void bindingChanged(kvp::input::HotkeyBinding binding);

protected:
    void mousePressEvent(QMouseEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void keyReleaseEvent(QKeyEvent* event) override;
    void focusOutEvent(QFocusEvent* event) override;

private:
    void updateLabel();

    kvp::input::HotkeyBinding binding_;
    bool capturing_ = false;
    int pendingModKey_ = 0;
    uint32_t pendingModNativeVk_ = 0;
};

class SettingsDialog final : public QDialog {
    Q_OBJECT

public:
    SettingsDialog(kvp::IVoiceCoreEngine* engine,
                   const UiPreferences& prefs,
                   const std::vector<ServerBookmark>& bookmarks,
                   const std::vector<kvp::RoomInfo>& currentRooms,
                   QWidget* parent = nullptr);
    ~SettingsDialog() override;

    UiPreferences preferences() const { return prefs_; }
    kvp::AudioSettings audioSettings() const { return audio_; }
    std::vector<ServerBookmark> bookmarks() const { return bookmarks_; }
    void retranslateUi();

public slots:
    void onInputLevelMeter(float rmsDb, bool vadTriggered);
    void refreshAudioDevices();
    void onAudioDeviceError();
    void done(int result) override;

signals:
    void settingsApplied(kvp::AudioSettings audio,
                         kvp::ui::UiPreferences prefs,
                         std::vector<kvp::ui::ServerBookmark> bookmarks);
    void audioPreviewChanged(kvp::AudioSettings audio);
    void connectBookmarkRequested(kvp::ui::ServerBookmark bookmark);
    void identityChanged();

protected:
    void closeEvent(QCloseEvent* event) override;

private slots:
    void onApplyClicked();
    void onOkClicked();
    void onCancelClicked();

private:
    QWidget* createAudioRadioTab();
    QWidget* createHotkeysTab();
    QWidget* createProfileServersTab();
    QWidget* createAppearanceNetworkTab();

    bool showBookmarkEditorDialog(ServerBookmark& bm, bool isNew);
    void addRetranslator(std::function<void()> fn);
    QLabel* makeTranslatableLabel(const char* ru, const char* en, QWidget* parent);

    void loadFromState();
    void gatherToState();
    void gatherAudioToState();
    void applyAudioPreview();
    void stopLoopbackIfActive();
    void updateLoopbackButtonText();
    void refreshBookmarksList();
    void refreshIdentityInfo();

    kvp::IVoiceCoreEngine* engine_ = nullptr;
    kvp::AudioSettings audio_;
    kvp::AudioSettings appliedAudio_;
    UiPreferences prefs_;
    std::vector<ServerBookmark> bookmarks_;
    std::vector<kvp::RoomInfo> rooms_;
    bool loadingState_ = false;
    std::vector<std::function<void()>> retranslators_;

    QTabWidget* tabs_ = nullptr;
    QPushButton* applyBtn_ = nullptr;
    QPushButton* cancelBtn_ = nullptr;
    QPushButton* okBtn_ = nullptr;

    // Tab 1: Audio & Radio
    QComboBox* inputDeviceCombo_ = nullptr;
    QComboBox* outputDeviceCombo_ = nullptr;
    QSlider* inputGainSlider_ = nullptr;
    QLabel* inputGainLabel_ = nullptr;
    QSlider* masterVolSlider_ = nullptr;
    QLabel* masterVolLabel_ = nullptr;
    QComboBox* activationModeCombo_ = nullptr;
    VadMeterWidget* vadMeter_ = nullptr;
    QSlider* vadThresholdSlider_ = nullptr;
    QLabel* vadThresholdLabel_ = nullptr;
    QSpinBox* vadHoldSpin_ = nullptr;
    QSpinBox* pttDelaySpin_ = nullptr;
    QCheckBox* rnnoiseCheck_ = nullptr;
    QSlider* rnnoiseStrengthSlider_ = nullptr;
    QLabel* rnnoiseStrengthLabel_ = nullptr;
    QCheckBox* agcCheck_ = nullptr;
    QPushButton* loopbackBtn_ = nullptr;
    QCheckBox* loopbackRadioCheck_ = nullptr;
    QComboBox* outgoingPresetCombo_ = nullptr;
    QComboBox* receiveModeCombo_ = nullptr;
    QComboBox* forcedPresetCombo_ = nullptr;
    QSlider* radioNoiseSlider_ = nullptr;
    QLabel* radioNoiseLabel_ = nullptr;
    QCheckBox* rogerBeepCheck_ = nullptr;

    // Tab 2: Hotkeys
    HotkeyCaptureButton* pttHotkeyBtn_ = nullptr;
    HotkeyCaptureButton* whisperHotkeyBtn_ = nullptr;
    QComboBox* whisperRoomCombo_ = nullptr;
    HotkeyCaptureButton* muteHotkeyBtn_ = nullptr;
    HotkeyCaptureButton* deafenHotkeyBtn_ = nullptr;
    HotkeyCaptureButton* cycleRadioHotkeyBtn_ = nullptr;

    // Tab 3: Profile & Servers
    QLineEdit* nicknameEdit_ = nullptr;
    QLabel* fingerprintLabel_ = nullptr;
    QLineEdit* kvpLinkEdit_ = nullptr;
    QListWidget* bookmarksList_ = nullptr;

    // Tab 4: Appearance & Network
    QComboBox* languageCombo_ = nullptr;
    QCheckBox* darkThemeCheck_ = nullptr;
    QCheckBox* overlayEnabledCheck_ = nullptr;
    QComboBox* overlayCornerCombo_ = nullptr;
    QSlider* overlayOpacitySlider_ = nullptr;
    QLabel* overlayOpacityLabel_ = nullptr;
    QCheckBox* overlayShowChatCheck_ = nullptr;
    QSpinBox* overlayChatDurationSpin_ = nullptr;
    QCheckBox* minimizeTrayCheck_ = nullptr;
    QCheckBox* autoStartCheck_ = nullptr;
    QSlider* opusBitrateSlider_ = nullptr;
    QLabel* opusBitrateLabel_ = nullptr;
    QSlider* jitterTargetSlider_ = nullptr;
    QLabel* jitterTargetLabel_ = nullptr;
};

} // namespace kvp::ui

#endif // KVP_SETTINGS_DIALOG_H
