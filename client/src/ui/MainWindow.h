#ifndef KVP_MAIN_WINDOW_H
#define KVP_MAIN_WINDOW_H

#include "core/VoiceCoreEngine.h"
#include "input/GlobalHotkey.h"
#include "ui/AppSettings.h"
#include "ui/KvpMetaTypes.h"

#include <QMainWindow>
#include <QSystemTrayIcon>

#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <vector>

class QAction;
class QCloseEvent;
class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QMenu;
class QPushButton;
class QShowEvent;
class QSplitter;
class QTextBrowser;

namespace kvp::ui {

class QtCoreBridge;
class RoomTreeWidget;
class SettingsDialog;
class VadMeterWidget;
class VoiceOverlayWindow;

class MainWindow final : public QMainWindow {
    Q_OBJECT

public:
    MainWindow(std::unique_ptr<kvp::IVoiceCoreEngine> engine,
               const QString& configDir,
               QWidget* parent = nullptr);
    ~MainWindow() override;

    void applyTheme(bool darkEnabled);
    void retranslateUi();

protected:
    void closeEvent(QCloseEvent* event) override;
    void showEvent(QShowEvent* event) override;

private slots:
    void onConnectDisconnectClicked();
    void onMuteToggled(bool checked);
    void onDeafenToggled(bool checked);
    void onOutgoingRadioChanged(int index);
    void onOverlayToggled(bool checked);
    void onChatPanelToggled(bool checked);
    void onClearChatClicked();
    void onSendChatClicked();
    void onChatInputTextChanged(const QString& text);
    void onOpenSettingsClicked();
    void onOpenAboutClicked();

    void onConnectionStateChanged(kvp::ConnectionState state);
    void onErrorOccurred(kvp::ErrorCode code, QString details);
    void onServerWelcome(quint32 selfUserId, quint64 selfPermissions);
    void onRoomListUpdated(std::vector<kvp::RoomInfo> rooms);
    void onUserListUpdated(std::vector<kvp::UserInfo> users);
    void onUserJoined(kvp::UserInfo user);
    void onUserLeft(quint32 userId);
    void onUserUpdated(kvp::UserInfo user);
    void onUserSpeakingChanged(quint32 userId, bool isSpeaking, kvp::RadioPreset preset);
    void onChatMessageReceived(kvp::ChatMessage msg);
    void onInputLevelMeter(float rmsDb, bool vadTriggered);
    void onTelemetryUpdated(kvp::NetworkTelemetry telemetry);
    void onInviteCreated(QString fullInviteUrl);
    void onAudioDevicesChanged();

    void onHotkeyHoldChanged(kvp::input::HotkeyAction action, bool active);
    void onHotkeyTriggered(kvp::input::HotkeyAction action);
    void onTrayActivated(QSystemTrayIcon::ActivationReason reason);
    void onQuitRequested();

private:
    static constexpr size_t kMaxChatHistory = 500;

    enum class StatusBarState {
        StartupPrompt,
        Ready,
        Connected,
        Disconnected
    };

    struct ChatEntry {
        enum class Kind : uint8_t {
            UserMessage = 0,
            SystemEvent = 1,
            LocalNotice = 2,
            DividerRoomJoined = 3,
            DividerRoomSwitched = 4,
            DividerDisconnected = 5,
            DividerReconnecting = 6,
            DividerRoaming = 7
        };

        Kind kind = Kind::UserMessage;
        uint32_t senderId = 0;
        QString senderNick;
        QString text;
        QString auxText;
        kvp::SystemEventData systemEvent;
        uint64_t timestampMs = 0;
        bool isSelf = false;
    };

    void setupUi();
    void setupTray();
    void connectSignals();
    void performShutdownCleanup();
    void refreshBookmarksCombo();
    void refreshSelfProfileLabels();
    void updateStatusBarMessage();
    void updateStatusBadge(kvp::ConnectionState state);
    void updateAntiLossBadge(kvp::AntiLossLevel level);
    void applyTelemetryToUi(const kvp::NetworkTelemetry& t);
    void updateLocalTxBadge();
    void syncUiFromAudioSettings(const kvp::AudioSettings& audio);
    void updateTrayState();
    void syncHotkeysFromPrefs();
    void connectToBookmark(const ServerBookmark& bm);

    QString resolveRoomName(uint32_t roomId) const;
    void handleSelfRoomTransition(uint32_t newRoomId);
    void updateChatPanelHeader();
    void updateChatInputAvailability();
    void updateChatByteCounter();
    void appendChatEntry(const ChatEntry& entry, bool forceScrollToBottom = false);
    void insertChatEntryIntoDocument(const ChatEntry& entry, bool isFirstBlock);
    void rebuildChatView();

    std::unique_ptr<kvp::IVoiceCoreEngine> engine_;
    QString configDir_;
    AppSettingsStore settingsStore_;
    UiPreferences prefs_;
    std::vector<ServerBookmark> bookmarks_;

    QtCoreBridge* bridge_ = nullptr;
    kvp::input::GlobalHotkeyManager* hotkeys_ = nullptr;
    VoiceOverlayWindow* overlay_ = nullptr;
    SettingsDialog* activeSettingsDlg_ = nullptr;

    // Top bar
    QComboBox* serverCombo_ = nullptr;
    QLineEdit* kvpLinkInput_ = nullptr;
    QPushButton* connectBtn_ = nullptr;
    QLabel* statusBadge_ = nullptr;

    // Center (Rooms + Chat)
    QSplitter* centerSplitter_ = nullptr;
    RoomTreeWidget* roomTree_ = nullptr;
    QFrame* chatPanel_ = nullptr;
    QLabel* chatTitleLabel_ = nullptr;
    QPushButton* chatClearBtn_ = nullptr;
    QPushButton* chatHideBtn_ = nullptr;
    QTextBrowser* chatView_ = nullptr;
    QLabel* chatByteLabel_ = nullptr;
    QLineEdit* chatInput_ = nullptr;
    QPushButton* chatSendBtn_ = nullptr;

    // Bottom dock
    QLabel* nickLabel_ = nullptr;
    QLabel* fingerprintLabel_ = nullptr;
    VadMeterWidget* micMeter_ = nullptr;
    QLabel* txModeBadge_ = nullptr;
    QPushButton* muteBtn_ = nullptr;
    QPushButton* deafenBtn_ = nullptr;
    QComboBox* radioPresetCombo_ = nullptr;
    QLabel* rttLabel_ = nullptr;
    QLabel* lossLabel_ = nullptr;
    QLabel* antiLossBadge_ = nullptr;
    QLabel* bitrateLabel_ = nullptr;
    QPushButton* chatToggleBtn_ = nullptr;
    QPushButton* overlayBtn_ = nullptr;
    QPushButton* settingsBtn_ = nullptr;
    QPushButton* aboutBtn_ = nullptr;

    // Tray
    QSystemTrayIcon* trayIcon_ = nullptr;
    QMenu* trayMenu_ = nullptr;
    QAction* trayShowHideAct_ = nullptr;
    QAction* trayMuteAct_ = nullptr;
    QAction* trayDeafenAct_ = nullptr;
    QAction* trayDisconnectAct_ = nullptr;
    QAction* trayAboutAct_ = nullptr;
    QAction* trayQuitAct_ = nullptr;

    // State
    kvp::ConnectionState connState_ = kvp::ConnectionState::Disconnected;
    kvp::ActivationMode activationMode_ = kvp::ActivationMode::VoiceActivity;
    StatusBarState lastStatusBarState_ = StatusBarState::StartupPrompt;
    uint32_t selfUserId_ = 0;
    uint32_t currentRoomId_ = 0;
    QString currentRoomName_;
    bool wasConnectedInSession_ = false;
    bool selfMuted_ = false;
    bool deafened_ = false;
    bool pttHold_ = false;
    bool whisperHold_ = false;
    bool selfSpeaking_ = false;
    bool vadTriggered_ = false;
    bool chatAutoScrollPending_ = false;
    int lastTxBadgeVisualState_ = -1;
    std::deque<ChatEntry> chatHistory_;
    std::optional<kvp::AntiLossLevel> lastAntiLossLevel_;
    std::optional<kvp::NetworkTelemetry> pendingTelemetry_;
    std::optional<kvp::NetworkTelemetry> lastTelemetry_;
    QString lastConnectTarget_;
    QString lastConnectSource_;
    bool lastConnectHeaderMasking_ = false;
    bool hasLastConnectAttempt_ = false;
    bool explicitQuit_ = false;
    bool trayMinimizedNotified_ = false;
    bool shutdownDone_ = false;
};

} // namespace kvp::ui

#endif // KVP_MAIN_WINDOW_H
