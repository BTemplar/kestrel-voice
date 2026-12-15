#ifndef KVP_APP_SETTINGS_H
#define KVP_APP_SETTINGS_H

#include "core/VoiceCoreEngine.h"
#include "input/GlobalHotkey.h"
#include "ui/UiLocalization.h"

#include <QMetaType>
#include <QString>

#include <cstdint>
#include <vector>

class QLineEdit;

namespace kvp::ui {

enum class OverlayCorner : int {
    TopLeft = 0,
    TopRight = 1,
    BottomLeft = 2,
    BottomRight = 3
};

struct ServerBookmark {
    QString id;
    QString name;
    QString host;
    uint16_t port = 42069;
    QString serverPubKeyBase64Url;
    QString inviteCode;
    QString password;
    bool enableHeaderMasking = false;

    QString toInviteUrl() const;
};

struct UiPreferences {
    UiLanguage language = detectSystemUiLanguage();
    bool darkThemeEnabled = true;
    bool overlayEnabled = true;
    OverlayCorner overlayCorner = OverlayCorner::TopLeft;
    int overlayOpacityPercent = 85;
    bool overlayShowChatMessages = true;
    int overlayChatDurationSec = 3;
    bool minimizeToTrayOnClose = true;
    bool autoStartWithOs = false;
    bool chatPanelVisible = true;
    uint32_t whisperTargetRoomId = 0;

    kvp::input::HotkeyBinding pttHotkey{86, false, false, false};       // 'V'
    kvp::input::HotkeyBinding whisperHotkey{66, false, false, false};   // 'B'
    kvp::input::HotkeyBinding muteHotkey{77, true, false, false};       // Ctrl+M
    kvp::input::HotkeyBinding deafenHotkey{68, true, false, false};     // Ctrl+D
    kvp::input::HotkeyBinding cycleRadioHotkey{82, true, false, false}; // Ctrl+R
};

// Проверяет, является ли ключ нулевым (32 байта 0x00 в Base64URL)
bool isAllZeroServerPublicKey(const QString& pk);

// Валидирует публичный ключ сервера: строго 43 символа Base64URL (без '='), 32 байта, не все нули
bool isValidServerPublicKey(const QString& pk, QString* errorMessage = nullptr);

// Очищает вставленную/введённую ссылку kvp:// от переносов строк, пробелов и обёрточных символов
QString normalizeKvpLinkText(const QString& raw);

// Устанавливает нормализацию вставки и ввода для поля ссылки kvp://
void installKvpLinkPasteNormalizer(QLineEdit* edit);

class AppSettingsStore {
public:
    explicit AppSettingsStore(const QString& configDir);

    bool hasSavedLanguage() const;
    UiPreferences loadPreferences() const;
    void savePreferences(const UiPreferences& prefs) const;

    kvp::AudioSettings loadAudioSettings(const kvp::AudioSettings& defaults) const;
    void saveAudioSettings(const kvp::AudioSettings& settings) const;

    std::vector<ServerBookmark> loadBookmarks() const;
    void saveBookmarks(const std::vector<ServerBookmark>& bookmarks) const;

    static void applyOsAutoStart(bool enabled);

private:
    QString iniPath() const;
    QString configDir_;
};

} // namespace kvp::ui

Q_DECLARE_METATYPE(kvp::ui::ServerBookmark)
Q_DECLARE_METATYPE(kvp::ui::UiPreferences)
Q_DECLARE_METATYPE(std::vector<kvp::ui::ServerBookmark>)

#endif // KVP_APP_SETTINGS_H
