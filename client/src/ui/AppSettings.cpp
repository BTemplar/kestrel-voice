#include "ui/AppSettings.h"

#include <QApplication>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QDir>
#include <QDropEvent>
#include <QEvent>
#include <QFile>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLineEdit>
#include <QMenu>
#include <QMimeData>
#include <QSettings>
#include <QStandardPaths>
#include <QTextStream>
#include <QUuid>

#include <algorithm>
#include <array>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace kvp::ui {

namespace {

int base64UrlCharValue(QChar ch) {
    const ushort u = ch.unicode();
    if (u >= 'A' && u <= 'Z') return static_cast<int>(u - 'A');
    if (u >= 'a' && u <= 'z') return 26 + static_cast<int>(u - 'a');
    if (u >= '0' && u <= '9') return 52 + static_cast<int>(u - '0');
    if (u == '-') return 62;
    if (u == '_') return 63;
    return -1;
}

bool decodeBase64Url32(const QString& input, std::array<uint8_t, 32>& outBytes) {
    if (input.size() != 43) {
        return false;
    }

    std::array<int, 43> vals{};
    for (int i = 0; i < 43; ++i) {
        const int v = base64UrlCharValue(input.at(i));
        if (v < 0) {
            return false;
        }
        vals[static_cast<size_t>(i)] = v;
    }

    // 43 * 6 = 258 бит = 32 * 8 + 2; младшие 2 бита последнего символа должны быть 0
    if ((vals[42] & 0x03) != 0) {
        return false;
    }

    size_t outIdx = 0;
    for (size_t i = 0; i < 40; i += 4) {
        const uint32_t v0 = static_cast<uint32_t>(vals[i]);
        const uint32_t v1 = static_cast<uint32_t>(vals[i + 1]);
        const uint32_t v2 = static_cast<uint32_t>(vals[i + 2]);
        const uint32_t v3 = static_cast<uint32_t>(vals[i + 3]);
        outBytes[outIdx++] = static_cast<uint8_t>((v0 << 2) | (v1 >> 4));
        outBytes[outIdx++] = static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2));
        outBytes[outIdx++] = static_cast<uint8_t>(((v2 & 0x03) << 6) | v3);
    }

    const uint32_t v40 = static_cast<uint32_t>(vals[40]);
    const uint32_t v41 = static_cast<uint32_t>(vals[41]);
    const uint32_t v42 = static_cast<uint32_t>(vals[42]);
    outBytes[30] = static_cast<uint8_t>((v40 << 2) | (v41 >> 4));
    outBytes[31] = static_cast<uint8_t>(((v41 & 0x0F) << 4) | (v42 >> 2));
    return true;
}

class KvpLinkPasteFilter final : public QObject {
public:
    explicit KvpLinkPasteFilter(QLineEdit* edit)
        : QObject(edit)
        , edit_(edit) {}

    void pasteNormalizedClipboard() {
        if (!edit_ || !QApplication::clipboard()) {
            return;
        }
        const QString clipText = QApplication::clipboard()->text();
        const QString normalized = normalizeKvpLinkText(clipText);
        if (normalized.isEmpty()) {
            return;
        }
        edit_->insert(normalized);
        const QString wholeNormalized = normalizeKvpLinkText(edit_->text());
        if (wholeNormalized != edit_->text()) {
            edit_->setText(wholeNormalized);
        }
    }

protected:
    bool eventFilter(QObject* watched, QEvent* event) override {
        if (watched != edit_ || !edit_) {
            return QObject::eventFilter(watched, event);
        }

        if (event->type() == QEvent::KeyPress) {
            auto* ke = static_cast<QKeyEvent*>(event);
            const bool isShiftInsert = (ke->key() == Qt::Key_Insert && (ke->modifiers() & Qt::ShiftModifier));
            if (ke->matches(QKeySequence::Paste) || isShiftInsert) {
                pasteNormalizedClipboard();
                return true;
            }
        } else if (event->type() == QEvent::Drop) {
            auto* de = static_cast<QDropEvent*>(event);
            if (de->mimeData() && de->mimeData()->hasText()) {
                const QString normalized = normalizeKvpLinkText(de->mimeData()->text());
                edit_->insert(normalized);
                const QString wholeNormalized = normalizeKvpLinkText(edit_->text());
                if (wholeNormalized != edit_->text()) {
                    edit_->setText(wholeNormalized);
                }
                de->acceptProposedAction();
                return true;
            }
        } else if (event->type() == QEvent::ContextMenu) {
            auto* cme = static_cast<QContextMenuEvent*>(event);
            QMenu* menu = edit_->createStandardContextMenu();
            if (menu) {
                for (QAction* act : menu->actions()) {
                    if (act && act->shortcut() == QKeySequence::Paste) {
                        act->disconnect();
                        QObject::connect(act, &QAction::triggered, this, [this]() {
                            pasteNormalizedClipboard();
                        });
                    }
                }
                menu->exec(cme->globalPos());
                delete menu;
                return true;
            }
        }

        return QObject::eventFilter(watched, event);
    }

private:
    QLineEdit* edit_ = nullptr;
};

} // namespace

bool isAllZeroServerPublicKey(const QString& pk) {
    QString trimmed = pk.trimmed();
    while (trimmed.endsWith(QLatin1Char('='))) {
        trimmed.chop(1);
    }
    std::array<uint8_t, 32> bytes{};
    if (!decodeBase64Url32(trimmed, bytes)) {
        return false;
    }
    return std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; });
}

bool isValidServerPublicKey(const QString& pk, QString* errorMessage) {
    const QString trimmed = pk.trimmed();
    if (trimmed.isEmpty()) {
        if (errorMessage) {
            *errorMessage = trUi(
                "Поле Server PK не может быть пустым.",
                "Server PK cannot be empty.");
        }
        return false;
    }

    std::array<uint8_t, 32> bytes{};
    if (!decodeBase64Url32(trimmed, bytes)) {
        if (errorMessage) {
            *errorMessage = trUi(
                "Некорректный формат Server PK: ожидается ровно 43 символа Base64URL (A-Z, a-z, 0-9, '-', '_', без '='), кодирующих 32 байта ключа X25519.",
                "Invalid Server PK format: expected exactly 43 Base64URL characters (A-Z, a-z, 0-9, '-', '_', no '='), encoding a 32-byte X25519 key.");
        }
        return false;
    }

    const bool allZero = std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; });
    if (allZero) {
        if (errorMessage) {
            *errorMessage = trUi(
                "Нулевой ключ сервера (32 нулевых байта) недопустим. Укажите реальный Server PK или импортируйте ссылку kvp://.",
                "An all-zero server key (32 zero bytes) is invalid. Provide a real Server PK or import a kvp:// link.");
        }
        return false;
    }

    return true;
}

QString normalizeKvpLinkText(const QString& raw) {
    QString s = raw;
    s.remove(QLatin1Char('\r'));
    s.remove(QLatin1Char('\n'));
    s.remove(QLatin1Char('\t'));
    s = s.trimmed();

    const int kvpIdx = s.indexOf(QStringLiteral("kvp://"), 0, Qt::CaseInsensitive);
    if (kvpIdx >= 0) {
        s = s.mid(kvpIdx);
        s.remove(QLatin1Char(' '));
        auto isWrapper = [](QChar ch) {
            return ch == QLatin1Char('"') || ch == QLatin1Char('\'') ||
                   ch == QLatin1Char('`') || ch == QLatin1Char('<') ||
                   ch == QLatin1Char('>');
        };
        while (!s.isEmpty() && isWrapper(s.front())) {
            s.remove(0, 1);
        }
        while (!s.isEmpty() && isWrapper(s.back())) {
            s.remove(s.size() - 1, 1);
        }
    }
    return s;
}

void installKvpLinkPasteNormalizer(QLineEdit* edit) {
    if (!edit) {
        return;
    }
    auto* filter = new KvpLinkPasteFilter(edit);
    edit->installEventFilter(filter);
    QObject::connect(edit, &QLineEdit::textEdited, edit, [edit](const QString& text) {
        const QString normalized = normalizeKvpLinkText(text);
        if (normalized != text) {
            const int oldPos = edit->cursorPosition();
            edit->setText(normalized);
            edit->setCursorPosition(std::min(oldPos, static_cast<int>(normalized.size())));
        }
    });
}

QString ServerBookmark::toInviteUrl() const {
    const QString formattedHost = host.contains(QLatin1Char(':')) && !host.startsWith(QLatin1Char('['))
        ? QStringLiteral("[%1]").arg(host)
        : host;
    QString url = QStringLiteral("kvp://%1:%2?pk=%3")
        .arg(formattedHost)
        .arg(port)
        .arg(serverPubKeyBase64Url);
    if (!inviteCode.isEmpty()) {
        url += QStringLiteral("&inv=%1").arg(inviteCode);
    }
    return url;
}

AppSettingsStore::AppSettingsStore(const QString& configDir)
    : configDir_(configDir) {
    QDir().mkpath(configDir_);
}

QString AppSettingsStore::iniPath() const {
    return QDir(configDir_).filePath(QStringLiteral("kvp_ui.ini"));
}

bool AppSettingsStore::hasSavedLanguage() const {
    QSettings s(iniPath(), QSettings::IniFormat);
    s.beginGroup(QStringLiteral("ui"));
    const QString raw = s.value(QStringLiteral("language")).toString();
    s.endGroup();
    return parseUiLanguageCode(raw).has_value();
}

UiPreferences AppSettingsStore::loadPreferences() const {
    QSettings s(iniPath(), QSettings::IniFormat);
    UiPreferences p;

    s.beginGroup(QStringLiteral("ui"));
    if (const auto parsedLang = parseUiLanguageCode(s.value(QStringLiteral("language")).toString())) {
        p.language = *parsedLang;
    } else {
        p.language = detectSystemUiLanguage();
    }
    p.darkThemeEnabled = s.value(QStringLiteral("darkThemeEnabled"), true).toBool();
    p.overlayEnabled = s.value(QStringLiteral("overlayEnabled"), true).toBool();
    p.overlayCorner = static_cast<OverlayCorner>(
        std::clamp(s.value(QStringLiteral("overlayCorner"), 0).toInt(), 0, 3));
    p.overlayOpacityPercent = std::clamp(
        s.value(QStringLiteral("overlayOpacityPercent"), 85).toInt(), 30, 100);
    p.overlayShowChatMessages = s.value(QStringLiteral("overlayShowChatMessages"), true).toBool();
    p.overlayChatDurationSec = std::clamp(
        s.value(QStringLiteral("overlayChatDurationSec"), 3).toInt(), 1, 30);
    p.minimizeToTrayOnClose = s.value(QStringLiteral("minimizeToTrayOnClose"), true).toBool();
    p.autoStartWithOs = s.value(QStringLiteral("autoStartWithOs"), false).toBool();
    p.chatPanelVisible = s.value(QStringLiteral("chatPanelVisible"), true).toBool();
    p.whisperTargetRoomId = s.value(QStringLiteral("whisperTargetRoomId"), 0).toUInt();
    s.endGroup();

    s.beginGroup(QStringLiteral("hotkeys"));
    const QString pttRaw = s.value(QStringLiteral("ptt"), QStringLiteral("86:0:0:0")).toString();
    const bool pttCleared = s.value(QStringLiteral("pttCleared"), false).toBool();
    p.pttHotkey = kvp::input::HotkeyBinding::deserialize(pttRaw); // 'V'
    if (!p.pttHotkey.isValid() && !pttCleared) {
        p.pttHotkey = kvp::input::HotkeyBinding{86, false, false, false}; // 'V'
    }
    p.whisperHotkey = kvp::input::HotkeyBinding::deserialize(
        s.value(QStringLiteral("whisper"), QStringLiteral("66:0:0:0")).toString()); // 'B'
    p.muteHotkey = kvp::input::HotkeyBinding::deserialize(
        s.value(QStringLiteral("mute"), QStringLiteral("77:1:0:0")).toString()); // Ctrl+M
    p.deafenHotkey = kvp::input::HotkeyBinding::deserialize(
        s.value(QStringLiteral("deafen"), QStringLiteral("68:1:0:0")).toString()); // Ctrl+D
    p.cycleRadioHotkey = kvp::input::HotkeyBinding::deserialize(
        s.value(QStringLiteral("cycleRadio"), QStringLiteral("82:1:0:0")).toString()); // Ctrl+R
    s.endGroup();

    return p;
}

void AppSettingsStore::savePreferences(const UiPreferences& p) const {
    QSettings s(iniPath(), QSettings::IniFormat);

    s.beginGroup(QStringLiteral("ui"));
    s.setValue(QStringLiteral("language"), uiLanguageCode(p.language));
    s.setValue(QStringLiteral("darkThemeEnabled"), p.darkThemeEnabled);
    s.setValue(QStringLiteral("overlayEnabled"), p.overlayEnabled);
    s.setValue(QStringLiteral("overlayCorner"), static_cast<int>(p.overlayCorner));
    s.setValue(QStringLiteral("overlayOpacityPercent"), p.overlayOpacityPercent);
    s.setValue(QStringLiteral("overlayShowChatMessages"), p.overlayShowChatMessages);
    s.setValue(QStringLiteral("overlayChatDurationSec"), std::clamp(p.overlayChatDurationSec, 1, 30));
    s.setValue(QStringLiteral("minimizeToTrayOnClose"), p.minimizeToTrayOnClose);
    s.setValue(QStringLiteral("autoStartWithOs"), p.autoStartWithOs);
    s.setValue(QStringLiteral("chatPanelVisible"), p.chatPanelVisible);
    s.remove(QStringLiteral("enableHeaderMasking"));
    s.setValue(QStringLiteral("whisperTargetRoomId"), p.whisperTargetRoomId);
    s.endGroup();

    s.beginGroup(QStringLiteral("hotkeys"));
    s.setValue(QStringLiteral("ptt"), p.pttHotkey.serialize());
    s.setValue(QStringLiteral("pttCleared"), !p.pttHotkey.isValid());
    s.setValue(QStringLiteral("whisper"), p.whisperHotkey.serialize());
    s.setValue(QStringLiteral("mute"), p.muteHotkey.serialize());
    s.setValue(QStringLiteral("deafen"), p.deafenHotkey.serialize());
    s.setValue(QStringLiteral("cycleRadio"), p.cycleRadioHotkey.serialize());
    s.endGroup();
    s.sync();
}

kvp::AudioSettings AppSettingsStore::loadAudioSettings(const kvp::AudioSettings& defaults) const {
    QSettings s(iniPath(), QSettings::IniFormat);
    if (!s.childGroups().contains(QStringLiteral("audio"))) {
        return defaults;
    }

    kvp::AudioSettings a = defaults;
    s.beginGroup(QStringLiteral("audio"));
    a.inputDeviceId = s.value(QStringLiteral("inputDeviceId"), QString::fromStdString(defaults.inputDeviceId)).toString().toStdString();
    a.outputDeviceId = s.value(QStringLiteral("outputDeviceId"), QString::fromStdString(defaults.outputDeviceId)).toString().toStdString();
    a.inputGainDb = std::clamp(s.value(QStringLiteral("inputGainDb"), defaults.inputGainDb).toFloat(), -12.0f, 24.0f);
    a.masterVolumePercent = static_cast<uint16_t>(std::clamp(s.value(QStringLiteral("masterVolumePercent"), defaults.masterVolumePercent).toInt(), 0, 200));
    a.agcEnabled = s.value(QStringLiteral("agcEnabled"), defaults.agcEnabled).toBool();
    a.rnnoiseEnabled = s.value(QStringLiteral("rnnoiseEnabled"), defaults.rnnoiseEnabled).toBool();
    a.rnnoiseStrength = std::clamp(s.value(QStringLiteral("rnnoiseStrength"), defaults.rnnoiseStrength).toFloat(), 0.0f, 1.0f);
    a.activationMode = static_cast<kvp::ActivationMode>(std::clamp(s.value(QStringLiteral("activationMode"), static_cast<int>(defaults.activationMode)).toInt(), 0, 1));
    a.vadThresholdDb = std::clamp(s.value(QStringLiteral("vadThresholdDb"), defaults.vadThresholdDb).toFloat(), -60.0f, 0.0f);
    a.vadHoldMs = static_cast<uint16_t>(std::clamp(s.value(QStringLiteral("vadHoldMs"), defaults.vadHoldMs).toInt(), 100, 600));
    a.pttReleaseDelayMs = static_cast<uint16_t>(std::clamp(s.value(QStringLiteral("pttReleaseDelayMs"), defaults.pttReleaseDelayMs).toInt(), 0, 500));
    a.opusBitrateBps = static_cast<uint32_t>(std::clamp(s.value(QStringLiteral("opusBitrateBps"), static_cast<int>(defaults.opusBitrateBps)).toInt(), 16000, 64000));
    a.jitterTargetMs = static_cast<uint16_t>(std::clamp(s.value(QStringLiteral("jitterTargetMs"), defaults.jitterTargetMs).toInt(), 20, 120));
    a.outgoingRadioPreset = static_cast<kvp::RadioPreset>(std::clamp(s.value(QStringLiteral("outgoingRadioPreset"), static_cast<int>(defaults.outgoingRadioPreset)).toInt(), 0, 3));
    a.radioReceiveMode = static_cast<kvp::RadioReceiveMode>(std::clamp(s.value(QStringLiteral("radioReceiveMode"), static_cast<int>(defaults.radioReceiveMode)).toInt(), 0, 2));
    a.forcedReceivePreset = static_cast<kvp::RadioPreset>(std::clamp(s.value(QStringLiteral("forcedReceivePreset"), static_cast<int>(defaults.forcedReceivePreset)).toInt(), 0, 3));
    a.radioNoiseIntensity = std::clamp(s.value(QStringLiteral("radioNoiseIntensity"), defaults.radioNoiseIntensity).toFloat(), 0.0f, 1.0f);
    a.rogerBeepEnabled = s.value(QStringLiteral("rogerBeepEnabled"), defaults.rogerBeepEnabled).toBool();
    s.endGroup();
    return a;
}

void AppSettingsStore::saveAudioSettings(const kvp::AudioSettings& a) const {
    QSettings s(iniPath(), QSettings::IniFormat);
    s.beginGroup(QStringLiteral("audio"));
    s.setValue(QStringLiteral("inputDeviceId"), QString::fromStdString(a.inputDeviceId));
    s.setValue(QStringLiteral("outputDeviceId"), QString::fromStdString(a.outputDeviceId));
    s.setValue(QStringLiteral("inputGainDb"), a.inputGainDb);
    s.setValue(QStringLiteral("masterVolumePercent"), static_cast<int>(a.masterVolumePercent));
    s.setValue(QStringLiteral("agcEnabled"), a.agcEnabled);
    s.setValue(QStringLiteral("rnnoiseEnabled"), a.rnnoiseEnabled);
    s.setValue(QStringLiteral("rnnoiseStrength"), a.rnnoiseStrength);
    s.setValue(QStringLiteral("activationMode"), static_cast<int>(a.activationMode));
    s.setValue(QStringLiteral("vadThresholdDb"), a.vadThresholdDb);
    s.setValue(QStringLiteral("vadHoldMs"), static_cast<int>(a.vadHoldMs));
    s.setValue(QStringLiteral("pttReleaseDelayMs"), static_cast<int>(a.pttReleaseDelayMs));
    s.setValue(QStringLiteral("opusBitrateBps"), static_cast<int>(a.opusBitrateBps));
    s.setValue(QStringLiteral("jitterTargetMs"), static_cast<int>(a.jitterTargetMs));
    s.setValue(QStringLiteral("outgoingRadioPreset"), static_cast<int>(a.outgoingRadioPreset));
    s.setValue(QStringLiteral("radioReceiveMode"), static_cast<int>(a.radioReceiveMode));
    s.setValue(QStringLiteral("forcedReceivePreset"), static_cast<int>(a.forcedReceivePreset));
    s.setValue(QStringLiteral("radioNoiseIntensity"), a.radioNoiseIntensity);
    s.setValue(QStringLiteral("rogerBeepEnabled"), a.rogerBeepEnabled);
    s.endGroup();
    s.sync();
}

std::vector<ServerBookmark> AppSettingsStore::loadBookmarks() const {
    QSettings s(iniPath(), QSettings::IniFormat);
    std::vector<ServerBookmark> list;
    bool cleanedLegacyToxic = false;

    const int count = s.beginReadArray(QStringLiteral("bookmarks"));
    for (int i = 0; i < count; ++i) {
        s.setArrayIndex(i);
        ServerBookmark b;
        b.id = s.value(QStringLiteral("id")).toString();
        b.name = s.value(QStringLiteral("name")).toString();
        b.host = s.value(QStringLiteral("host")).toString().trimmed();
        b.port = static_cast<uint16_t>(s.value(QStringLiteral("port"), 42069).toUInt());
        b.serverPubKeyBase64Url = s.value(QStringLiteral("pk")).toString().trimmed();
        b.inviteCode = s.value(QStringLiteral("inv")).toString().trimmed();
        b.password = s.value(QStringLiteral("password")).toString();
        b.enableHeaderMasking = s.value(QStringLiteral("enableHeaderMasking"), false).toBool();

        if (isAllZeroServerPublicKey(b.serverPubKeyBase64Url) ||
            (b.id == QStringLiteral("default-local") && b.serverPubKeyBase64Url.isEmpty())) {
            cleanedLegacyToxic = true;
            continue;
        }

        if (!b.host.isEmpty()) {
            if (b.id.isEmpty()) {
                b.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
            }
            list.push_back(b);
        }
    }
    s.endArray();

    if (cleanedLegacyToxic) {
        saveBookmarks(list);
    }

    return list;
}

void AppSettingsStore::saveBookmarks(const std::vector<ServerBookmark>& bookmarks) const {
    QSettings s(iniPath(), QSettings::IniFormat);
    s.remove(QStringLiteral("bookmarks"));
    s.beginWriteArray(QStringLiteral("bookmarks"), static_cast<int>(bookmarks.size()));
    for (int i = 0; i < static_cast<int>(bookmarks.size()); ++i) {
        s.setArrayIndex(i);
        const auto& b = bookmarks[static_cast<size_t>(i)];
        s.setValue(QStringLiteral("id"), b.id);
        s.setValue(QStringLiteral("name"), b.name);
        s.setValue(QStringLiteral("host"), b.host);
        s.setValue(QStringLiteral("port"), static_cast<uint>(b.port));
        s.setValue(QStringLiteral("pk"), b.serverPubKeyBase64Url);
        s.setValue(QStringLiteral("inv"), b.inviteCode);
        s.setValue(QStringLiteral("password"), b.password);
        s.setValue(QStringLiteral("enableHeaderMasking"), b.enableHeaderMasking);
    }
    s.endArray();
    s.sync();
}

void AppSettingsStore::applyOsAutoStart(bool enabled) {
#ifdef _WIN32
    HKEY hKey = nullptr;
    const wchar_t* subKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subKey, 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
        if (enabled) {
            const std::wstring exePath = L"\"" + QDir::toNativeSeparators(QCoreApplication::applicationFilePath()).toStdWString() + L"\"";
            RegSetValueExW(hKey, L"KestrelVoiceClient", 0, REG_SZ,
                           reinterpret_cast<const BYTE*>(exePath.c_str()),
                           static_cast<DWORD>((exePath.size() + 1) * sizeof(wchar_t)));
        } else {
            RegDeleteValueW(hKey, L"KestrelVoiceClient");
        }
        RegCloseKey(hKey);
    }
#elif defined(__linux__)
    const QString autostartDir = QStandardPaths::writableLocation(QStandardPaths::ConfigLocation) + QStringLiteral("/autostart");
    const QString desktopPath = QDir(autostartDir).filePath(QStringLiteral("kestrel-voice.desktop"));
    if (enabled) {
        QDir().mkpath(autostartDir);
        QFile f(desktopPath);
        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
            QTextStream out(&f);
            out << "[Desktop Entry]\n"
                << "Type=Application\n"
                << "Name=Kestrel Voice\n"
                << "Exec=\"" << QCoreApplication::applicationFilePath() << "\"\n"
                << "X-GNOME-Autostart-enabled=true\n";
        }
    } else {
        QFile::remove(desktopPath);
    }
#else
    (void)enabled;
#endif
}

} // namespace kvp::ui
