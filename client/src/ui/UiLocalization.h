#ifndef KVP_UI_LOCALIZATION_H
#define KVP_UI_LOCALIZATION_H

#include <QMetaType>
#include <QString>

#include <optional>

namespace kvp::ui {

enum class UiLanguage : int {
    Ru = 0,
    En = 1
};

UiLanguage detectSystemUiLanguage();
QString uiLanguageCode(UiLanguage lang);
std::optional<UiLanguage> parseUiLanguageCode(const QString& code);

UiLanguage currentUiLanguage();
void setCurrentUiLanguage(UiLanguage lang);

inline bool isRussianUi() {
    return currentUiLanguage() == UiLanguage::Ru;
}

inline QString trUi(const char* ruUtf8, const char* enUtf8) {
    return isRussianUi() ? QString::fromUtf8(ruUtf8) : QString::fromUtf8(enUtf8);
}

inline QString trUi(const QString& ru, const QString& en) {
    return isRussianUi() ? ru : en;
}

} // namespace kvp::ui

Q_DECLARE_METATYPE(kvp::ui::UiLanguage)

#endif // KVP_UI_LOCALIZATION_H
