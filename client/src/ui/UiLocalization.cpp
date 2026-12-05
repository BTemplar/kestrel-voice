#include "ui/UiLocalization.h"

#include <QLocale>
#include <QStringList>

#include <atomic>

namespace kvp::ui {
namespace {

std::atomic<int> gCurrentLanguage{static_cast<int>(UiLanguage::Ru)};

} // namespace

UiLanguage detectSystemUiLanguage() {
    const QLocale sys = QLocale::system();
    if (sys.language() == QLocale::Russian) {
        return UiLanguage::Ru;
    }
    const QStringList uiLangs = sys.uiLanguages();
    if (!uiLangs.isEmpty()) {
        const QString primary = uiLangs.first().trimmed().toLower();
        if (primary == QStringLiteral("ru") ||
            primary.startsWith(QStringLiteral("ru-")) ||
            primary.startsWith(QStringLiteral("ru_"))) {
            return UiLanguage::Ru;
        }
    }
    return UiLanguage::En;
}

QString uiLanguageCode(UiLanguage lang) {
    return (lang == UiLanguage::Ru) ? QStringLiteral("ru") : QStringLiteral("en");
}

std::optional<UiLanguage> parseUiLanguageCode(const QString& code) {
    const QString norm = code.trimmed().toLower();
    if (norm.isEmpty()) {
        return std::nullopt;
    }
    if (norm == QStringLiteral("ru") ||
        norm.startsWith(QStringLiteral("ru-")) ||
        norm.startsWith(QStringLiteral("ru_")) ||
        norm == QStringLiteral("russian")) {
        return UiLanguage::Ru;
    }
    if (norm == QStringLiteral("en") ||
        norm.startsWith(QStringLiteral("en-")) ||
        norm.startsWith(QStringLiteral("en_")) ||
        norm == QStringLiteral("english")) {
        return UiLanguage::En;
    }
    return std::nullopt;
}

UiLanguage currentUiLanguage() {
    const int val = gCurrentLanguage.load(std::memory_order_acquire);
    return (val == static_cast<int>(UiLanguage::En)) ? UiLanguage::En : UiLanguage::Ru;
}

void setCurrentUiLanguage(UiLanguage lang) {
    gCurrentLanguage.store(static_cast<int>(lang), std::memory_order_release);
}

} // namespace kvp::ui
