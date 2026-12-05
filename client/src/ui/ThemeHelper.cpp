#include "ui/ThemeHelper.h"
#include "ui/UiLocalization.h"

#include <QAbstractButton>
#include <QApplication>
#include <QDialogButtonBox>
#include <QEvent>
#include <QFile>
#include <QMessageBox>
#include <QObject>
#include <QProxyStyle>
#include <QPushButton>
#include <QSize>
#include <QStyle>
#include <QWidget>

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

#ifdef _WIN32
using DwmSetWindowAttributeFn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);

constexpr DWORD kDwmwaUseImmersiveDarkModeBefore20H1 = 19;
constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
constexpr DWORD kDwmwaCaptionColor = 35;
constexpr DWORD kDwmwaTextColor = 36;
constexpr COLORREF kDwmColorDefault = 0xFFFFFFFFu;

DwmSetWindowAttributeFn resolveDwmSetWindowAttribute() {
    static DwmSetWindowAttributeFn fn = []() -> DwmSetWindowAttributeFn {
        HMODULE mod = ::LoadLibraryW(L"dwmapi.dll");
        if (!mod) {
            return nullptr;
        }
        return reinterpret_cast<DwmSetWindowAttributeFn>(
            ::GetProcAddress(mod, "DwmSetWindowAttribute"));
    }();
    return fn;
}

bool shouldStyleWindowFrame(const QWidget* w) {
    if (!w || !w->isWindow()) {
        return false;
    }
    const Qt::WindowFlags flags = w->windowFlags();
    if (flags.testFlag(Qt::FramelessWindowHint) ||
        flags.testFlag(Qt::Popup) ||
        flags.testFlag(Qt::ToolTip)) {
        return false;
    }
    if (w->testAttribute(Qt::WA_TranslucentBackground)) {
        return false;
    }
    return true;
}

void applyDwmAttributes(HWND hwnd, bool darkEnabled) {
    if (!hwnd) {
        return;
    }
    const auto dwmSet = resolveDwmSetWindowAttribute();
    if (!dwmSet) {
        return;
    }

    const BOOL darkValue = darkEnabled ? TRUE : FALSE;
    HRESULT hr = dwmSet(hwnd, kDwmwaUseImmersiveDarkMode, &darkValue, sizeof(darkValue));
    if (FAILED(hr)) {
        dwmSet(hwnd, kDwmwaUseImmersiveDarkModeBefore20H1, &darkValue, sizeof(darkValue));
    }

    // Цвета шапки из dark.qss (#0F1115 фон, #E6EAF2 текст)
    const COLORREF captionColor = darkEnabled ? RGB(0x0F, 0x11, 0x15) : kDwmColorDefault;
    const COLORREF textColor = darkEnabled ? RGB(0xE6, 0xEA, 0xF2) : kDwmColorDefault;
    dwmSet(hwnd, kDwmwaCaptionColor, &captionColor, sizeof(captionColor));
    dwmSet(hwnd, kDwmwaTextColor, &textColor, sizeof(textColor));
}
#endif

class AppThemeEventFilter final : public QObject {
public:
    explicit AppThemeEventFilter(QObject* parent = nullptr)
        : QObject(parent) {}

    void setDarkEnabled(bool enabled) {
        darkEnabled_ = enabled;
    }

    bool darkEnabled() const {
        return darkEnabled_;
    }

protected:
    bool eventFilter(QObject* watched, QEvent* event) override {
        if (!watched || !event) {
            return QObject::eventFilter(watched, event);
        }

        const QEvent::Type type = event->type();
        if (type == QEvent::Show) {
            if (auto* box = qobject_cast<QDialogButtonBox*>(watched)) {
                localizeButtonBox(box);
            } else if (auto* msg = qobject_cast<QMessageBox*>(watched)) {
                localizeMessageBox(*msg);
            }
        }

#ifdef _WIN32
        if ((type == QEvent::Show || type == QEvent::WinIdChange) && watched->isWidgetType()) {
            auto* w = static_cast<QWidget*>(watched);
            if (shouldStyleWindowFrame(w)) {
                WId wid = w->internalWinId();
                if (!wid && type == QEvent::Show) {
                    wid = w->winId();
                }
                if (wid) {
                    applyDwmAttributes(reinterpret_cast<HWND>(wid), darkEnabled_);
                }
            }
        }
#endif
        return QObject::eventFilter(watched, event);
    }

private:
    bool darkEnabled_ = true;
};

AppThemeEventFilter*& globalThemeFilterPtr() {
    static AppThemeEventFilter* ptr = nullptr;
    return ptr;
}

} // namespace

QIcon buildAppIcon() {
    QIcon icon;
    icon.addFile(QStringLiteral(":/kvp/kvp_logo_16.png"), QSize(16, 16));
    icon.addFile(QStringLiteral(":/kvp/kvp_logo_32.png"), QSize(32, 32));
    icon.addFile(QStringLiteral(":/kvp/kvp_logo_48.png"), QSize(48, 48));
    icon.addFile(QStringLiteral(":/kvp/kvp_logo_64.png"), QSize(64, 64));
    icon.addFile(QStringLiteral(":/kvp/kvp_app.png"), QSize(256, 256));
    return icon;
}

QPalette buildDarkPalette() {
    QPalette pal;
    const QColor bgWindow(0x0F, 0x11, 0x15);
    const QColor bgBase(0x17, 0x1A, 0x21);
    const QColor bgAlt(0x22, 0x27, 0x33);
    const QColor border(0x2D, 0x33, 0x43);
    const QColor textPrimary(0xE6, 0xEA, 0xF2);
    const QColor textSecondary(0x8B, 0x95, 0xA7);
    const QColor textDisabled(0x5C, 0x65, 0x78);
    const QColor bgDisabled(0x15, 0x18, 0x20);
    const QColor accent(0x3B, 0x82, 0xF6);

    pal.setColor(QPalette::Window, bgWindow);
    pal.setColor(QPalette::WindowText, textPrimary);
    pal.setColor(QPalette::Base, bgBase);
    pal.setColor(QPalette::AlternateBase, bgAlt);
    pal.setColor(QPalette::ToolTipBase, bgBase);
    pal.setColor(QPalette::ToolTipText, textPrimary);
    pal.setColor(QPalette::Text, textPrimary);
    pal.setColor(QPalette::Button, bgAlt);
    pal.setColor(QPalette::ButtonText, textPrimary);
    pal.setColor(QPalette::BrightText, Qt::white);
    pal.setColor(QPalette::Link, accent);
    pal.setColor(QPalette::Highlight, accent);
    pal.setColor(QPalette::HighlightedText, Qt::white);
    pal.setColor(QPalette::PlaceholderText, textSecondary);
    pal.setColor(QPalette::Light, border);
    pal.setColor(QPalette::Midlight, bgAlt);
    pal.setColor(QPalette::Mid, bgBase);
    pal.setColor(QPalette::Dark, bgWindow);
    pal.setColor(QPalette::Shadow, QColor(0x08, 0x0A, 0x0D));

    pal.setColor(QPalette::Disabled, QPalette::Window, bgWindow);
    pal.setColor(QPalette::Disabled, QPalette::WindowText, textDisabled);
    pal.setColor(QPalette::Disabled, QPalette::Base, bgDisabled);
    pal.setColor(QPalette::Disabled, QPalette::AlternateBase, bgDisabled);
    pal.setColor(QPalette::Disabled, QPalette::Text, textDisabled);
    pal.setColor(QPalette::Disabled, QPalette::Button, bgDisabled);
    pal.setColor(QPalette::Disabled, QPalette::ButtonText, textDisabled);
    pal.setColor(QPalette::Disabled, QPalette::Highlight, QColor(0x1E, 0x3A, 0x5F));
    pal.setColor(QPalette::Disabled, QPalette::HighlightedText, textSecondary);
    return pal;
}

void installWinDarkTitleBarFilter(QApplication& app) {
    AppThemeEventFilter*& filter = globalThemeFilterPtr();
    if (!filter) {
        filter = new AppThemeEventFilter(&app);
        app.installEventFilter(filter);
    }
}

void applyDarkTitleBarToWidget(QWidget* widget, bool darkEnabled) {
#ifdef _WIN32
    if (shouldStyleWindowFrame(widget)) {
        const WId wid = widget->internalWinId();
        if (wid) {
            applyDwmAttributes(reinterpret_cast<HWND>(wid), darkEnabled);
        }
    }
#else
    (void)widget;
    (void)darkEnabled;
#endif
}

void applyAppTheme(QApplication& app, bool darkEnabled) {
    QStyle* curStyle = QApplication::style();
    auto* proxy = qobject_cast<QProxyStyle*>(curStyle);
    const bool alreadyFusion =
        (curStyle && curStyle->objectName().compare(QStringLiteral("Fusion"), Qt::CaseInsensitive) == 0) ||
        (proxy && proxy->baseStyle() &&
         proxy->baseStyle()->objectName().compare(QStringLiteral("Fusion"), Qt::CaseInsensitive) == 0);
    if (!alreadyFusion) {
        QApplication::setStyle(QStringLiteral("Fusion"));
    }

    if (AppThemeEventFilter* filter = globalThemeFilterPtr()) {
        filter->setDarkEnabled(darkEnabled);
    }

    if (darkEnabled) {
        app.setPalette(buildDarkPalette());
        QFile f(QStringLiteral(":/kvp/dark.qss"));
        if (f.open(QIODevice::ReadOnly | QIODevice::Text)) {
            app.setStyleSheet(QString::fromUtf8(f.readAll()));
        }
    } else {
        app.setPalette(app.style() ? app.style()->standardPalette() : QPalette());
        app.setStyleSheet(QString());
    }

    const auto topWidgets = QApplication::topLevelWidgets();
    for (QWidget* w : topWidgets) {
        applyDarkTitleBarToWidget(w, darkEnabled);
    }
}

void localizeButtonBox(QDialogButtonBox* box) {
    if (!box) {
        return;
    }
    if (QPushButton* okBtn = box->button(QDialogButtonBox::Ok)) {
        okBtn->setText(trUi("ОК", "OK"));
        if (okBtn->objectName().isEmpty()) {
            okBtn->setObjectName(QStringLiteral("primaryButton"));
        }
    }
    if (QPushButton* cancelBtn = box->button(QDialogButtonBox::Cancel)) {
        cancelBtn->setText(trUi("Отмена", "Cancel"));
    }
    if (QPushButton* yesBtn = box->button(QDialogButtonBox::Yes)) {
        yesBtn->setText(trUi("Да", "Yes"));
    }
    if (QPushButton* noBtn = box->button(QDialogButtonBox::No)) {
        noBtn->setText(trUi("Нет", "No"));
    }
    if (QPushButton* closeBtn = box->button(QDialogButtonBox::Close)) {
        closeBtn->setText(trUi("Закрыть", "Close"));
    }
    if (QPushButton* applyBtn = box->button(QDialogButtonBox::Apply)) {
        applyBtn->setText(trUi("Применить", "Apply"));
    }
}

void localizeMessageBox(QMessageBox& box) {
    if (QAbstractButton* okBtn = box.button(QMessageBox::Ok)) {
        okBtn->setText(trUi("ОК", "OK"));
    }
    if (QAbstractButton* cancelBtn = box.button(QMessageBox::Cancel)) {
        cancelBtn->setText(trUi("Отмена", "Cancel"));
    }
    if (QAbstractButton* yesBtn = box.button(QMessageBox::Yes)) {
        yesBtn->setText(trUi("Да", "Yes"));
    }
    if (QAbstractButton* noBtn = box.button(QMessageBox::No)) {
        noBtn->setText(trUi("Нет", "No"));
    }
    if (QAbstractButton* closeBtn = box.button(QMessageBox::Close)) {
        closeBtn->setText(trUi("Закрыть", "Close"));
    }
}

} // namespace kvp::ui
