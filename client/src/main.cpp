#include "core/VoiceCoreEngine.h"
#include "ui/AppSettings.h"
#include "ui/IdentityWizardDialog.h"
#include "ui/MainWindow.h"
#include "ui/QtCoreBridge.h"
#include "ui/ThemeHelper.h"
#include "ui/UiLocalization.h"

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QMessageBox>
#include <QProxyStyle>
#include <QStandardPaths>

#include <filesystem>
#include <memory>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#ifndef KVP_USE_MOCK_CORE
#define KVP_USE_MOCK_CORE 0
#endif

namespace {

#ifdef _WIN32
void detachConsoleIfGuiMode() {
    if (::GetConsoleWindow() != nullptr) {
        DWORD pids[2]{};
        const DWORD count = ::GetConsoleProcessList(pids, 2);
        // Если процесс запущен не из интерактивной консоли (собственная консоль GUI-процесса),
        // отвязываемся от неё, чтобы окно консоли не висело и не убивало приложение при закрытии.
        if (count <= 1) {
            ::FreeConsole();
        }
    }
}

void configureWindowsDllAndPluginSearchPaths() {
    std::vector<wchar_t> exePathBuf(1024, L'\0');
    DWORD len = ::GetModuleFileNameW(nullptr, exePathBuf.data(), static_cast<DWORD>(exePathBuf.size()));
    while (len == exePathBuf.size() && exePathBuf.size() < 32768) {
        exePathBuf.resize(exePathBuf.size() * 2, L'\0');
        len = ::GetModuleFileNameW(nullptr, exePathBuf.data(), static_cast<DWORD>(exePathBuf.size()));
    }
    if (len == 0 || len >= exePathBuf.size()) {
        return;
    }

    const std::filesystem::path exeDir = std::filesystem::path(exePathBuf.data()).parent_path();
    const std::filesystem::path libDir = exeDir / L"lib";
    const std::filesystem::path pluginsDir = libDir / L"qt" / L"plugins";

    ::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS | LOAD_LIBRARY_SEARCH_USER_DIRS);
    if (std::filesystem::exists(libDir)) {
        ::AddDllDirectory(libDir.c_str());
    }
    if (std::filesystem::exists(pluginsDir)) {
        QCoreApplication::addLibraryPath(QString::fromStdWString(pluginsDir.wstring()));
    }
}
#endif

class KvpComboPopupStyle final : public QProxyStyle {
public:
    KvpComboPopupStyle()
        : QProxyStyle(QStringLiteral("Fusion")) {}

    int styleHint(StyleHint hint,
                  const QStyleOption* option = nullptr,
                  const QWidget* widget = nullptr,
                  QStyleHintReturn* returnData = nullptr) const override {
        if (hint == QStyle::SH_ComboBox_Popup) {
            return 0;
        }
        return QProxyStyle::styleHint(hint, option, widget, returnData);
    }
};

} // namespace

int main(int argc, char* argv[]) {
#ifdef _WIN32
    detachConsoleIfGuiMode();
    configureWindowsDllAndPluginSearchPaths();
#endif

    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("KVP"));
    QCoreApplication::setApplicationName(QStringLiteral("KestrelVoice"));
    QCoreApplication::setApplicationVersion(QString::fromLatin1(kvp::kClientVersion));
    QApplication::setApplicationDisplayName(QStringLiteral("Kestrel Voice"));
    app.setWindowIcon(kvp::ui::buildAppIcon());
    app.setQuitOnLastWindowClosed(false);

    // Принудительно включаем Fusion (с KvpComboPopupStyle для выпадающих списков QComboBox)
    // + тёмную QPalette + DWM dark titlebar, чтобы светлая тема Windows 10/11 не протекала в UI
    QApplication::setStyle(new KvpComboPopupStyle());
    kvp::ui::installWinDarkTitleBarFilter(app);
    kvp::ui::applyAppTheme(app, true);

    kvp::ui::QtCoreBridge::registerMetaTypes();

    const QString configDir = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    QDir().mkpath(configDir);

    kvp::ui::AppSettingsStore store(configDir);
    const bool hadSavedLang = store.hasSavedLanguage();
    const auto prefs = store.loadPreferences();
    kvp::ui::setCurrentUiLanguage(prefs.language);
    if (!hadSavedLang) {
        store.savePreferences(prefs);
    }
    kvp::ui::applyAppTheme(app, prefs.darkThemeEnabled);

    std::unique_ptr<kvp::IVoiceCoreEngine> engine;
#if KVP_USE_MOCK_CORE
    engine = kvp::createMockVoiceCoreEngine();
#else
    engine = kvp::createVoiceCoreEngine();
#endif

    if (!engine || !engine->initialize(configDir.toStdString())) {
        QMessageBox::critical(
            nullptr,
            kvp::ui::trUi("Ошибка запуска Kestrel Voice", "Kestrel Voice Startup Error"),
            kvp::ui::trUi("Не удалось инициализировать голосовое ядро Kestrel Voice.",
                          "Failed to initialize the Kestrel Voice core engine."));
        return 1;
    }

    if (!engine->getIdentity().isInitialized) {
        kvp::ui::IdentityWizardDialog wizard(engine.get(),
                                             kvp::ui::IdentityWizardDialog::Mode::InitialSetup);
        if (wizard.exec() != QDialog::Accepted) {
            engine->shutdown();
            return 0;
        }
    }

    kvp::ui::MainWindow window(std::move(engine), configDir);
    window.show();

    return app.exec();
}
