#include "ui/MainWindow.h"
#include "ui/AboutDialog.h"
#include "ui/ChatMessageFormatter.h"
#include "ui/QtCoreBridge.h"
#include "ui/RoomTreeWidget.h"
#include "ui/SettingsDialog.h"
#include "ui/ThemeHelper.h"
#include "ui/UiLocalization.h"
#include "ui/VoiceOverlayWindow.h"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollBar>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStatusBar>
#include <QStyle>
#include <QTextBlock>
#include <QTextBrowser>
#include <QTextCursor>
#include <QTextDocument>
#include <QVBoxLayout>

#include <algorithm>

namespace kvp::ui {

namespace {

QString formatHostPort(const QString& host, uint16_t port) {
    const QString formattedHost = host.contains(QLatin1Char(':')) && !host.startsWith(QLatin1Char('['))
        ? QStringLiteral("[%1]").arg(host)
        : host;
    return QStringLiteral("%1:%2").arg(formattedHost).arg(port);
}

QString formatChatTimestamp(uint64_t timestampMs) {
    const QDateTime dt = (timestampMs > 0)
        ? QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(timestampMs)).toLocalTime()
        : QDateTime::currentDateTime();
    return dt.toString(QStringLiteral("HH:mm:ss"));
}

QString escapeAndFormatChatBody(const QString& text) {
    QString escaped = text.toHtmlEscaped();
    escaped.replace(QStringLiteral("\r\n"), QStringLiteral("<br/>"));
    escaped.replace(QLatin1Char('\n'), QStringLiteral("<br/>"));
    escaped.replace(QLatin1Char('\t'), QStringLiteral("&nbsp;&nbsp;&nbsp;&nbsp;"));
    return escaped;
}

bool isChatRelatedError(kvp::ErrorCode code, const QString& details) {
    if (code != kvp::ErrorCode::InternalError) {
        return false;
    }
    const QString lower = details.toLower();
    return lower.contains(QStringLiteral("chat")) ||
           lower.contains(QStringLiteral("rate limit")) ||
           lower.contains(QStringLiteral("чат"));
}

QString localizeChatErrorNotice(const QString& details) {
    const QString lower = details.toLower();
    if (lower.contains(QStringLiteral("rate limit"))) {
        return trUi("Слишком частая отправка сообщений (лимит: 5 сообщений, далее 1 в секунду).",
                    "Too many messages sent (rate limit: 5 burst, 1 per second).");
    }
    if (lower.contains(QStringLiteral("1024"))) {
        return trUi("Сообщение превышает ограничение в 1024 байта UTF-8.",
                    "Chat message exceeds the 1024 UTF-8 byte limit.");
    }
    if (lower.contains(QStringLiteral("control"))) {
        return trUi("Сообщение содержит недопустимые управляющие символы.",
                    "Chat message contains forbidden control characters.");
    }
    if (lower.contains(QStringLiteral("utf-8"))) {
        return trUi("Сообщение содержит некорректную последовательность UTF-8.",
                    "Chat message contains invalid UTF-8.");
    }
    if (lower.contains(QStringLiteral("empty"))) {
        return trUi("Сообщение чата не может быть пустым.",
                    "Chat message cannot be empty.");
    }
    return details;
}

} // namespace

MainWindow::MainWindow(std::unique_ptr<kvp::IVoiceCoreEngine> engine,
                       const QString& configDir,
                       QWidget* parent)
    : QMainWindow(parent)
    , engine_(std::move(engine))
    , configDir_(configDir)
    , settingsStore_(configDir)
    , prefs_(settingsStore_.loadPreferences())
    , bookmarks_(settingsStore_.loadBookmarks())
    , bridge_(new QtCoreBridge(this))
    , hotkeys_(new kvp::input::GlobalHotkeyManager(this))
    , overlay_(new VoiceOverlayWindow(nullptr)) {
    setCurrentUiLanguage(prefs_.language);
    setWindowTitle(QStringLiteral("Kestrel Voice"));
    setWindowIcon(buildAppIcon());
    resize(980, 640);
    setMinimumSize(720, 480);

    // Загружаем сохранённые настройки аудио в движок
    const auto mergedAudio = settingsStore_.loadAudioSettings(engine_->getAudioSettings());
    engine_->applyAudioSettings(mergedAudio);

    setupUi();
    setupTray();
    connectSignals();

    engine_->setListener(bridge_);

    refreshBookmarksCombo();
    refreshSelfProfileLabels();
    updateStatusBadge(engine_->getConnectionState());
    updateAntiLossBadge(kvp::AntiLossLevel::Normal);
    syncUiFromAudioSettings(mergedAudio);
    updateChatPanelHeader();
    updateChatInputAvailability();
    updateChatByteCounter();

    overlay_->configure(prefs_.overlayCorner, prefs_.overlayOpacityPercent,
                        prefs_.overlayShowChatMessages, prefs_.overlayChatDurationSec);
    overlayBtn_->setChecked(prefs_.overlayEnabled);
    overlay_->setVisible(prefs_.overlayEnabled);

    {
        const QSignalBlocker blocker(chatToggleBtn_);
        chatToggleBtn_->setChecked(prefs_.chatPanelVisible);
    }
    chatPanel_->setVisible(prefs_.chatPanelVisible);

    syncHotkeysFromPrefs();
    hotkeys_->start();

    applyTheme(prefs_.darkThemeEnabled);
}

MainWindow::~MainWindow() {
    performShutdownCleanup();
    delete overlay_;
    overlay_ = nullptr;
}

void MainWindow::performShutdownCleanup() {
    if (shutdownDone_) {
        return;
    }
    shutdownDone_ = true;

    if (activeSettingsDlg_) {
        activeSettingsDlg_->reject();
    }
    if (hotkeys_) {
        hotkeys_->stop();
    }
    if (engine_) {
        engine_->setListener(nullptr);
        if (connState_ != kvp::ConnectionState::Disconnected) {
            engine_->disconnect();
        }
        engine_->shutdown();
    }
    if (overlay_) {
        overlay_->hide();
        overlay_->close();
    }
    if (trayIcon_) {
        trayIcon_->hide();
    }
}

void MainWindow::applyTheme(bool darkEnabled) {
    if (qApp) {
        applyAppTheme(*qApp, darkEnabled);
    }
}

void MainWindow::setupUi() {
    auto* central = new QWidget(this);
    auto* rootLayout = new QVBoxLayout(central);
    rootLayout->setContentsMargins(12, 12, 12, 10);
    rootLayout->setSpacing(10);

    // 1. Верхняя панель подключения
    auto* topBar = new QFrame(central);
    topBar->setObjectName(QStringLiteral("topConnectBar"));
    auto* topLayout = new QHBoxLayout(topBar);
    topLayout->setContentsMargins(10, 8, 10, 8);
    topLayout->setSpacing(8);

    serverCombo_ = new QComboBox(topBar);
    serverCombo_->setMinimumWidth(190);
    serverCombo_->setPlaceholderText(trUi("Нет сохранённых серверов", "No saved servers"));
    topLayout->addWidget(serverCombo_);

    kvpLinkInput_ = new QLineEdit(topBar);
    kvpLinkInput_->setPlaceholderText(
        trUi("Быстрый вход: kvp://host:port?pk=... (опционально)",
             "Quick join: kvp://host:port?pk=... (optional)"));
    installKvpLinkPasteNormalizer(kvpLinkInput_);
    topLayout->addWidget(kvpLinkInput_, 1);

    connectBtn_ = new QPushButton(trUi("Подключиться", "Connect"), topBar);
    connectBtn_->setObjectName(QStringLiteral("primaryButton"));
    connectBtn_->setMinimumWidth(125);
    topLayout->addWidget(connectBtn_);

    statusBadge_ = new QLabel(trUi("Отключён", "Disconnected"), topBar);
    statusBadge_->setObjectName(QStringLiteral("statusBadge"));
    statusBadge_->setAlignment(Qt::AlignCenter);
    statusBadge_->setMinimumWidth(115);
    topLayout->addWidget(statusBadge_);

    rootLayout->addWidget(topBar);

    // 2. Центральная область: дерево комнат + панель текстового чата комнаты
    centerSplitter_ = new QSplitter(Qt::Horizontal, central);
    centerSplitter_->setChildrenCollapsible(false);

    roomTree_ = new RoomTreeWidget(centerSplitter_);
    roomTree_->setMinimumWidth(240);
    centerSplitter_->addWidget(roomTree_);

    chatPanel_ = new QFrame(centerSplitter_);
    chatPanel_->setObjectName(QStringLiteral("chatPanel"));
    chatPanel_->setMinimumWidth(260);
    auto* chatLayout = new QVBoxLayout(chatPanel_);
    chatLayout->setContentsMargins(10, 8, 10, 10);
    chatLayout->setSpacing(8);

    auto* chatHeaderRow = new QHBoxLayout();
    chatHeaderRow->setSpacing(6);
    chatTitleLabel_ = new QLabel(trUi("Чат комнаты", "Room Chat"), chatPanel_);
    QFont ctf = chatTitleLabel_->font();
    ctf.setBold(true);
    chatTitleLabel_->setFont(ctf);
    chatHeaderRow->addWidget(chatTitleLabel_, 1);

    chatClearBtn_ = new QPushButton(trUi("Очистить", "Clear"), chatPanel_);
    chatClearBtn_->setObjectName(QStringLiteral("chatHeaderBtn"));
    chatClearBtn_->setToolTip(trUi("Очистить историю чата", "Clear chat history"));
    chatHeaderRow->addWidget(chatClearBtn_);

    chatHideBtn_ = new QPushButton(QStringLiteral("×"), chatPanel_);
    chatHideBtn_->setObjectName(QStringLiteral("chatHeaderBtn"));
    chatHideBtn_->setFixedWidth(26);
    chatHideBtn_->setToolTip(trUi("Скрыть панель чата", "Hide chat panel"));
    chatHeaderRow->addWidget(chatHideBtn_);

    chatLayout->addLayout(chatHeaderRow);

    chatView_ = new QTextBrowser(chatPanel_);
    chatView_->setObjectName(QStringLiteral("chatHistoryView"));
    chatView_->setReadOnly(true);
    chatView_->setOpenExternalLinks(true);
    chatView_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::LinksAccessibleByMouse);
    chatView_->setPlaceholderText(
        trUi("Здесь появятся сообщения текущей комнаты и системные события.",
             "Messages and system events for the current room will appear here."));
    chatLayout->addWidget(chatView_, 1);

    auto* chatInputRow = new QHBoxLayout();
    chatInputRow->setSpacing(6);

    chatInput_ = new QLineEdit(chatPanel_);
    chatInput_->setClearButtonEnabled(true);
    chatInputRow->addWidget(chatInput_, 1);

    chatByteLabel_ = new QLabel(QStringLiteral("0/1024"), chatPanel_);
    chatByteLabel_->setObjectName(QStringLiteral("secondaryLabel"));
    QFont bf = chatByteLabel_->font();
    bf.setPointSize(std::max(8, bf.pointSize() - 2));
    chatByteLabel_->setFont(bf);
    chatByteLabel_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    chatByteLabel_->setMinimumWidth(52);
    chatInputRow->addWidget(chatByteLabel_);

    chatSendBtn_ = new QPushButton(trUi("Отправить", "Send"), chatPanel_);
    chatSendBtn_->setObjectName(QStringLiteral("primaryButton"));
    chatSendBtn_->setMinimumWidth(88);
    chatInputRow->addWidget(chatSendBtn_);

    chatLayout->addLayout(chatInputRow);

    centerSplitter_->addWidget(chatPanel_);
    centerSplitter_->setStretchFactor(0, 1);
    centerSplitter_->setStretchFactor(1, 1);
    centerSplitter_->setSizes({470, 470});

    rootLayout->addWidget(centerSplitter_, 1);

    // 3. Нижняя панель управления (Control Dock)
    auto* dock = new QFrame(central);
    dock->setObjectName(QStringLiteral("controlDock"));
    auto* dockVLayout = new QVBoxLayout(dock);
    dockVLayout->setContentsMargins(12, 8, 12, 8);
    dockVLayout->setSpacing(6);

    auto* row1 = new QHBoxLayout();
    row1->setSpacing(10);

    auto* profileBox = new QVBoxLayout();
    profileBox->setSpacing(1);
    nickLabel_ = new QLabel(QStringLiteral("Operator"), dock);
    QFont nf = nickLabel_->font();
    nf.setBold(true);
    nickLabel_->setFont(nf);
    fingerprintLabel_ = new QLabel(QStringLiteral("0000:0000"), dock);
    fingerprintLabel_->setObjectName(QStringLiteral("secondaryLabel"));
    QFont ff = fingerprintLabel_->font();
    ff.setPointSize(std::max(8, ff.pointSize() - 2));
    fingerprintLabel_->setFont(ff);
    profileBox->addWidget(nickLabel_);
    profileBox->addWidget(fingerprintLabel_);
    row1->addLayout(profileBox);

    micMeter_ = new VadMeterWidget(dock);
    micMeter_->setCompactMode(true);
    micMeter_->setToolTip(
        trUi("Живой уровень микрофона и порог VAD",
             "Live microphone level and VAD threshold"));
    row1->addWidget(micMeter_, 1);

    txModeBadge_ = new QLabel(QStringLiteral("VAD"), dock);
    txModeBadge_->setObjectName(QStringLiteral("statusBadge"));
    txModeBadge_->setAlignment(Qt::AlignCenter);
    txModeBadge_->setMinimumWidth(96);
    row1->addWidget(txModeBadge_);

    muteBtn_ = new QPushButton(QStringLiteral("Mute"), dock);
    muteBtn_->setObjectName(QStringLiteral("muteButton"));
    muteBtn_->setCheckable(true);
    muteBtn_->setMinimumWidth(74);
    row1->addWidget(muteBtn_);

    deafenBtn_ = new QPushButton(QStringLiteral("Deafen"), dock);
    deafenBtn_->setObjectName(QStringLiteral("deafenButton"));
    deafenBtn_->setCheckable(true);
    deafenBtn_->setMinimumWidth(78);
    row1->addWidget(deafenBtn_);

    radioPresetCombo_ = new QComboBox(dock);
    radioPresetCombo_->addItem(trUi("Рация: Выкл", "Radio: Off"), static_cast<int>(kvp::RadioPreset::Clean));
    radioPresetCombo_->addItem(trUi("Рация: УКВ", "Radio: VHF"), static_cast<int>(kvp::RadioPreset::TacticalVHF));
    radioPresetCombo_->addItem(trUi("Рация: CB", "Radio: CB"), static_cast<int>(kvp::RadioPreset::CivilianCB));
    radioPresetCombo_->addItem(trUi("Рация: Шлем", "Radio: Intercom"), static_cast<int>(kvp::RadioPreset::Intercom));
    radioPresetCombo_->setMinimumWidth(130);
    row1->addWidget(radioPresetCombo_);

    dockVLayout->addLayout(row1);

    auto* row2 = new QHBoxLayout();
    row2->setSpacing(10);

    rttLabel_ = new QLabel(trUi("RTT: -- мс", "RTT: -- ms"), dock);
    rttLabel_->setObjectName(QStringLiteral("secondaryLabel"));
    lossLabel_ = new QLabel(trUi("Потери: --/--%", "Loss: --/--%"), dock);
    lossLabel_->setObjectName(QStringLiteral("secondaryLabel"));
    antiLossBadge_ = new QLabel(QStringLiteral("Normal"), dock);
    antiLossBadge_->setObjectName(QStringLiteral("statusBadge"));
    bitrateLabel_ = new QLabel(QStringLiteral("-- kbps"), dock);
    bitrateLabel_->setObjectName(QStringLiteral("secondaryLabel"));
    row2->addWidget(rttLabel_);
    row2->addWidget(lossLabel_);
    row2->addWidget(antiLossBadge_);
    row2->addWidget(bitrateLabel_);
    row2->addStretch(1);

    chatToggleBtn_ = new QPushButton(trUi("Чат", "Chat"), dock);
    chatToggleBtn_->setObjectName(QStringLiteral("chatToggleBtn"));
    chatToggleBtn_->setCheckable(true);
    chatToggleBtn_->setToolTip(trUi("Показать / скрыть панель чата", "Show / hide chat panel"));
    row2->addWidget(chatToggleBtn_);

    overlayBtn_ = new QPushButton(trUi("Оверлей", "Overlay"), dock);
    overlayBtn_->setObjectName(QStringLiteral("overlayButton"));
    overlayBtn_->setCheckable(true);
    row2->addWidget(overlayBtn_);

    settingsBtn_ = new QPushButton(trUi("Настройки", "Settings"), dock);
    row2->addWidget(settingsBtn_);

    aboutBtn_ = new QPushButton(trUi("О программе", "About"), dock);
    aboutBtn_->setToolTip(trUi("Информация о Kestrel Voice", "About Kestrel Voice"));
    row2->addWidget(aboutBtn_);

    dockVLayout->addLayout(row2);

    rootLayout->addWidget(dock);
    setCentralWidget(central);
    lastStatusBarState_ = bookmarks_.empty() ? StatusBarState::StartupPrompt : StatusBarState::Ready;
    updateStatusBarMessage();
}

void MainWindow::setupTray() {
    trayIcon_ = new QSystemTrayIcon(this);
    trayMenu_ = new QMenu(this);

    trayShowHideAct_ = trayMenu_->addAction(trUi("Показать / Скрыть", "Show / Hide"));
    trayMenu_->addSeparator();
    trayMuteAct_ = trayMenu_->addAction(QStringLiteral("Mute"));
    trayMuteAct_->setCheckable(true);
    trayDeafenAct_ = trayMenu_->addAction(QStringLiteral("Deafen"));
    trayDeafenAct_->setCheckable(true);
    trayDisconnectAct_ = trayMenu_->addAction(trUi("Отключиться", "Disconnect"));
    trayDisconnectAct_->setEnabled(false);
    trayMenu_->addSeparator();
    trayAboutAct_ = trayMenu_->addAction(trUi("О программе...", "About..."));
    trayQuitAct_ = trayMenu_->addAction(trUi("Выход", "Quit"));

    connect(trayShowHideAct_, &QAction::triggered, this, [this]() {
        if (isVisible() && !isMinimized()) {
            hide();
        } else {
            showNormal();
            activateWindow();
            raise();
        }
    });
    connect(trayMuteAct_, &QAction::toggled, muteBtn_, &QPushButton::setChecked);
    connect(trayDeafenAct_, &QAction::toggled, deafenBtn_, &QPushButton::setChecked);
    connect(trayDisconnectAct_, &QAction::triggered, this, [this]() {
        if (engine_) engine_->disconnect();
    });
    connect(trayAboutAct_, &QAction::triggered, this, &MainWindow::onOpenAboutClicked);
    connect(trayQuitAct_, &QAction::triggered, this, &MainWindow::onQuitRequested);
    connect(trayIcon_, &QSystemTrayIcon::activated, this, &MainWindow::onTrayActivated);

    trayIcon_->setContextMenu(trayMenu_);
    updateTrayState();
    trayIcon_->show();
}

void MainWindow::retranslateUi() {
    if (kvpLinkInput_) {
        kvpLinkInput_->setPlaceholderText(
            trUi("Быстрый вход: kvp://host:port?pk=... (опционально)",
                 "Quick join: kvp://host:port?pk=... (optional)"));
    }
    if (connectBtn_) {
        const bool disconnected = (connState_ == kvp::ConnectionState::Disconnected);
        connectBtn_->setText(disconnected ? trUi("Подключиться", "Connect")
                                          : trUi("Отключиться", "Disconnect"));
    }
    updateStatusBadge(connState_);

    updateChatPanelHeader();
    if (chatClearBtn_) {
        chatClearBtn_->setText(trUi("Очистить", "Clear"));
        chatClearBtn_->setToolTip(trUi("Очистить историю чата", "Clear chat history"));
    }
    if (chatHideBtn_) {
        chatHideBtn_->setToolTip(trUi("Скрыть панель чата", "Hide chat panel"));
    }
    if (chatView_) {
        chatView_->setPlaceholderText(
            trUi("Здесь появятся сообщения текущей комнаты и системные события.",
                 "Messages and system events for the current room will appear here."));
    }
    if (chatSendBtn_) {
        chatSendBtn_->setText(trUi("Отправить", "Send"));
    }
    if (chatToggleBtn_) {
        chatToggleBtn_->setText(trUi("Чат", "Chat"));
        chatToggleBtn_->setToolTip(trUi("Показать / скрыть панель чата", "Show / hide chat panel"));
    }
    updateChatInputAvailability();
    updateChatByteCounter();
    rebuildChatView();

    if (micMeter_) {
        micMeter_->setToolTip(
            trUi("Живой уровень микрофона и порог VAD",
                 "Live microphone level and VAD threshold"));
    }
    if (radioPresetCombo_) {
        const QSignalBlocker blocker(radioPresetCombo_);
        if (radioPresetCombo_->count() >= 4) {
            radioPresetCombo_->setItemText(0, trUi("Рация: Выкл", "Radio: Off"));
            radioPresetCombo_->setItemText(1, trUi("Рация: УКВ", "Radio: VHF"));
            radioPresetCombo_->setItemText(2, trUi("Рация: CB", "Radio: CB"));
            radioPresetCombo_->setItemText(3, trUi("Рация: Шлем", "Radio: Intercom"));
        }
    }

    if (lastTelemetry_.has_value() && connState_ != kvp::ConnectionState::Disconnected) {
        applyTelemetryToUi(*lastTelemetry_);
    } else {
        if (rttLabel_) {
            rttLabel_->setText(trUi("RTT: -- мс", "RTT: -- ms"));
        }
        if (lossLabel_) {
            lossLabel_->setText(trUi("Потери: --/--%", "Loss: --/--%"));
        }
    }

    if (overlayBtn_) {
        overlayBtn_->setText(trUi("Оверлей", "Overlay"));
    }
    if (settingsBtn_) {
        settingsBtn_->setText(trUi("Настройки", "Settings"));
    }
    if (aboutBtn_) {
        aboutBtn_->setText(trUi("О программе", "About"));
        aboutBtn_->setToolTip(trUi("Информация о Kestrel Voice", "About Kestrel Voice"));
    }

    refreshBookmarksCombo();
    refreshSelfProfileLabels();

    if (trayShowHideAct_) {
        trayShowHideAct_->setText(trUi("Показать / Скрыть", "Show / Hide"));
    }
    if (trayDisconnectAct_) {
        trayDisconnectAct_->setText(trUi("Отключиться", "Disconnect"));
    }
    if (trayAboutAct_) {
        trayAboutAct_->setText(trUi("О программе...", "About..."));
    }
    if (trayQuitAct_) {
        trayQuitAct_->setText(trUi("Выход", "Quit"));
    }
    updateTrayState();

    if (roomTree_) {
        roomTree_->retranslateUi();
    }
    if (overlay_) {
        overlay_->retranslateUi();
    }

    if (lastStatusBarState_ == StatusBarState::StartupPrompt && !bookmarks_.empty()) {
        lastStatusBarState_ = StatusBarState::Ready;
    } else if (lastStatusBarState_ == StatusBarState::Ready && bookmarks_.empty()) {
        lastStatusBarState_ = StatusBarState::StartupPrompt;
    }
    updateStatusBarMessage();
}

void MainWindow::updateStatusBarMessage() {
    switch (lastStatusBarState_) {
    case StatusBarState::StartupPrompt:
        statusBar()->showMessage(
            trUi("Вставьте ссылку kvp://... или добавьте сервер в Настройках",
                 "Paste a kvp://... link or add a server in Settings"));
        break;
    case StatusBarState::Ready:
        statusBar()->showMessage(trUi("Готово к подключению", "Ready to connect"));
        break;
    case StatusBarState::Connected:
        statusBar()->showMessage(
            trUi("Подключено по протоколу Kestrel Voice Protocol (KVP, 1-RTT)",
                 "Connected via Kestrel Voice Protocol (KVP, 1-RTT)"));
        break;
    case StatusBarState::Disconnected:
        statusBar()->showMessage(trUi("Отключено от сервера", "Disconnected from server"));
        break;
    }
}

void MainWindow::connectSignals() {
    connect(connectBtn_, &QPushButton::clicked, this, &MainWindow::onConnectDisconnectClicked);
    connect(muteBtn_, &QPushButton::toggled, this, &MainWindow::onMuteToggled);
    connect(deafenBtn_, &QPushButton::toggled, this, &MainWindow::onDeafenToggled);
    connect(radioPresetCombo_, qOverload<int>(&QComboBox::currentIndexChanged),
            this, &MainWindow::onOutgoingRadioChanged);
    connect(chatToggleBtn_, &QPushButton::toggled, this, &MainWindow::onChatPanelToggled);
    connect(chatClearBtn_, &QPushButton::clicked, this, &MainWindow::onClearChatClicked);
    connect(chatHideBtn_, &QPushButton::clicked, this, [this]() {
        if (chatToggleBtn_) {
            chatToggleBtn_->setChecked(false);
        } else {
            onChatPanelToggled(false);
        }
    });
    connect(chatSendBtn_, &QPushButton::clicked, this, &MainWindow::onSendChatClicked);
    connect(chatInput_, &QLineEdit::returnPressed, this, &MainWindow::onSendChatClicked);
    connect(chatInput_, &QLineEdit::textChanged, this, &MainWindow::onChatInputTextChanged);
    connect(overlayBtn_, &QPushButton::toggled, this, &MainWindow::onOverlayToggled);
    connect(settingsBtn_, &QPushButton::clicked, this, &MainWindow::onOpenSettingsClicked);
    connect(aboutBtn_, &QPushButton::clicked, this, &MainWindow::onOpenAboutClicked);

    // Bridge Core -> UI (явный Qt::QueuedConnection)
    connect(bridge_, &QtCoreBridge::connectionStateChanged,
            this, &MainWindow::onConnectionStateChanged, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::errorOccurred,
            this, &MainWindow::onErrorOccurred, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::serverWelcome,
            this, &MainWindow::onServerWelcome, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::roomListUpdated,
            this, &MainWindow::onRoomListUpdated, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::userListUpdated,
            this, &MainWindow::onUserListUpdated, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::userJoined,
            this, &MainWindow::onUserJoined, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::userLeft,
            this, &MainWindow::onUserLeft, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::userUpdated,
            this, &MainWindow::onUserUpdated, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::userSpeakingChanged,
            this, &MainWindow::onUserSpeakingChanged, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::chatMessageReceived,
            this, &MainWindow::onChatMessageReceived, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::inputLevelMeter,
            this, &MainWindow::onInputLevelMeter, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::telemetryUpdated,
            this, &MainWindow::onTelemetryUpdated, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::inviteCreated,
            this, &MainWindow::onInviteCreated, Qt::QueuedConnection);
    connect(bridge_, &QtCoreBridge::audioDevicesChanged,
            this, &MainWindow::onAudioDevicesChanged, Qt::QueuedConnection);

    // RoomTreeWidget -> Core
    connect(roomTree_, &RoomTreeWidget::joinRoomRequested, this, [this](quint32 roomId) {
        if (engine_) engine_->joinRoom(roomId);
    });
    connect(roomTree_, &RoomTreeWidget::createRoomRequested,
            this, [this](quint32 parentId, QString name, quint32 maxUsers, bool isPermanent) {
                if (engine_) engine_->createRoom(name.toStdString(), parentId, maxUsers, isPermanent);
            });
    connect(roomTree_, &RoomTreeWidget::deleteRoomRequested,
            this, [this](quint32 roomId) {
                if (engine_) engine_->deleteRoom(roomId);
            });
    connect(roomTree_, &RoomTreeWidget::createInviteRequested,
            this, [this](quint32 roleId, quint32 maxUses, quint32 ttlSeconds) {
                if (engine_) engine_->requestCreateInvite(roleId, maxUses, ttlSeconds);
            });
    connect(roomTree_, &RoomTreeWidget::userLocalVolumeChanged,
            this, [this](quint32 userId, quint16 vol) {
                if (engine_) engine_->setUserLocalVolume(userId, vol);
            });
    connect(roomTree_, &RoomTreeWidget::userLocalMutedToggled,
            this, [this](quint32 userId, bool muted) {
                if (engine_) engine_->setUserLocalMuted(userId, muted);
            });
    connect(roomTree_, &RoomTreeWidget::userLocalRadioOverrideChanged,
            this, [this](quint32 userId, std::optional<kvp::RadioPreset> preset) {
                if (engine_) engine_->setUserLocalRadioOverride(userId, preset);
            });
    connect(roomTree_, &RoomTreeWidget::userPrioritySpeakerToggled,
            this, [this](quint32 userId, bool enabled) {
                if (engine_) engine_->setUserPrioritySpeaker(userId, enabled);
            });
    connect(roomTree_, &RoomTreeWidget::userServerMuteToggled,
            this, [this](quint32 userId, bool muted) {
                if (engine_) engine_->setUserServerMute(userId, muted);
            });
    connect(roomTree_, &RoomTreeWidget::userMoveRequested,
            this, [this](quint32 userId, quint32 targetRoomId) {
                if (engine_) engine_->moveUserToRoom(userId, targetRoomId);
            });
    connect(roomTree_, &RoomTreeWidget::userKickRequested,
            this, [this](quint32 userId, QString reason) {
                if (engine_) engine_->kickUser(userId, reason.toStdString());
            });
    connect(roomTree_, &RoomTreeWidget::userBanRequested,
            this, [this](quint32 userId, QString reason) {
                if (engine_) engine_->banUser(userId, reason.toStdString());
            });

    // Global Hotkeys
    connect(hotkeys_, &kvp::input::GlobalHotkeyManager::holdActionChanged,
            this, &MainWindow::onHotkeyHoldChanged);
    connect(hotkeys_, &kvp::input::GlobalHotkeyManager::actionTriggered,
            this, &MainWindow::onHotkeyTriggered);
}

void MainWindow::closeEvent(QCloseEvent* event) {
    if (!explicitQuit_ && prefs_.minimizeToTrayOnClose &&
        QSystemTrayIcon::isSystemTrayAvailable() && trayIcon_ && trayIcon_->isVisible()) {
        hide();
        if (!trayMinimizedNotified_) {
            trayMinimizedNotified_ = true;
            trayIcon_->showMessage(
                QStringLiteral("Kestrel Voice"),
                trUi("Клиент свёрнут в системный трей.",
                     "Client minimized to the system tray."),
                QSystemTrayIcon::Information, 2000);
        }
        event->ignore();
        return;
    }

    explicitQuit_ = true;
    performShutdownCleanup();
    QMainWindow::closeEvent(event);
    QCoreApplication::quit();
}

void MainWindow::showEvent(QShowEvent* event) {
    QMainWindow::showEvent(event);
    if (pendingTelemetry_.has_value()) {
        const auto t = *pendingTelemetry_;
        pendingTelemetry_.reset();
        applyTelemetryToUi(t);
    }
    if (chatAutoScrollPending_ && chatView_) {
        chatAutoScrollPending_ = false;
        if (auto* sb = chatView_->verticalScrollBar()) {
            sb->setValue(sb->maximum());
        }
    }
    updateLocalTxBadge();
}

void MainWindow::onQuitRequested() {
    explicitQuit_ = true;
    performShutdownCleanup();
    close();
    QCoreApplication::quit();
}

void MainWindow::onTrayActivated(QSystemTrayIcon::ActivationReason reason) {
    if (reason == QSystemTrayIcon::DoubleClick || reason == QSystemTrayIcon::Trigger) {
        if (isVisible() && !isMinimized()) {
            hide();
        } else {
            showNormal();
            activateWindow();
            raise();
        }
    }
}

void MainWindow::onConnectDisconnectClicked() {
    if (!engine_) return;
    if (connState_ != kvp::ConnectionState::Disconnected) {
        engine_->disconnect();
        return;
    }

    const QString quickUrl = normalizeKvpLinkText(kvpLinkInput_->text());
    if (quickUrl != kvpLinkInput_->text()) {
        kvpLinkInput_->setText(quickUrl);
    }
    if (!quickUrl.isEmpty()) {
        const auto parsed = engine_->parseInviteLink(quickUrl.toStdString());
        if (!parsed.has_value()) {
            QMessageBox box(
                QMessageBox::Warning,
                trUi("Ошибка ссылки kvp://", "Invalid kvp:// Link"),
                trUi("Проверьте формат: kvp://<host>[:port]?pk=<key>[&inv=<code>]",
                     "Check the format: kvp://<host>[:port]?pk=<key>[&inv=<code>]"),
                QMessageBox::Ok, this);
            localizeMessageBox(box);
            box.exec();
            return;
        }
        const QString pkQStr = QString::fromStdString(parsed->serverPubKeyBase64Url);
        QString pkErr;
        if (!isValidServerPublicKey(pkQStr, &pkErr)) {
            QMessageBox box(
                QMessageBox::Warning,
                trUi("Некорректный ключ сервера в ссылке kvp://", "Invalid Server Key in kvp:// Link"),
                pkErr,
                QMessageBox::Ok, this);
            localizeMessageBox(box);
            box.exec();
            return;
        }

        kvp::ConnectParams params;
        params.host = parsed->host;
        params.port = parsed->port;
        params.serverPubKeyBase64Url = parsed->serverPubKeyBase64Url;
        params.inviteCode = parsed->inviteCode;
        // Быстрый вход по kvp:// всегда использует false по умолчанию, чтобы глобальные настройки не ломали подключение
        params.enableHeaderMasking = false;

        lastConnectTarget_ = formatHostPort(QString::fromStdString(params.host), params.port);
        lastConnectSource_ = trUi("Быстрый вход kvp://", "Quick join kvp://");
        lastConnectHeaderMasking_ = params.enableHeaderMasking;
        hasLastConnectAttempt_ = true;

        engine_->connect(params);
        return;
    }

    const int idx = serverCombo_->currentIndex();
    if (idx >= 0 && static_cast<size_t>(idx) < bookmarks_.size()) {
        connectToBookmark(bookmarks_[static_cast<size_t>(idx)]);
    } else {
        QMessageBox box(
            QMessageBox::Information,
            trUi("Подключение", "Connection"),
            bookmarks_.empty()
                ? trUi("Список серверов пуст. Вставьте ссылку kvp://... в поле быстрого входа или добавьте сервер в Настройках → «Профиль и серверы».",
                       "Server list is empty. Paste a kvp://... link in the quick join field or add a server in Settings → \"Profile & Servers\".")
                : trUi("Сервер не выбран. Выберите сервер из выпадающего списка или вставьте ссылку kvp://... в поле быстрого входа.",
                       "No server selected. Choose a server from the drop-down list or paste a kvp://... link in the quick join field."),
            QMessageBox::Ok, this);
        localizeMessageBox(box);
        box.exec();
    }
}

void MainWindow::connectToBookmark(const ServerBookmark& bm) {
    if (!engine_) return;
    QString pkErr;
    if (!isValidServerPublicKey(bm.serverPubKeyBase64Url, &pkErr)) {
        QMessageBox box(
            QMessageBox::Warning,
            trUi("Некорректная закладка сервера", "Invalid Server Bookmark"),
            trUi("Сервер «%1» (%2) содержит недопустимый ключ:\n%3\n\nОткройте «Настройки» → «Профиль и серверы», чтобы исправить Server PK.",
                 "Server \"%1\" (%2) has an invalid public key:\n%3\n\nOpen \"Settings\" → \"Profile & Servers\" to fix Server PK.")
                .arg(bm.name, formatHostPort(bm.host, bm.port), pkErr),
            QMessageBox::Ok, this);
        localizeMessageBox(box);
        box.exec();
        return;
    }

    if (serverCombo_) {
        const int bmIdx = serverCombo_->findData(bm.id);
        if (bmIdx >= 0 && serverCombo_->currentIndex() != bmIdx) {
            serverCombo_->setCurrentIndex(bmIdx);
        }
    }

    kvp::ConnectParams params;
    params.host = bm.host.toStdString();
    params.port = bm.port;
    params.serverPubKeyBase64Url = bm.serverPubKeyBase64Url.toStdString();
    params.inviteCode = bm.inviteCode.toStdString();
    params.serverPassword = bm.password.toStdString();
    params.enableHeaderMasking = bm.enableHeaderMasking;

    lastConnectTarget_ = formatHostPort(bm.host, bm.port);
    lastConnectSource_ = bm.name;
    lastConnectHeaderMasking_ = bm.enableHeaderMasking;
    hasLastConnectAttempt_ = true;

    engine_->connect(params);
}

void MainWindow::onMuteToggled(bool checked) {
    selfMuted_ = checked;
    if (trayMuteAct_->isChecked() != checked) {
        trayMuteAct_->blockSignals(true);
        trayMuteAct_->setChecked(checked);
        trayMuteAct_->blockSignals(false);
    }
    if (engine_) {
        engine_->setSelfMuted(checked);
    }
    if (micMeter_) {
        micMeter_->setMuted(selfMuted_ || deafened_);
    }
    if (overlay_) {
        overlay_->setLocalStatus(selfMuted_, deafened_, pttHold_, whisperHold_);
    }
    updateLocalTxBadge();
    updateTrayState();
}

void MainWindow::onDeafenToggled(bool checked) {
    deafened_ = checked;
    if (checked && !selfMuted_) {
        muteBtn_->setChecked(true);
    }
    if (trayDeafenAct_->isChecked() != checked) {
        trayDeafenAct_->blockSignals(true);
        trayDeafenAct_->setChecked(checked);
        trayDeafenAct_->blockSignals(false);
    }
    if (engine_) {
        engine_->setDeafened(checked);
    }
    if (micMeter_) {
        micMeter_->setMuted(selfMuted_ || deafened_);
    }
    if (overlay_) {
        overlay_->setLocalStatus(selfMuted_, deafened_, pttHold_, whisperHold_);
    }
    updateLocalTxBadge();
    updateTrayState();
}

void MainWindow::onOutgoingRadioChanged(int index) {
    if (!engine_ || index < 0) return;
    const auto preset = static_cast<kvp::RadioPreset>(radioPresetCombo_->itemData(index).toInt());
    engine_->setOutgoingRadioPreset(preset);
    auto a = engine_->getAudioSettings();
    a.outgoingRadioPreset = preset;
    settingsStore_.saveAudioSettings(a);
}

void MainWindow::onOverlayToggled(bool checked) {
    prefs_.overlayEnabled = checked;
    settingsStore_.savePreferences(prefs_);
    if (overlay_) {
        overlay_->setVisible(checked);
    }
}

void MainWindow::onChatPanelToggled(bool checked) {
    prefs_.chatPanelVisible = checked;
    settingsStore_.savePreferences(prefs_);
    if (chatToggleBtn_ && chatToggleBtn_->isChecked() != checked) {
        const QSignalBlocker blocker(chatToggleBtn_);
        chatToggleBtn_->setChecked(checked);
    }
    if (chatPanel_) {
        chatPanel_->setVisible(checked);
    }
    if (checked && chatView_) {
        if (auto* sb = chatView_->verticalScrollBar()) {
            sb->setValue(sb->maximum());
        }
        if (chatInput_ && chatInput_->isEnabled()) {
            chatInput_->setFocus();
        }
    }
}

void MainWindow::onClearChatClicked() {
    chatHistory_.clear();
    if (chatView_) {
        chatView_->clear();
    }
}

void MainWindow::onSendChatClicked() {
    if (!engine_ || !chatInput_) {
        return;
    }
    if (connState_ != kvp::ConnectionState::Connected &&
        connState_ != kvp::ConnectionState::Roaming) {
        return;
    }

    const QString rawText = chatInput_->text();
    if (rawText.trimmed().isEmpty()) {
        return;
    }

    const QByteArray utf8 = rawText.toUtf8();
    if (static_cast<size_t>(utf8.size()) > kvp::kMaxChatMessageBytes) {
        ChatEntry notice;
        notice.kind = ChatEntry::Kind::LocalNotice;
        notice.text = trUi("Сообщение превышает лимит в %1 байт UTF-8 (%2 байт).",
                           "Message exceeds the %1 UTF-8 byte limit (%2 bytes).")
                          .arg(kvp::kMaxChatMessageBytes)
                          .arg(utf8.size());
        notice.timestampMs = static_cast<uint64_t>(QDateTime::currentMSecsSinceEpoch());
        appendChatEntry(notice, true);
        return;
    }

    for (char c : utf8) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20 && uc != '\n' && uc != '\t') {
            ChatEntry notice;
            notice.kind = ChatEntry::Kind::LocalNotice;
            notice.text = trUi("Сообщение содержит недопустимые управляющие символы.",
                               "Message contains forbidden control characters.");
            notice.timestampMs = static_cast<uint64_t>(QDateTime::currentMSecsSinceEpoch());
            appendChatEntry(notice, true);
            return;
        }
    }

    engine_->sendChatMessage(utf8.toStdString());
    chatInput_->clear();
    updateChatByteCounter();
    if (chatView_) {
        if (auto* sb = chatView_->verticalScrollBar()) {
            sb->setValue(sb->maximum());
        }
    }
}

void MainWindow::onChatInputTextChanged(const QString& /*text*/) {
    updateChatByteCounter();
    updateChatInputAvailability();
}

void MainWindow::onOpenSettingsClicked() {
    SettingsDialog dlg(engine_.get(), prefs_, bookmarks_, roomTree_->rooms(), this);
    activeSettingsDlg_ = &dlg;

    connect(bridge_, &QtCoreBridge::inputLevelMeter,
            &dlg, &SettingsDialog::onInputLevelMeter, Qt::QueuedConnection);
    connect(&dlg, &SettingsDialog::audioPreviewChanged,
            this, &MainWindow::syncUiFromAudioSettings);
    connect(&dlg, &SettingsDialog::settingsApplied, this,
            [this](const kvp::AudioSettings& audio,
                   const UiPreferences& newPrefs,
                   const std::vector<ServerBookmark>& newBookmarks) {
                const bool autoStartChanged = (prefs_.autoStartWithOs != newPrefs.autoStartWithOs);
                const bool themeChanged = (prefs_.darkThemeEnabled != newPrefs.darkThemeEnabled);
                const bool languageChanged = (prefs_.language != newPrefs.language);
                const bool chatVisible = prefs_.chatPanelVisible;

                prefs_ = newPrefs;
                prefs_.chatPanelVisible = chatVisible;
                bookmarks_ = newBookmarks;
                setCurrentUiLanguage(prefs_.language);

                if (engine_) {
                    engine_->applyAudioSettings(audio);
                }
                settingsStore_.saveAudioSettings(audio);
                settingsStore_.savePreferences(prefs_);
                settingsStore_.saveBookmarks(bookmarks_);

                if (autoStartChanged) {
                    AppSettingsStore::applyOsAutoStart(prefs_.autoStartWithOs);
                }
                if (themeChanged) {
                    applyTheme(prefs_.darkThemeEnabled);
                }

                syncUiFromAudioSettings(audio);
                refreshBookmarksCombo();
                syncHotkeysFromPrefs();
                updateLocalTxBadge();

                if (overlay_) {
                    overlay_->configure(prefs_.overlayCorner, prefs_.overlayOpacityPercent,
                                        prefs_.overlayShowChatMessages, prefs_.overlayChatDurationSec);
                    overlayBtn_->setChecked(prefs_.overlayEnabled);
                    overlay_->setVisible(prefs_.overlayEnabled);
                }
                if (languageChanged) {
                    retranslateUi();
                }
            });

    connect(&dlg, &SettingsDialog::connectBookmarkRequested, this, [this](const ServerBookmark& bm) {
        if (connState_ != kvp::ConnectionState::Disconnected && engine_) {
            engine_->disconnect();
        }
        connectToBookmark(bm);
    });

    connect(&dlg, &SettingsDialog::identityChanged, this, &MainWindow::refreshSelfProfileLabels);

    dlg.exec();
    activeSettingsDlg_ = nullptr;
}

void MainWindow::onOpenAboutClicked() {
    AboutDialog dlg(isVisible() ? this : nullptr);
    dlg.exec();
}

void MainWindow::onConnectionStateChanged(kvp::ConnectionState state) {
    const kvp::ConnectionState prevState = connState_;
    connState_ = state;
    updateStatusBadge(state);
    updateTrayState();

    const bool disconnected = (state == kvp::ConnectionState::Disconnected);
    connectBtn_->setText(disconnected ? trUi("Подключиться", "Connect")
                                      : trUi("Отключиться", "Disconnect"));
    connectBtn_->setObjectName(disconnected ? QStringLiteral("primaryButton") : QStringLiteral("dangerButton"));
    // Переинициализируем стиль кнопки после смены objectName
    connectBtn_->style()->unpolish(connectBtn_);
    connectBtn_->style()->polish(connectBtn_);

    if (trayDisconnectAct_) {
        trayDisconnectAct_->setEnabled(!disconnected);
    }

    if (disconnected) {
        const bool shouldNotifyDisconnect = wasConnectedInSession_;
        wasConnectedInSession_ = false;
        selfUserId_ = 0;
        currentRoomId_ = 0;
        currentRoomName_.clear();
        selfSpeaking_ = false;
        pendingTelemetry_.reset();
        lastTelemetry_.reset();
        roomTree_->clearAll();
        if (overlay_) {
            overlay_->setUsers({});
            overlay_->clearChatMessages();
        }
        rttLabel_->setText(trUi("RTT: -- мс", "RTT: -- ms"));
        lossLabel_->setText(trUi("Потери: --/--%", "Loss: --/--%"));
        updateAntiLossBadge(kvp::AntiLossLevel::Normal);
        bitrateLabel_->setText(QStringLiteral("-- kbps"));
        updateLocalTxBadge();
        lastStatusBarState_ = StatusBarState::Disconnected;
        updateStatusBarMessage();

        if (shouldNotifyDisconnect) {
            ChatEntry divider;
            divider.kind = ChatEntry::Kind::DividerDisconnected;
            divider.timestampMs = static_cast<uint64_t>(QDateTime::currentMSecsSinceEpoch());
            appendChatEntry(divider);
        }
    } else if (state == kvp::ConnectionState::Connected) {
        wasConnectedInSession_ = true;
        lastStatusBarState_ = StatusBarState::Connected;
        updateStatusBarMessage();
    } else if (state == kvp::ConnectionState::Reconnecting && prevState != state) {
        ChatEntry divider;
        divider.kind = ChatEntry::Kind::DividerReconnecting;
        divider.timestampMs = static_cast<uint64_t>(QDateTime::currentMSecsSinceEpoch());
        appendChatEntry(divider);
    } else if (state == kvp::ConnectionState::Roaming && prevState != state) {
        wasConnectedInSession_ = true;
        ChatEntry divider;
        divider.kind = ChatEntry::Kind::DividerRoaming;
        divider.timestampMs = static_cast<uint64_t>(QDateTime::currentMSecsSinceEpoch());
        appendChatEntry(divider);
    }

    updateChatPanelHeader();
    updateChatInputAvailability();
}

void MainWindow::onErrorOccurred(kvp::ErrorCode code, QString details) {
    if (isChatRelatedError(code, details)) {
        const QString friendlyMsg = localizeChatErrorNotice(details);
        statusBar()->showMessage(friendlyMsg, 6000);
        ChatEntry notice;
        notice.kind = ChatEntry::Kind::LocalNotice;
        notice.text = friendlyMsg;
        notice.timestampMs = static_cast<uint64_t>(QDateTime::currentMSecsSinceEpoch());
        appendChatEntry(notice, true);
        return;
    }

    QString title = trUi("Ошибка Kestrel Voice", "Kestrel Voice Error");
    QString hint;

    switch (code) {
    case kvp::ErrorCode::SessionReplaced:
        title = trUi("Сессия заменена", "Session Replaced");
        hint = trUi("С тем же профилем Ed25519 выполнено подключение с другого устройства или окна.",
                    "Another device or window connected using the same Ed25519 identity.");
        break;
    case kvp::ErrorCode::AuthFailed:
        title = trUi("Ошибка аутентификации", "Authentication Failed");
        hint = trUi("Проверьте пароль сервера, инвайт-код, а также точность системных часов.",
                    "Check the server password, invite code, and ensure your system clock is accurate.");
        break;
    case kvp::ErrorCode::InviteExpiredOrUsed:
        title = trUi("Инвайт недействителен", "Invalid Invite");
        hint = trUi("Срок действия инвайт-кода истёк или он уже использован. Запросите новую ссылку kvp://.",
                    "The invite code has expired or has already been used. Request a new kvp:// link.");
        break;
    case kvp::ErrorCode::UserBanned:
        title = trUi("Доступ запрещён (Бан)", "Access Denied (Banned)");
        break;
    case kvp::ErrorCode::InvalidInviteLink:
        title = trUi("Неверная ссылка или ключ сервера", "Invalid Link or Server Key");
        hint = trUi("Проверьте ссылку kvp:// или поле Server PK в настройках закладки (43 символа Base64URL, не нулевой).",
                    "Check the kvp:// link or the Server PK field in bookmark settings (43 Base64URL characters, non-zero).");
        break;
    case kvp::ErrorCode::NetworkTimeout:
        title = trUi("Ошибка подключения / таймаут сети", "Connection Error / Network Timeout");
        {
            const QString targetInfo = hasLastConnectAttempt_
                ? trUi("Цель: %1 (%2)\nHeader Masking: %3",
                       "Target: %1 (%2)\nHeader Masking: %3")
                      .arg(lastConnectTarget_,
                           lastConnectSource_,
                           lastConnectHeaderMasking_
                               ? trUi("Включён", "Enabled")
                               : trUi("Выключен", "Disabled"))
                : trUi("Header Masking: не задан", "Header Masking: not set");
            hint = trUi(
                       "%1\n\n"
                       "Что проверить:\n"
                       "1) Запущен ли сервер и открыт ли UDP-порт (фаервол / маршрутизация).\n"
                       "2) Публичный ключ сервера (pk) — при неверном ключе сервер отбрасывает хендшейк без ответа.\n"
                       "3) Совпадение настройки Header Masking на клиенте и сервере (-enable-header-masking).",
                       "%1\n\n"
                       "What to check:\n"
                       "1) Whether the server is running and the UDP port is open (firewall / routing).\n"
                       "2) Server public key (pk) — if mismatched, the server drops the handshake silently.\n"
                       "3) That Header Masking matches on client and server (-enable-header-masking).")
                       .arg(targetInfo);
        }
        break;
    case kvp::ErrorCode::RoomFull:
        title = trUi("Комната переполнена", "Room Is Full");
        break;
    case kvp::ErrorCode::PermissionDenied:
        title = trUi("Недостаточно прав", "Permission Denied");
        break;
    case kvp::ErrorCode::NicknameTaken:
        title = trUi("Никнейм уже занят", "Nickname Already Taken");
        hint = trUi("Никнейм уже занят другим пользователем — смените никнейм в Настройках → Профиль и серверы.",
                    "This nickname is already used by another user — change it in Settings → Profile & Servers.");
        break;
    case kvp::ErrorCode::NicknameLimitReached:
        title = trUi("Достигнут лимит никнеймов", "Nickname Limit Reached");
        hint = trUi("За вашим ключом уже закреплено максимум 5 никнеймов — выберите один из ранее использованных.",
                    "The maximum of 5 nicknames is already bound to your key — choose one of your previously used nicknames.");
        break;
    case kvp::ErrorCode::AudioDeviceError:
        if (activeSettingsDlg_) {
            activeSettingsDlg_->onAudioDeviceError();
        }
        title = trUi("Ошибка аудиоустройства", "Audio Device Error");
        {
            const QString diagPath = configDir_.isEmpty()
                ? QStringLiteral("audio_diag.log")
                : QDir::toNativeSeparators(QDir(configDir_).filePath(QStringLiteral("audio_diag.log")));
            hint = trUi(
                       "Что проверить:\n"
                       "1) Разрешения микрофона: Параметры Windows → Конфиденциальность → Микрофон (включите доступ для классических приложений).\n"
                       "2) В Настройках → «Звук и рация» нажмите «Обновить устройства» и выберите рабочие микрофон и устройство вывода.\n"
                       "3) Подробная диагностика устройства записана в файл audio_diag.log:\n%1",
                       "What to check:\n"
                       "1) Microphone permissions: Windows Settings → Privacy → Microphone (allow desktop apps).\n"
                       "2) In Settings → \"Audio & Radio\", click \"Refresh Devices\" and choose working input and output devices.\n"
                       "3) Detailed device diagnostics have been written to audio_diag.log:\n%1")
                       .arg(diagPath);
        }
        break;
    case kvp::ErrorCode::InternalError:
        title = trUi("Внутренняя ошибка ядра", "Internal Core Error");
        if (hasLastConnectAttempt_ && connState_ == kvp::ConnectionState::Handshaking) {
            hint = trUi("Цель: %1 | Header Masking: %2\nПроверьте профиль Ed25519, Server PK, длину инвайт-кода/пароля и доступность сети.",
                        "Target: %1 | Header Masking: %2\nCheck your Ed25519 identity, Server PK, invite code/password length, and network connectivity.")
                       .arg(lastConnectTarget_,
                            lastConnectHeaderMasking_
                                ? trUi("Включён", "Enabled")
                                : trUi("Выключен", "Disabled"));
        }
        break;
    default:
        break;
    }

    const QString reasonText = details.trimmed().isEmpty()
        ? trUi("Неизвестная ошибка (код %1)", "Unknown error (code %1)").arg(static_cast<int>(code))
        : details;

    statusBar()->showMessage(QStringLiteral("%1: %2").arg(title, reasonText), 8000);

    QWidget* boxParent = activeSettingsDlg_ ? static_cast<QWidget*>(activeSettingsDlg_)
                                            : static_cast<QWidget*>(this);
    QMessageBox box(QMessageBox::Warning,
                    title,
                    trUi("Причина: %1", "Reason: %1").arg(reasonText),
                    QMessageBox::Ok,
                    boxParent);
    if (!hint.isEmpty()) {
        box.setInformativeText(hint);
    }
    localizeMessageBox(box);
    box.setTextInteractionFlags(Qt::TextSelectableByMouse);
    box.exec();
}

void MainWindow::onServerWelcome(quint32 selfUserId, quint64 selfPermissions) {
    selfUserId_ = selfUserId;
    roomTree_->setSelfInfo(selfUserId, selfPermissions);
}

void MainWindow::onRoomListUpdated(std::vector<kvp::RoomInfo> rooms) {
    roomTree_->setRooms(rooms);
    if (currentRoomId_ != 0) {
        const QString resolved = resolveRoomName(currentRoomId_);
        if (resolved != currentRoomName_) {
            currentRoomName_ = resolved;
            updateChatPanelHeader();
        }
    }
}

void MainWindow::onUserListUpdated(std::vector<kvp::UserInfo> users) {
    roomTree_->setUsers(users);
    if (overlay_) {
        overlay_->setUsers(users);
    }
    for (const auto& u : users) {
        if (u.isSelf || (selfUserId_ != 0 && u.id == selfUserId_)) {
            handleSelfRoomTransition(u.roomId);
            break;
        }
    }
}

void MainWindow::onUserJoined(kvp::UserInfo user) {
    roomTree_->upsertUser(user);
    if (overlay_) {
        overlay_->setUsers(roomTree_->users());
    }
    if (user.isSelf || (selfUserId_ != 0 && user.id == selfUserId_)) {
        handleSelfRoomTransition(user.roomId);
    }
}

void MainWindow::onUserLeft(quint32 userId) {
    roomTree_->removeUser(userId);
    if (overlay_) {
        overlay_->setUsers(roomTree_->users());
    }
}

void MainWindow::onUserUpdated(kvp::UserInfo user) {
    roomTree_->upsertUser(user);
    if (user.isSelf || (selfUserId_ != 0 && user.id == selfUserId_)) {
        nickLabel_->setText(QString::fromStdString(user.nickname));
        handleSelfRoomTransition(user.roomId);
    }
    if (overlay_) {
        overlay_->setUsers(roomTree_->users());
    }
}

void MainWindow::onUserSpeakingChanged(quint32 userId, bool isSpeaking, kvp::RadioPreset preset) {
    roomTree_->setUserSpeaking(userId, isSpeaking, preset);
    if (overlay_) {
        overlay_->updateSpeaking(userId, isSpeaking, preset);
    }
    if (selfUserId_ != 0 && userId == selfUserId_) {
        selfSpeaking_ = isSpeaking;
        updateLocalTxBadge();
    }
}

void MainWindow::onChatMessageReceived(kvp::ChatMessage msg) {
    ChatEntry entry;
    entry.kind = msg.isSystem ? ChatEntry::Kind::SystemEvent : ChatEntry::Kind::UserMessage;
    entry.senderId = msg.senderId;
    entry.senderNick = QString::fromUtf8(msg.senderNick.data(), static_cast<qsizetype>(msg.senderNick.size()));
    entry.text = QString::fromUtf8(msg.text.data(), static_cast<qsizetype>(msg.text.size()));
    entry.systemEvent = msg.systemEvent;
    entry.timestampMs = msg.timestampMs;
    entry.isSelf = (!msg.isSystem && selfUserId_ != 0 && msg.senderId == selfUserId_);

    appendChatEntry(entry);

    if (overlay_ && prefs_.overlayEnabled && prefs_.overlayShowChatMessages) {
        overlay_->addChatMessage(msg, selfUserId_);
    }
}

void MainWindow::onInputLevelMeter(float rmsDb, bool vadTriggered) {
    if (micMeter_) {
        micMeter_->setLevel(rmsDb, vadTriggered);
    }
    if (vadTriggered_ != vadTriggered) {
        vadTriggered_ = vadTriggered;
        if (isVisible()) {
            updateLocalTxBadge();
        }
    }
}

void MainWindow::onTelemetryUpdated(kvp::NetworkTelemetry t) {
    lastTelemetry_ = t;
    if (!isVisible()) {
        pendingTelemetry_ = t;
        return;
    }
    applyTelemetryToUi(t);
}

void MainWindow::applyTelemetryToUi(const kvp::NetworkTelemetry& t) {
    lastTelemetry_ = t;
    rttLabel_->setText(trUi("RTT: %1 мс", "RTT: %1 ms").arg(t.rttMs));
    lossLabel_->setText(trUi("Потери: %1/%2%", "Loss: %1/%2%")
                            .arg(static_cast<double>(t.txLossPercent), 0, 'f', 1)
                            .arg(static_cast<double>(t.rxLossPercent), 0, 'f', 1));
    bitrateLabel_->setText(QStringLiteral("%1 kbps").arg(t.currentBitrateBps / 1000));
    updateAntiLossBadge(t.antiLossLevel);
}

void MainWindow::updateAntiLossBadge(kvp::AntiLossLevel level) {
    if (lastAntiLossLevel_.has_value() && *lastAntiLossLevel_ == level) {
        return;
    }
    lastAntiLossLevel_ = level;
    switch (level) {
    case kvp::AntiLossLevel::Normal:
        antiLossBadge_->setText(QStringLiteral("Normal"));
        antiLossBadge_->setStyleSheet(QStringLiteral("color: #22C55E; border-color: #22C55E;"));
        break;
    case kvp::AntiLossLevel::OpusFEC:
        antiLossBadge_->setText(QStringLiteral("Opus FEC"));
        antiLossBadge_->setStyleSheet(QStringLiteral("color: #F59E0B; border-color: #F59E0B;"));
        break;
    case kvp::AntiLossLevel::Piggyback:
        antiLossBadge_->setText(QStringLiteral("Piggyback"));
        antiLossBadge_->setStyleSheet(QStringLiteral("color: #EF4444; border-color: #EF4444;"));
        break;
    }
}

void MainWindow::updateLocalTxBadge() {
    if (!txModeBadge_) {
        return;
    }
    QString text;
    int visualState = 0; // 0 = idle, 1 = active green, 2 = muted red
    if (deafened_) {
        text = QStringLiteral("DEAF");
        visualState = 2;
    } else if (selfMuted_) {
        text = QStringLiteral("MUTE");
        visualState = 2;
    } else if (whisperHold_) {
        text = QStringLiteral("WHISPER TX");
        visualState = 1;
    } else if (pttHold_) {
        text = QStringLiteral("PTT TX");
        visualState = 1;
    } else if (selfSpeaking_) {
        text = (activationMode_ == kvp::ActivationMode::PushToTalk)
            ? QStringLiteral("PTT TX")
            : QStringLiteral("VAD TX");
        visualState = 1;
    } else if (activationMode_ == kvp::ActivationMode::PushToTalk) {
        const QString keyTxt = prefs_.pttHotkey.isValid()
            ? prefs_.pttHotkey.displayText()
            : QStringLiteral("—");
        text = QStringLiteral("PTT [%1]").arg(keyTxt);
        visualState = 0;
    } else {
        if (vadTriggered_) {
            text = QStringLiteral("VAD TX");
            visualState = 1;
        } else {
            text = QStringLiteral("VAD");
            visualState = 0;
        }
    }

    if (txModeBadge_->text() != text) {
        txModeBadge_->setText(text);
    }
    if (visualState != lastTxBadgeVisualState_) {
        lastTxBadgeVisualState_ = visualState;
        if (visualState == 2) {
            txModeBadge_->setStyleSheet(QStringLiteral("color: #EF4444; border-color: #EF4444;"));
        } else if (visualState == 1) {
            txModeBadge_->setStyleSheet(QStringLiteral("color: #22C55E; border-color: #22C55E;"));
        } else {
            txModeBadge_->setStyleSheet(QStringLiteral("color: #8B95A7; border-color: #2D3343;"));
        }
    }
}

void MainWindow::syncUiFromAudioSettings(const kvp::AudioSettings& audio) {
    activationMode_ = audio.activationMode;
    if (micMeter_) {
        micMeter_->setThresholdDb(audio.vadThresholdDb);
        micMeter_->setMuted(selfMuted_ || deafened_);
    }
    if (radioPresetCombo_) {
        const int pIdx = radioPresetCombo_->findData(static_cast<int>(audio.outgoingRadioPreset));
        if (pIdx >= 0 && radioPresetCombo_->currentIndex() != pIdx) {
            const QSignalBlocker blocker(radioPresetCombo_);
            radioPresetCombo_->setCurrentIndex(pIdx);
        }
    }
    updateLocalTxBadge();
}

void MainWindow::onInviteCreated(QString fullInviteUrl) {
    QMessageBox box(this);
    box.setWindowTitle(trUi("Инвайт-ссылка создана", "Invite Link Created"));
    box.setText(trUi("Ссылка приглашения kvp:// готова:", "Your kvp:// invite link is ready:"));
    box.setInformativeText(fullInviteUrl);
    QPushButton* copyBtn = box.addButton(trUi("Копировать", "Copy"), QMessageBox::ActionRole);
    box.addButton(QMessageBox::Ok);
    localizeMessageBox(box);
    box.exec();
    if (box.clickedButton() == copyBtn && QApplication::clipboard()) {
        QApplication::clipboard()->setText(fullInviteUrl);
    }
}

void MainWindow::onAudioDevicesChanged() {
    if (activeSettingsDlg_) {
        activeSettingsDlg_->refreshAudioDevices();
    }
}

void MainWindow::onHotkeyHoldChanged(kvp::input::HotkeyAction action, bool active) {
    if (!engine_) return;
    if (action == kvp::input::HotkeyAction::PushToTalk) {
        pttHold_ = active;
        engine_->setPushToTalkActive(pttHold_ || whisperHold_);
    } else if (action == kvp::input::HotkeyAction::Whisper) {
        whisperHold_ = active;
        if (active && prefs_.whisperTargetRoomId != 0) {
            engine_->setWhisperTargetRoom(prefs_.whisperTargetRoomId);
            engine_->setPushToTalkActive(true);
        } else {
            engine_->setWhisperTargetRoom(std::nullopt);
            engine_->setPushToTalkActive(pttHold_);
        }
    }
    updateLocalTxBadge();
    if (overlay_) {
        overlay_->setLocalStatus(selfMuted_, deafened_, pttHold_, whisperHold_);
    }
}

void MainWindow::onHotkeyTriggered(kvp::input::HotkeyAction action) {
    if (action == kvp::input::HotkeyAction::ToggleMute) {
        muteBtn_->toggle();
    } else if (action == kvp::input::HotkeyAction::ToggleDeafen) {
        deafenBtn_->toggle();
    } else if (action == kvp::input::HotkeyAction::CycleRadioPreset) {
        const int next = (radioPresetCombo_->currentIndex() + 1) % radioPresetCombo_->count();
        radioPresetCombo_->setCurrentIndex(next);
    }
}

void MainWindow::refreshBookmarksCombo() {
    const QString prevBookmarkId = serverCombo_->currentData().toString();
    serverCombo_->clear();
    for (const auto& bm : bookmarks_) {
        QString label = QStringLiteral("%1 (%2)").arg(bm.name, formatHostPort(bm.host, bm.port));
        if (bm.enableHeaderMasking) {
            label += QStringLiteral(" [mask]");
        }
        serverCombo_->addItem(label, bm.id);
    }
    if (bookmarks_.empty()) {
        serverCombo_->setPlaceholderText(trUi("Нет сохранённых серверов", "No saved servers"));
        serverCombo_->setCurrentIndex(-1);
        serverCombo_->setToolTip(
            trUi("Вставьте ссылку kvp://... справа или добавьте сервер в Настройках → «Профиль и серверы».",
                 "Paste a kvp://... link on the right or add a server in Settings → \"Profile & Servers\"."));
    } else {
        serverCombo_->setPlaceholderText(trUi("Сервер не выбран", "No server selected"));
        const int prevIdx = prevBookmarkId.isEmpty() ? -1 : serverCombo_->findData(prevBookmarkId);
        serverCombo_->setCurrentIndex(prevIdx);
        serverCombo_->setToolTip(QString());
    }
}

void MainWindow::refreshSelfProfileLabels() {
    if (!engine_) return;
    const auto id = engine_->getIdentity();
    nickLabel_->setText(id.nickname.empty()
                            ? trUi("Не задан", "Not set")
                            : QString::fromStdString(id.nickname));
    fingerprintLabel_->setText(id.pubKeyFingerprintHex.empty()
                                   ? QStringLiteral("----:----")
                                   : QString::fromStdString(id.pubKeyFingerprintHex));
}

void MainWindow::updateStatusBadge(kvp::ConnectionState state) {
    switch (state) {
    case kvp::ConnectionState::Disconnected:
        statusBadge_->setText(trUi("Отключён", "Disconnected"));
        statusBadge_->setStyleSheet(QStringLiteral("color: #8B95A7; border-color: #2D3343;"));
        break;
    case kvp::ConnectionState::Handshaking:
        statusBadge_->setText(trUi("Хендшейк...", "Handshaking..."));
        statusBadge_->setStyleSheet(QStringLiteral("color: #F59E0B; border-color: #F59E0B;"));
        break;
    case kvp::ConnectionState::Connected:
        statusBadge_->setText(trUi("Подключён", "Connected"));
        statusBadge_->setStyleSheet(QStringLiteral("color: #22C55E; border-color: #22C55E;"));
        break;
    case kvp::ConnectionState::Reconnecting:
        statusBadge_->setText(trUi("Переподключение", "Reconnecting"));
        statusBadge_->setStyleSheet(QStringLiteral("color: #F59E0B; border-color: #F59E0B;"));
        break;
    case kvp::ConnectionState::Roaming:
        statusBadge_->setText(trUi("Роуминг...", "Roaming..."));
        statusBadge_->setStyleSheet(QStringLiteral("color: #3B82F6; border-color: #3B82F6;"));
        break;
    }
}

void MainWindow::syncHotkeysFromPrefs() {
    hotkeys_->setBinding(kvp::input::HotkeyAction::PushToTalk, prefs_.pttHotkey);
    hotkeys_->setBinding(kvp::input::HotkeyAction::Whisper, prefs_.whisperHotkey);
    hotkeys_->setBinding(kvp::input::HotkeyAction::ToggleMute, prefs_.muteHotkey);
    hotkeys_->setBinding(kvp::input::HotkeyAction::ToggleDeafen, prefs_.deafenHotkey);
    hotkeys_->setBinding(kvp::input::HotkeyAction::CycleRadioPreset, prefs_.cycleRadioHotkey);
}

void MainWindow::updateTrayState() {
    if (!trayIcon_) return;
    if (deafened_) {
        trayIcon_->setIcon(QIcon(QStringLiteral(":/kvp/tray_deafened.png")));
        trayIcon_->setToolTip(QStringLiteral("Kestrel Voice — Deafen"));
    } else if (selfMuted_) {
        trayIcon_->setIcon(QIcon(QStringLiteral(":/kvp/tray_muted.png")));
        trayIcon_->setToolTip(QStringLiteral("Kestrel Voice — Muted"));
    } else if (connState_ == kvp::ConnectionState::Connected) {
        trayIcon_->setIcon(QIcon(QStringLiteral(":/kvp/tray_connected.png")));
        trayIcon_->setToolTip(trUi("Kestrel Voice — Подключён", "Kestrel Voice — Connected"));
    } else {
        trayIcon_->setIcon(QIcon(QStringLiteral(":/kvp/tray_disconnected.png")));
        trayIcon_->setToolTip(trUi("Kestrel Voice — Отключён", "Kestrel Voice — Disconnected"));
    }
}

QString MainWindow::resolveRoomName(uint32_t roomId) const {
    if (roomId == 0) {
        return {};
    }
    if (roomTree_) {
        for (const auto& r : roomTree_->rooms()) {
            if (r.id == roomId) {
                return QString::fromUtf8(r.name.data(), static_cast<qsizetype>(r.name.size()));
            }
        }
    }
    return QStringLiteral("#%1").arg(roomId);
}

void MainWindow::handleSelfRoomTransition(uint32_t newRoomId) {
    if (newRoomId == 0 || newRoomId == currentRoomId_) {
        return;
    }
    const QString prevName = currentRoomName_;
    const uint32_t prevId = currentRoomId_;
    const QString nextName = resolveRoomName(newRoomId);

    currentRoomId_ = newRoomId;
    currentRoomName_ = nextName;
    updateChatPanelHeader();

    ChatEntry divider;
    divider.timestampMs = static_cast<uint64_t>(QDateTime::currentMSecsSinceEpoch());
    if (prevId == 0) {
        divider.kind = ChatEntry::Kind::DividerRoomJoined;
        divider.text = nextName;
    } else {
        divider.kind = ChatEntry::Kind::DividerRoomSwitched;
        divider.auxText = prevName.isEmpty() ? resolveRoomName(prevId) : prevName;
        divider.text = nextName;
    }
    appendChatEntry(divider);
}

void MainWindow::updateChatPanelHeader() {
    if (!chatTitleLabel_) {
        return;
    }
    const bool activeConn = (connState_ == kvp::ConnectionState::Connected ||
                             connState_ == kvp::ConnectionState::Roaming);
    if (activeConn && !currentRoomName_.isEmpty()) {
        chatTitleLabel_->setText(
            trUi("Чат — %1", "Chat — %1").arg(currentRoomName_));
    } else {
        chatTitleLabel_->setText(trUi("Чат комнаты", "Room Chat"));
    }
}

void MainWindow::updateChatInputAvailability() {
    if (!chatInput_ || !chatSendBtn_) {
        return;
    }
    const bool canSendState = (connState_ == kvp::ConnectionState::Connected ||
                               connState_ == kvp::ConnectionState::Roaming);
    chatInput_->setEnabled(canSendState);
    if (canSendState) {
        chatInput_->setPlaceholderText(
            trUi("Написать в чат комнаты (Enter — отправить)...",
                 "Message room chat (Enter to send)..."));
    } else {
        chatInput_->setPlaceholderText(
            trUi("Подключитесь к серверу, чтобы писать в чат",
                 "Connect to a server to send chat messages"));
    }

    const QString text = chatInput_->text();
    const bool nonEmpty = !text.trimmed().isEmpty();
    const bool withinLimit = (static_cast<size_t>(text.toUtf8().size()) <= kvp::kMaxChatMessageBytes);
    chatSendBtn_->setEnabled(canSendState && nonEmpty && withinLimit);
}

void MainWindow::updateChatByteCounter() {
    if (!chatByteLabel_ || !chatInput_) {
        return;
    }
    const qsizetype bytes = chatInput_->text().toUtf8().size();
    chatByteLabel_->setText(QStringLiteral("%1/%2").arg(bytes).arg(kvp::kMaxChatMessageBytes));
    if (static_cast<size_t>(bytes) > kvp::kMaxChatMessageBytes) {
        chatByteLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-weight: 600;"));
    } else if (static_cast<size_t>(bytes) > (kvp::kMaxChatMessageBytes * 4 / 5)) {
        chatByteLabel_->setStyleSheet(QStringLiteral("color: #F59E0B;"));
    } else {
        chatByteLabel_->setStyleSheet(QString());
    }
}

void MainWindow::appendChatEntry(const ChatEntry& entry, bool forceScrollToBottom) {
    if (!chatView_) {
        return;
    }

    QScrollBar* sb = chatView_->verticalScrollBar();
    const bool wasAtBottom = !sb || sb->maximum() <= 0 || sb->value() >= (sb->maximum() - 6);
    const int prevScrollVal = sb ? sb->value() : 0;

    const bool isFirstBlock = chatHistory_.empty();
    chatHistory_.push_back(entry);

    QTextDocument* doc = chatView_->document();
    if (chatHistory_.size() > kMaxChatHistory) {
        chatHistory_.pop_front();
        if (doc && doc->blockCount() > 1) {
            const QTextBlock nextBlock = doc->begin().next();
            const QTextBlockFormat preservedFmt = nextBlock.blockFormat();
            QTextCursor delCursor(doc);
            delCursor.movePosition(QTextCursor::Start);
            delCursor.movePosition(QTextCursor::NextBlock, QTextCursor::KeepAnchor);
            delCursor.removeSelectedText();
            QTextCursor fixCursor(doc);
            fixCursor.movePosition(QTextCursor::Start);
            fixCursor.setBlockFormat(preservedFmt);
        }
    }

    insertChatEntryIntoDocument(entry, isFirstBlock);

    if (sb) {
        if (wasAtBottom || forceScrollToBottom) {
            sb->setValue(sb->maximum());
            chatAutoScrollPending_ = !isVisible();
        } else {
            sb->setValue(std::clamp(prevScrollVal, 0, sb->maximum()));
        }
    }
}

void MainWindow::insertChatEntryIntoDocument(const ChatEntry& entry, bool isFirstBlock) {
    if (!chatView_) {
        return;
    }

    QTextDocument* doc = chatView_->document();
    QTextCursor cursor(doc);
    cursor.movePosition(QTextCursor::End);

    QTextBlockFormat blockFmt;
    blockFmt.setTopMargin(2);
    blockFmt.setBottomMargin(2);
    blockFmt.setLeftMargin(4);
    blockFmt.setRightMargin(4);

    QString html;
    const QString ts = formatChatTimestamp(entry.timestampMs);

    switch (entry.kind) {
    case ChatEntry::Kind::UserMessage: {
        const QString nick = entry.senderNick.isEmpty()
            ? QStringLiteral("User #%1").arg(entry.senderId)
            : entry.senderNick;
        const QString nickColor = entry.isSelf ? QStringLiteral("#60A5FA") : QStringLiteral("#93C5FD");
        html = QStringLiteral(
                   "<span style=\"color:#64748B;\">[%1]</span> "
                   "<span style=\"color:%2; font-weight:600;\">%3:</span> "
                   "<span style=\"color:#E6EAF2;\">%4</span>")
                   .arg(ts,
                        nickColor,
                        nick.toHtmlEscaped(),
                        escapeAndFormatChatBody(entry.text));
        break;
    }
    case ChatEntry::Kind::SystemEvent: {
        const QString sysText = formatSystemEventText(entry.systemEvent, entry.text);
        blockFmt.setBackground(QColor(0x16, 0x1A, 0x22));
        blockFmt.setTopMargin(3);
        blockFmt.setBottomMargin(3);
        blockFmt.setLeftMargin(6);
        blockFmt.setRightMargin(6);
        html = QStringLiteral(
                   "<span style=\"color:#64748B;\">[%1]</span> "
                   "<span style=\"color:#60A5FA;\">•</span> "
                   "<span style=\"color:#8B95A7; font-style:italic;\">%2</span>")
                   .arg(ts, escapeAndFormatChatBody(sysText));
        break;
    }
    case ChatEntry::Kind::LocalNotice: {
        blockFmt.setBackground(QColor(0x23, 0x1B, 0x16));
        blockFmt.setTopMargin(3);
        blockFmt.setBottomMargin(3);
        blockFmt.setLeftMargin(6);
        blockFmt.setRightMargin(6);
        html = QStringLiteral(
                   "<span style=\"color:#64748B;\">[%1]</span> "
                   "<span style=\"color:#F59E0B; font-weight:600;\">!</span> "
                   "<span style=\"color:#FCD34D;\">%2</span>")
                   .arg(ts, escapeAndFormatChatBody(entry.text));
        break;
    }
    case ChatEntry::Kind::DividerRoomJoined:
    case ChatEntry::Kind::DividerRoomSwitched:
    case ChatEntry::Kind::DividerDisconnected:
    case ChatEntry::Kind::DividerReconnecting:
    case ChatEntry::Kind::DividerRoaming: {
        blockFmt.setAlignment(Qt::AlignHCenter);
        blockFmt.setBackground(QColor(0x1A, 0x20, 0x2C));
        blockFmt.setTopMargin(5);
        blockFmt.setBottomMargin(5);
        blockFmt.setLeftMargin(8);
        blockFmt.setRightMargin(8);

        QString label;
        QString textColor = QStringLiteral("#94A3B8");
        if (entry.kind == ChatEntry::Kind::DividerRoomJoined) {
            label = trUi("Подключено к комнате: %1", "Joined room: %1")
                        .arg(entry.text.toHtmlEscaped());
            textColor = QStringLiteral("#60A5FA");
        } else if (entry.kind == ChatEntry::Kind::DividerRoomSwitched) {
            label = trUi("Переход в комнату: %1 → %2", "Room changed: %1 → %2")
                        .arg(entry.auxText.toHtmlEscaped(), entry.text.toHtmlEscaped());
            textColor = QStringLiteral("#60A5FA");
        } else if (entry.kind == ChatEntry::Kind::DividerDisconnected) {
            label = trUi("Отключено от сервера", "Disconnected from server");
            textColor = QStringLiteral("#F87171");
        } else if (entry.kind == ChatEntry::Kind::DividerReconnecting) {
            label = trUi("Переподключение к серверу...", "Reconnecting to server...");
            textColor = QStringLiteral("#FBBF24");
        } else {
            label = trUi("Роуминг соединения...", "Connection roaming...");
            textColor = QStringLiteral("#60A5FA");
        }

        html = QStringLiteral(
                   "<span style=\"color:#64748B;\">── [%1]</span> "
                   "<span style=\"color:%2; font-weight:600;\">%3</span> "
                   "<span style=\"color:#64748B;\">──</span>")
                   .arg(ts, textColor, label);
        break;
    }
    }

    if (!isFirstBlock) {
        cursor.insertBlock(blockFmt);
    } else {
        cursor.setBlockFormat(blockFmt);
    }
    cursor.setCharFormat(QTextCharFormat{});
    cursor.insertHtml(html);
}

void MainWindow::rebuildChatView() {
    if (!chatView_) {
        return;
    }
    QScrollBar* sb = chatView_->verticalScrollBar();
    const bool wasAtBottom = !sb || sb->maximum() <= 0 || sb->value() >= (sb->maximum() - 6);
    const int prevVal = sb ? sb->value() : 0;

    chatView_->clear();
    for (size_t i = 0; i < chatHistory_.size(); ++i) {
        insertChatEntryIntoDocument(chatHistory_[i], i == 0);
    }

    if (sb) {
        if (wasAtBottom) {
            sb->setValue(sb->maximum());
        } else {
            sb->setValue(std::clamp(prevVal, 0, sb->maximum()));
        }
    }
}

} // namespace kvp::ui
