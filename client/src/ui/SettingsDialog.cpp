#include "ui/SettingsDialog.h"
#include "ui/IdentityWizardDialog.h"
#include "ui/ThemeHelper.h"
#include "ui/UiLocalization.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPainter>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QSlider>
#include <QSpinBox>
#include <QTabWidget>
#include <QUuid>
#include <QVBoxLayout>

#include <algorithm>

namespace kvp::ui {

// -----------------------------------------------------------------------------
// VadMeterWidget
// -----------------------------------------------------------------------------

VadMeterWidget::VadMeterWidget(QWidget* parent)
    : QWidget(parent) {
    setMinimumHeight(22);
}

void VadMeterWidget::setLevel(float rmsDb, bool triggered) {
    const float clamped = std::clamp(rmsDb, -60.0f, 0.0f);
    if (rmsDb_ == clamped && triggered_ == triggered) {
        return;
    }
    rmsDb_ = clamped;
    triggered_ = triggered;
    if (isVisible()) {
        update();
    }
}

void VadMeterWidget::setThresholdDb(float thresholdDb) {
    const float clamped = std::clamp(thresholdDb, -60.0f, 0.0f);
    if (thresholdDb_ == clamped) {
        return;
    }
    thresholdDb_ = clamped;
    if (isVisible()) {
        update();
    }
}

void VadMeterWidget::setMuted(bool muted) {
    if (muted_ == muted) {
        return;
    }
    muted_ = muted;
    if (isVisible()) {
        update();
    }
}

void VadMeterWidget::setCompactMode(bool compact) {
    compact_ = compact;
    if (compact_) {
        setMinimumSize(120, 20);
        setMaximumHeight(22);
    } else {
        setMinimumSize(0, 22);
        setMaximumHeight(QWIDGETSIZE_MAX);
    }
    updateGeometry();
}

void VadMeterWidget::paintEvent(QPaintEvent* /*event*/) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    const QRect r = rect().adjusted(1, 1, -1, -1);
    const bool active = !muted_ && triggered_;
    const QColor borderColor = muted_
        ? QColor(0xEF, 0x44, 0x44)
        : (active ? QColor(0x22, 0xC5, 0x5E) : QColor(0x2D, 0x33, 0x43));

    p.setBrush(QColor(0x0F, 0x11, 0x15));
    p.setPen(QPen(borderColor, active ? 1.5 : 1.0));
    p.drawRoundedRect(r, 5, 5);

    const float normLevel = (rmsDb_ + 60.0f) / 60.0f;
    const int fillW = static_cast<int>(normLevel * static_cast<float>(std::max(0, r.width() - 4)));
    if (fillW > 0) {
        const QRect fillRect(r.left() + 2, r.top() + 2, fillW, std::max(0, r.height() - 4));
        const QColor fillColor = muted_
            ? QColor(0x64, 0x74, 0x8B)
            : (active ? QColor(0x22, 0xC5, 0x5E) : QColor(0x3B, 0x82, 0xF6));
        p.setBrush(fillColor);
        p.setPen(Qt::NoPen);
        p.drawRoundedRect(fillRect, 3, 3);
    }

    const float normThresh = (thresholdDb_ + 60.0f) / 60.0f;
    const int tx = r.left() + 2 + static_cast<int>(normThresh * static_cast<float>(std::max(0, r.width() - 4)));
    p.setPen(QPen(QColor(0xF5, 0x9E, 0x0B), 2.0));
    p.drawLine(tx, r.top() + 1, tx, r.bottom() - 1);

    QFont f = font();
    f.setPointSize(compact_ ? 8 : 9);
    if (active) {
        f.setBold(true);
    }
    p.setFont(f);

    if (r.width() >= 180) {
        p.setPen(muted_ ? QColor(0xEF, 0x44, 0x44)
                        : (active ? QColor(0x22, 0xC5, 0x5E) : QColor(0x8B, 0x95, 0xA7)));
        const QString stateTxt = muted_
            ? QStringLiteral("MUTE")
            : (active ? trUi("VAD: АКТИВЕН", "VAD: ACTIVE") : trUi("Тишина", "Silence"));
        p.drawText(r.adjusted(8, 0, -6, 0), Qt::AlignVCenter | Qt::AlignLeft, stateTxt);
    }

    p.setPen(QColor(0xE6, 0xEA, 0xF2));
    p.drawText(r.adjusted(6, 0, -6, 0), Qt::AlignVCenter | Qt::AlignRight,
               muted_ ? QStringLiteral("MUTE") : QStringLiteral("%1 dB").arg(static_cast<int>(rmsDb_)));
}

// -----------------------------------------------------------------------------
// HotkeyCaptureButton
// -----------------------------------------------------------------------------

HotkeyCaptureButton::HotkeyCaptureButton(QWidget* parent)
    : QPushButton(parent) {
    setMinimumWidth(190);
    setFocusPolicy(Qt::StrongFocus);
    updateLabel();
}

void HotkeyCaptureButton::setBinding(const kvp::input::HotkeyBinding& binding) {
    binding_ = binding;
    capturing_ = false;
    pendingModKey_ = 0;
    pendingModNativeVk_ = 0;
    updateLabel();
}

void HotkeyCaptureButton::retranslateUi() {
    updateLabel();
}

void HotkeyCaptureButton::mousePressEvent(QMouseEvent* event) {
    if (!capturing_) {
        if (event->button() == Qt::LeftButton) {
            capturing_ = true;
            pendingModKey_ = 0;
            pendingModNativeVk_ = 0;
            setFocus();
            updateLabel();
            event->accept();
            return;
        }
        QPushButton::mousePressEvent(event);
        return;
    }

    if (event->button() == Qt::XButton1 ||
        event->button() == Qt::XButton2 ||
        event->button() == Qt::MiddleButton) {
        const auto next = kvp::input::HotkeyBinding::fromQtMouseButton(
            event->button(), event->modifiers());
        if (next.isValid()) {
            binding_ = next;
            capturing_ = false;
            pendingModKey_ = 0;
            pendingModNativeVk_ = 0;
            updateLabel();
            emit bindingChanged(binding_);
        }
        event->accept();
        return;
    }

    if (event->button() == Qt::RightButton) {
        capturing_ = false;
        pendingModKey_ = 0;
        pendingModNativeVk_ = 0;
        updateLabel();
        event->accept();
        return;
    }
}

void HotkeyCaptureButton::keyPressEvent(QKeyEvent* event) {
    if (!capturing_) {
        QPushButton::keyPressEvent(event);
        return;
    }
    if (event->isAutoRepeat()) {
        event->accept();
        return;
    }
    if (event->key() == Qt::Key_Escape) {
        capturing_ = false;
        pendingModKey_ = 0;
        pendingModNativeVk_ = 0;
        updateLabel();
        event->accept();
        return;
    }
    if (event->key() == Qt::Key_Shift ||
        event->key() == Qt::Key_Control ||
        event->key() == Qt::Key_Alt) {
        pendingModKey_ = event->key();
        pendingModNativeVk_ = static_cast<uint32_t>(event->nativeVirtualKey());
        event->accept();
        return;
    }

    pendingModKey_ = 0;
    pendingModNativeVk_ = 0;
    const auto next = kvp::input::HotkeyBinding::fromQtKey(
        event->key(), event->modifiers(), static_cast<uint32_t>(event->nativeVirtualKey()));
    if (next.isValid()) {
        binding_ = next;
        capturing_ = false;
        updateLabel();
        emit bindingChanged(binding_);
    }
    event->accept();
}

void HotkeyCaptureButton::keyReleaseEvent(QKeyEvent* event) {
    if (!capturing_ || event->isAutoRepeat()) {
        QPushButton::keyReleaseEvent(event);
        return;
    }
    if (pendingModKey_ != 0 && event->key() == pendingModKey_) {
        const auto next = kvp::input::HotkeyBinding::fromQtKey(
            pendingModKey_, Qt::NoModifier, pendingModNativeVk_);
        pendingModKey_ = 0;
        pendingModNativeVk_ = 0;
        if (next.isValid()) {
            binding_ = next;
            capturing_ = false;
            updateLabel();
            emit bindingChanged(binding_);
        }
        event->accept();
        return;
    }
    QPushButton::keyReleaseEvent(event);
}

void HotkeyCaptureButton::focusOutEvent(QFocusEvent* event) {
    if (capturing_) {
        capturing_ = false;
        pendingModKey_ = 0;
        pendingModNativeVk_ = 0;
        updateLabel();
    }
    QPushButton::focusOutEvent(event);
}

void HotkeyCaptureButton::updateLabel() {
    if (capturing_) {
        setText(trUi("Нажмите клавишу / XButton...", "Press key / XButton..."));
        setStyleSheet(QStringLiteral("border-color: #3B82F6; color: #3B82F6;"));
    } else {
        setText(binding_.displayText());
        setStyleSheet(QString());
    }
}

// -----------------------------------------------------------------------------
// SettingsDialog
// -----------------------------------------------------------------------------

SettingsDialog::SettingsDialog(kvp::IVoiceCoreEngine* engine,
                               const UiPreferences& prefs,
                               const std::vector<ServerBookmark>& bookmarks,
                               const std::vector<kvp::RoomInfo>& currentRooms,
                               QWidget* parent)
    : QDialog(parent)
    , engine_(engine)
    , audio_(engine ? engine->getAudioSettings() : kvp::AudioSettings{})
    , appliedAudio_(audio_)
    , prefs_(prefs)
    , bookmarks_(bookmarks)
    , rooms_(currentRooms) {
    setWindowIcon(buildAppIcon());
    setMinimumSize(680, 560);
    setModal(true);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(14, 14, 14, 14);
    root->setSpacing(12);

    tabs_ = new QTabWidget(this);
    tabs_->addTab(createAudioRadioTab(), QString());
    tabs_->addTab(createHotkeysTab(), QString());
    tabs_->addTab(createProfileServersTab(), QString());
    tabs_->addTab(createAppearanceNetworkTab(), QString());
    root->addWidget(tabs_, 1);

    auto* btnRow = new QHBoxLayout();
    btnRow->addStretch(1);
    applyBtn_ = new QPushButton(this);
    cancelBtn_ = new QPushButton(this);
    okBtn_ = new QPushButton(this);
    okBtn_->setObjectName(QStringLiteral("primaryButton"));
    btnRow->addWidget(applyBtn_);
    btnRow->addWidget(cancelBtn_);
    btnRow->addWidget(okBtn_);
    root->addLayout(btnRow);

    addRetranslator([this]() {
        setWindowTitle(trUi("Kestrel Voice — Настройки", "Kestrel Voice — Settings"));
        tabs_->setTabText(0, trUi("Звук и рация", "Audio & Radio"));
        tabs_->setTabText(1, trUi("Клавиши", "Hotkeys"));
        tabs_->setTabText(2, trUi("Профиль и серверы", "Profile & Servers"));
        tabs_->setTabText(3, trUi("Внешний вид и сеть", "Appearance & Network"));
        applyBtn_->setText(trUi("Применить", "Apply"));
        cancelBtn_->setText(trUi("Отмена", "Cancel"));
        okBtn_->setText(trUi("ОК", "OK"));
    });

    connect(applyBtn_, &QPushButton::clicked, this, &SettingsDialog::onApplyClicked);
    connect(cancelBtn_, &QPushButton::clicked, this, &SettingsDialog::onCancelClicked);
    connect(okBtn_, &QPushButton::clicked, this, &SettingsDialog::onOkClicked);

    loadFromState();
    retranslateUi();
}

SettingsDialog::~SettingsDialog() {
    stopLoopbackIfActive();
}

void SettingsDialog::addRetranslator(std::function<void()> fn) {
    retranslators_.push_back(std::move(fn));
}

QLabel* SettingsDialog::makeTranslatableLabel(const char* ru, const char* en, QWidget* parent) {
    auto* lbl = new QLabel(parent);
    const QByteArray ruCopy(ru);
    const QByteArray enCopy(en);
    addRetranslator([lbl, ruCopy, enCopy]() {
        lbl->setText(trUi(ruCopy.constData(), enCopy.constData()));
    });
    return lbl;
}

void SettingsDialog::retranslateUi() {
    for (const auto& fn : retranslators_) {
        if (fn) {
            fn();
        }
    }
    refreshAudioDevices();
    refreshIdentityInfo();
    updateLoopbackButtonText();
    if (vadMeter_) vadMeter_->update();
    if (pttHotkeyBtn_) pttHotkeyBtn_->retranslateUi();
    if (whisperHotkeyBtn_) whisperHotkeyBtn_->retranslateUi();
    if (muteHotkeyBtn_) muteHotkeyBtn_->retranslateUi();
    if (deafenHotkeyBtn_) deafenHotkeyBtn_->retranslateUi();
    if (cycleRadioHotkeyBtn_) cycleRadioHotkeyBtn_->retranslateUi();
}

void SettingsDialog::updateLoopbackButtonText() {
    if (!loopbackBtn_) return;
    loopbackBtn_->setText(loopbackBtn_->isChecked()
                              ? trUi("Остановить тест (лупбэк)", "Stop Test (Loopback)")
                              : trUi("Проверить микрофон (лупбэк)", "Test Microphone (Loopback)"));
}

QWidget* SettingsDialog::createAudioRadioTab() {
    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    if (scroll->viewport()) {
        scroll->viewport()->setObjectName(QStringLiteral("settingsScrollViewport"));
        scroll->viewport()->setAttribute(Qt::WA_StyledBackground, true);
    }

    auto* container = new QWidget(scroll);
    container->setObjectName(QStringLiteral("settingsScrollContainer"));
    container->setAttribute(Qt::WA_StyledBackground, true);
    auto* layout = new QVBoxLayout(container);
    layout->setContentsMargins(12, 12, 12, 12);
    layout->setSpacing(10);

    // 1. Устройства
    auto* devGroup = new QGroupBox(container);
    auto* devForm = new QFormLayout(devGroup);
    inputDeviceCombo_ = new QComboBox(devGroup);
    outputDeviceCombo_ = new QComboBox(devGroup);
    devForm->addRow(makeTranslatableLabel("Микрофон (ввод):", "Microphone (input):", devGroup), inputDeviceCombo_);
    devForm->addRow(makeTranslatableLabel("Наушники / динамики (вывод):", "Headphones / speakers (output):", devGroup), outputDeviceCombo_);

    auto* refreshDevRow = new QHBoxLayout();
    auto* refreshDevBtn = new QPushButton(devGroup);
    refreshDevRow->addWidget(refreshDevBtn);
    refreshDevRow->addStretch(1);
    devForm->addRow(QString(), refreshDevRow);

    connect(refreshDevBtn, &QPushButton::clicked, this, [this]() {
        if (engine_) {
            engine_->refreshAudioDevices();
        }
        refreshAudioDevices();
    });

    connect(inputDeviceCombo_, qOverload<int>(&QComboBox::currentIndexChanged),
            this, [this](int) { applyAudioPreview(); });
    connect(outputDeviceCombo_, qOverload<int>(&QComboBox::currentIndexChanged),
            this, [this](int) { applyAudioPreview(); });

    auto* gainRow = new QHBoxLayout();
    inputGainSlider_ = new QSlider(Qt::Horizontal, devGroup);
    inputGainSlider_->setRange(-120, 240); // tenths of dB
    inputGainLabel_ = new QLabel(QStringLiteral("0.0 dB"), devGroup);
    inputGainLabel_->setMinimumWidth(62);
    gainRow->addWidget(inputGainSlider_, 1);
    gainRow->addWidget(inputGainLabel_);
    devForm->addRow(makeTranslatableLabel("Усиление микрофона:", "Microphone gain:", devGroup), gainRow);
    connect(inputGainSlider_, &QSlider::valueChanged, this, [this](int val) {
        inputGainLabel_->setText(QStringLiteral("%1 dB").arg(static_cast<double>(val) / 10.0, 0, 'f', 1));
        applyAudioPreview();
    });

    auto* masterRow = new QHBoxLayout();
    masterVolSlider_ = new QSlider(Qt::Horizontal, devGroup);
    masterVolSlider_->setRange(0, 200);
    masterVolLabel_ = new QLabel(QStringLiteral("100%"), devGroup);
    masterVolLabel_->setMinimumWidth(62);
    masterRow->addWidget(masterVolSlider_, 1);
    masterRow->addWidget(masterVolLabel_);
    devForm->addRow(makeTranslatableLabel("Общая громкость:", "Master volume:", devGroup), masterRow);
    connect(masterVolSlider_, &QSlider::valueChanged, this, [this](int val) {
        masterVolLabel_->setText(QStringLiteral("%1%").arg(val));
        applyAudioPreview();
    });
    layout->addWidget(devGroup);

    addRetranslator([devGroup, refreshDevBtn]() {
        devGroup->setTitle(trUi("Аудиоустройства", "Audio Devices"));
        refreshDevBtn->setText(trUi("Обновить устройства", "Refresh Devices"));
        refreshDevBtn->setToolTip(trUi(
            "Переинициализировать аудиоконтекст и перечитать список микрофонов и устройств вывода.",
            "Reinitialize the audio context and reload the list of input and output devices."));
    });

    // 2. Активация голоса (VAD / PTT) и шумоподавление
    auto* vadGroup = new QGroupBox(container);
    auto* vadForm = new QFormLayout(vadGroup);

    activationModeCombo_ = new QComboBox(vadGroup);
    activationModeCombo_->addItem(QString(), static_cast<int>(kvp::ActivationMode::VoiceActivity));
    activationModeCombo_->addItem(QString(), static_cast<int>(kvp::ActivationMode::PushToTalk));
    vadForm->addRow(makeTranslatableLabel("Режим активации:", "Activation mode:", vadGroup), activationModeCombo_);
    connect(activationModeCombo_, qOverload<int>(&QComboBox::currentIndexChanged),
            this, [this](int) { applyAudioPreview(); });

    vadMeter_ = new VadMeterWidget(vadGroup);
    vadForm->addRow(makeTranslatableLabel("Уровень микрофона:", "Microphone level:", vadGroup), vadMeter_);

    auto* threshRow = new QHBoxLayout();
    vadThresholdSlider_ = new QSlider(Qt::Horizontal, vadGroup);
    vadThresholdSlider_->setRange(-60, 0);
    vadThresholdLabel_ = new QLabel(QStringLiteral("-42 dB"), vadGroup);
    vadThresholdLabel_->setMinimumWidth(62);
    threshRow->addWidget(vadThresholdSlider_, 1);
    threshRow->addWidget(vadThresholdLabel_);
    vadForm->addRow(makeTranslatableLabel("Порог VAD:", "VAD threshold:", vadGroup), threshRow);
    connect(vadThresholdSlider_, &QSlider::valueChanged, this, [this](int val) {
        vadThresholdLabel_->setText(QStringLiteral("%1 dB").arg(val));
        vadMeter_->setThresholdDb(static_cast<float>(val));
        applyAudioPreview();
    });

    vadHoldSpin_ = new QSpinBox(vadGroup);
    vadHoldSpin_->setRange(100, 600);
    vadForm->addRow(makeTranslatableLabel("Удержание VAD:", "VAD hold time:", vadGroup), vadHoldSpin_);
    connect(vadHoldSpin_, qOverload<int>(&QSpinBox::valueChanged),
            this, [this](int) { applyAudioPreview(); });

    pttDelaySpin_ = new QSpinBox(vadGroup);
    pttDelaySpin_->setRange(0, 500);
    vadForm->addRow(makeTranslatableLabel("Задержка отпускания PTT:", "PTT release delay:", vadGroup), pttDelaySpin_);
    connect(pttDelaySpin_, qOverload<int>(&QSpinBox::valueChanged),
            this, [this](int) { applyAudioPreview(); });

    auto* rnnRow = new QHBoxLayout();
    rnnoiseCheck_ = new QCheckBox(QStringLiteral("RNNoise"), vadGroup);
    rnnoiseStrengthSlider_ = new QSlider(Qt::Horizontal, vadGroup);
    rnnoiseStrengthSlider_->setRange(0, 100);
    rnnoiseStrengthLabel_ = new QLabel(QStringLiteral("85%"), vadGroup);
    rnnoiseStrengthLabel_->setMinimumWidth(44);
    rnnRow->addWidget(rnnoiseCheck_);
    rnnRow->addWidget(rnnoiseStrengthSlider_, 1);
    rnnRow->addWidget(rnnoiseStrengthLabel_);
    vadForm->addRow(makeTranslatableLabel("Шумоподавление:", "Noise suppression:", vadGroup), rnnRow);
    connect(rnnoiseCheck_, &QCheckBox::toggled, this, [this](bool) {
        applyAudioPreview();
    });
    connect(rnnoiseStrengthSlider_, &QSlider::valueChanged, this, [this](int val) {
        rnnoiseStrengthLabel_->setText(QStringLiteral("%1%").arg(val));
        applyAudioPreview();
    });

    agcCheck_ = new QCheckBox(vadGroup);
    vadForm->addRow(QString(), agcCheck_);
    connect(agcCheck_, &QCheckBox::toggled, this, [this](bool) {
        applyAudioPreview();
    });

    auto* testRow = new QHBoxLayout();
    loopbackBtn_ = new QPushButton(vadGroup);
    loopbackBtn_->setObjectName(QStringLiteral("loopbackButton"));
    loopbackBtn_->setCheckable(true);
    loopbackRadioCheck_ = new QCheckBox(vadGroup);
    testRow->addWidget(loopbackBtn_);
    testRow->addWidget(loopbackRadioCheck_);
    testRow->addStretch(1);
    vadForm->addRow(QString(), testRow);

    auto updateLoopback = [this]() {
        const bool enabled = loopbackBtn_->isChecked();
        updateLoopbackButtonText();
        if (engine_) {
            if (enabled) {
                // Синхронизируем текущие аудио-настройки до включения лупбэка
                applyAudioPreview();
            }
            engine_->setMicTestLoopbackEnabled(enabled, loopbackRadioCheck_->isChecked());
        }
    };
    connect(loopbackBtn_, &QPushButton::toggled, this, updateLoopback);
    connect(loopbackRadioCheck_, &QCheckBox::toggled, this, updateLoopback);

    layout->addWidget(vadGroup);

    addRetranslator([this, vadGroup]() {
        vadGroup->setTitle(trUi("Передача голоса (VAD / PTT) и шумоподавление",
                                "Voice Transmission (VAD / PTT) & Noise Suppression"));
        activationModeCombo_->setItemText(0, trUi("Активация по голосу (VAD)", "Voice Activity (VAD)"));
        activationModeCombo_->setItemText(1, trUi("Нажать и говорить (Push-to-Talk)", "Push-to-Talk (PTT)"));
        vadHoldSpin_->setSuffix(trUi(" мс", " ms"));
        pttDelaySpin_->setSuffix(trUi(" мс", " ms"));
        agcCheck_->setText(trUi("Автоматическая регулировка усиления (AGC)",
                                "Automatic Gain Control (AGC)"));
        loopbackRadioCheck_->setText(trUi("С предпрослушкой рации", "With radio preview"));
    });

    // 3. Рация (Radio DSP)
    auto* radioGroup = new QGroupBox(container);
    auto* radioForm = new QFormLayout(radioGroup);

    outgoingPresetCombo_ = new QComboBox(radioGroup);
    outgoingPresetCombo_->addItem(QString(), static_cast<int>(kvp::RadioPreset::Clean));
    outgoingPresetCombo_->addItem(QString(), static_cast<int>(kvp::RadioPreset::TacticalVHF));
    outgoingPresetCombo_->addItem(QString(), static_cast<int>(kvp::RadioPreset::CivilianCB));
    outgoingPresetCombo_->addItem(QString(), static_cast<int>(kvp::RadioPreset::Intercom));
    radioForm->addRow(makeTranslatableLabel("Исходящий пресет:", "Outgoing preset:", radioGroup), outgoingPresetCombo_);
    connect(outgoingPresetCombo_, qOverload<int>(&QComboBox::currentIndexChanged),
            this, [this](int) { applyAudioPreview(); });

    receiveModeCombo_ = new QComboBox(radioGroup);
    receiveModeCombo_->addItem(QString(), static_cast<int>(kvp::RadioReceiveMode::FollowSender));
    receiveModeCombo_->addItem(QString(), static_cast<int>(kvp::RadioReceiveMode::ForceAlwaysOn));
    receiveModeCombo_->addItem(QString(), static_cast<int>(kvp::RadioReceiveMode::ForceAlwaysOff));
    radioForm->addRow(makeTranslatableLabel("Режим приёма:", "Receive mode:", radioGroup), receiveModeCombo_);
    connect(receiveModeCombo_, qOverload<int>(&QComboBox::currentIndexChanged),
            this, [this](int) { applyAudioPreview(); });

    forcedPresetCombo_ = new QComboBox(radioGroup);
    forcedPresetCombo_->addItem(QString(), static_cast<int>(kvp::RadioPreset::TacticalVHF));
    forcedPresetCombo_->addItem(QString(), static_cast<int>(kvp::RadioPreset::CivilianCB));
    forcedPresetCombo_->addItem(QString(), static_cast<int>(kvp::RadioPreset::Intercom));
    forcedPresetCombo_->addItem(QString(), static_cast<int>(kvp::RadioPreset::Clean));
    radioForm->addRow(makeTranslatableLabel("Принудительный пресет:", "Forced preset:", radioGroup), forcedPresetCombo_);
    connect(forcedPresetCombo_, qOverload<int>(&QComboBox::currentIndexChanged),
            this, [this](int) { applyAudioPreview(); });

    auto* noiseRow = new QHBoxLayout();
    radioNoiseSlider_ = new QSlider(Qt::Horizontal, radioGroup);
    radioNoiseSlider_->setRange(0, 100);
    radioNoiseLabel_ = new QLabel(QStringLiteral("35%"), radioGroup);
    radioNoiseLabel_->setMinimumWidth(44);
    noiseRow->addWidget(radioNoiseSlider_, 1);
    noiseRow->addWidget(radioNoiseLabel_);
    radioForm->addRow(makeTranslatableLabel("Интенсивность помех (squelch):", "Static / squelch intensity:", radioGroup), noiseRow);
    connect(radioNoiseSlider_, &QSlider::valueChanged, this, [this](int val) {
        radioNoiseLabel_->setText(QStringLiteral("%1%").arg(val));
        applyAudioPreview();
    });

    rogerBeepCheck_ = new QCheckBox(radioGroup);
    radioForm->addRow(QString(), rogerBeepCheck_);
    connect(rogerBeepCheck_, &QCheckBox::toggled, this, [this](bool) {
        applyAudioPreview();
    });

    addRetranslator([this, radioGroup]() {
        radioGroup->setTitle(trUi("Эффект рации (Radio DSP)", "Radio Effect (Radio DSP)"));
        outgoingPresetCombo_->setItemText(0, trUi("Чистый голос (Clean)", "Clean Voice (Clean)"));
        outgoingPresetCombo_->setItemText(1, trUi("Тактическая УКВ (Tactical VHF)", "Tactical VHF"));
        outgoingPresetCombo_->setItemText(2, trUi("Гражданская (Civilian CB)", "Civilian CB"));
        outgoingPresetCombo_->setItemText(3, trUi("Шлемофон / Интерком (Intercom)", "Headset / Intercom"));

        receiveModeCombo_->setItemText(0, trUi("Как у говорящего (FollowSender)", "Follow Sender"));
        receiveModeCombo_->setItemText(1, trUi("Всегда применять рацию (ForceAlwaysOn)", "Force Always On"));
        receiveModeCombo_->setItemText(2, trUi("Всегда чистый голос (ForceAlwaysOff)", "Force Always Off"));

        forcedPresetCombo_->setItemText(0, trUi("Тактическая УКВ", "Tactical VHF"));
        forcedPresetCombo_->setItemText(1, trUi("Гражданская CB", "Civilian CB"));
        forcedPresetCombo_->setItemText(2, trUi("Шлемофон / Интерком", "Headset / Intercom"));
        forcedPresetCombo_->setItemText(3, trUi("Чистый голос", "Clean Voice"));

        rogerBeepCheck_->setText(trUi("Воспроизводить Roger Beep в конце передачи",
                                      "Play Roger Beep at end of transmission"));
    });

    layout->addWidget(radioGroup);
    layout->addStretch(1);

    scroll->setWidget(container);
    return scroll;
}

QWidget* SettingsDialog::createHotkeysTab() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("settingsTabPage"));
    page->setAttribute(Qt::WA_StyledBackground, true);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(14, 14, 14, 14);
    layout->setSpacing(12);

    auto* info = new QLabel(page);
    info->setObjectName(QStringLiteral("secondaryLabel"));
    info->setWordWrap(true);
    layout->addWidget(info);

    auto* group = new QGroupBox(page);
    auto* form = new QFormLayout(group);
    form->setSpacing(10);

    auto makeHotkeyRow = [&](const char* ruTitle, const char* enTitle, HotkeyCaptureButton*& btnOut) {
        auto* row = new QHBoxLayout();
        btnOut = new HotkeyCaptureButton(group);
        auto* clearBtn = new QPushButton(group);
        connect(clearBtn, &QPushButton::clicked, btnOut, [btnOut]() {
            btnOut->setBinding(kvp::input::HotkeyBinding{});
        });
        addRetranslator([clearBtn]() {
            clearBtn->setText(trUi("Очистить", "Clear"));
        });
        row->addWidget(btnOut, 1);
        row->addWidget(clearBtn);
        form->addRow(makeTranslatableLabel(ruTitle, enTitle, group), row);
    };

    makeHotkeyRow("Push-to-Talk (удержание):", "Push-to-Talk (hold):", pttHotkeyBtn_);
    makeHotkeyRow("Шёпот в комнату (удержание):", "Whisper to room (hold):", whisperHotkeyBtn_);

    whisperRoomCombo_ = new QComboBox(group);
    whisperRoomCombo_->addItem(QString(), static_cast<uint>(0));
    for (const auto& r : rooms_) {
        whisperRoomCombo_->addItem(QString::fromStdString(r.name), static_cast<uint>(r.id));
    }
    form->addRow(makeTranslatableLabel("Целевая комната для шёпота:", "Whisper target room:", group), whisperRoomCombo_);

    makeHotkeyRow("Переключить Mute:", "Toggle Mute:", muteHotkeyBtn_);
    makeHotkeyRow("Переключить Deafen:", "Toggle Deafen:", deafenHotkeyBtn_);
    makeHotkeyRow("Переключить пресет рации:", "Cycle radio preset:", cycleRadioHotkeyBtn_);

    addRetranslator([this, info, group]() {
        info->setText(trUi(
            "Глобальные хоткеи работают поверх полноэкранных игр и поддерживают боковые кнопки мыши (XButton1 / XButton2). Нажмите кнопку, затем нужную клавишу или кнопку мыши (Esc — отмена).",
            "Global hotkeys work over fullscreen games and support side mouse buttons (XButton1 / XButton2). Click a button, then press any key or mouse button (Esc to cancel)."));
        group->setTitle(trUi("Назначение горячих клавиш", "Hotkey Bindings"));
        if (whisperRoomCombo_ && whisperRoomCombo_->count() > 0) {
            whisperRoomCombo_->setItemText(0, trUi("— Не выбрана —", "— None —"));
        }
    });

    layout->addWidget(group);
    layout->addStretch(1);
    return page;
}

bool SettingsDialog::showBookmarkEditorDialog(ServerBookmark& bm, bool isNew) {
    QDialog dlg(this);
    dlg.setWindowTitle(isNew
                           ? trUi("Добавить сервер", "Add Server")
                           : trUi("Редактировать сервер", "Edit Server"));
    dlg.setMinimumWidth(440);

    auto* f = new QFormLayout(&dlg);
    auto* nameEdit = new QLineEdit(bm.name, &dlg);
    nameEdit->setMaxLength(64);
    nameEdit->setPlaceholderText(trUi("Отображаемое имя (до 64 символов)", "Display name (up to 64 characters)"));

    auto* hostEdit = new QLineEdit(bm.host.isEmpty() && isNew ? QStringLiteral("127.0.0.1") : bm.host, &dlg);
    hostEdit->setMaxLength(255);
    hostEdit->setPlaceholderText(trUi("IP или домен (например, 127.0.0.1)", "IP or domain (e.g. 127.0.0.1)"));

    auto* portSpin = new QSpinBox(&dlg);
    portSpin->setRange(1, 65535);
    portSpin->setValue(bm.port == 0 ? 42069 : static_cast<int>(bm.port));

    auto* pkEdit = new QLineEdit(bm.serverPubKeyBase64Url, &dlg);
    pkEdit->setMaxLength(64);
    pkEdit->setPlaceholderText(trUi("43 символа Base64URL (без '=')", "43 Base64URL characters (no '=')"));

    auto* invEdit = new QLineEdit(bm.inviteCode, &dlg);
    invEdit->setMaxLength(128);
    invEdit->setPlaceholderText(trUi("Опционально (до 128 байт)", "Optional (up to 128 bytes)"));

    auto* passEdit = new QLineEdit(bm.password, &dlg);
    passEdit->setMaxLength(128);
    passEdit->setEchoMode(QLineEdit::Password);
    passEdit->setPlaceholderText(trUi("Опционально (до 128 байт)", "Optional (up to 128 bytes)"));

    auto* maskingCheck = new QCheckBox(
        trUi("Включить Header Masking (обфускация первых 2 байт UDP-заголовка)",
             "Enable Header Masking (obfuscates the first 2 bytes of UDP header)"),
        &dlg);
    maskingCheck->setChecked(bm.enableHeaderMasking);

    f->addRow(trUi("Название:", "Name:"), nameEdit);
    f->addRow(trUi("Хост / IP:", "Host / IP:"), hostEdit);
    f->addRow(trUi("Порт UDP:", "UDP Port:"), portSpin);
    f->addRow(QStringLiteral("Server PK (Base64URL):"), pkEdit);
    f->addRow(trUi("Инвайт-код (опц.):", "Invite code (opt.):"), invEdit);
    f->addRow(trUi("Пароль (опц.):", "Password (opt.):"), passEdit);
    f->addRow(QString(), maskingCheck);

    auto* bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    localizeButtonBox(bb);
    f->addRow(bb);
    connect(bb, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(bb, &QDialogButtonBox::accepted, &dlg, [&]() {
        const QString host = hostEdit->text().trimmed();
        if (host.isEmpty()) {
            QMessageBox::warning(&dlg,
                                 trUi("Ошибка ввода", "Input Error"),
                                 trUi("Укажите хост или IP-адрес сервера.",
                                      "Enter the server host or IP address."));
            hostEdit->setFocus();
            return;
        }
        if (host.contains(QLatin1Char(' ')) || host.contains(QLatin1Char('\t')) ||
            host.contains(QLatin1Char('\r')) || host.contains(QLatin1Char('\n'))) {
            QMessageBox::warning(&dlg,
                                 trUi("Ошибка ввода", "Input Error"),
                                 trUi("Хост не должен содержать пробелы или переносы строк.",
                                      "Host must not contain spaces or line breaks."));
            hostEdit->setFocus();
            return;
        }
        if (host.toUtf8().size() > 255) {
            QMessageBox::warning(&dlg,
                                 trUi("Ошибка ввода", "Input Error"),
                                 trUi("Адрес хоста превышает 255 байт.",
                                      "Host address exceeds 255 bytes."));
            hostEdit->setFocus();
            return;
        }

        const QString name = nameEdit->text().trimmed();
        if (name.toUtf8().size() > 64) {
            QMessageBox::warning(&dlg,
                                 trUi("Ошибка ввода", "Input Error"),
                                 trUi("Название сервера превышает 64 байта (UTF-8).",
                                      "Server name exceeds 64 bytes (UTF-8)."));
            nameEdit->setFocus();
            return;
        }

        QString pk = pkEdit->text();
        pk.remove(QLatin1Char('\r'));
        pk.remove(QLatin1Char('\n'));
        pk = pk.trimmed();
        QString pkErr;
        if (!isValidServerPublicKey(pk, &pkErr)) {
            QMessageBox::warning(&dlg, trUi("Некорректный Server PK", "Invalid Server PK"), pkErr);
            pkEdit->setFocus();
            return;
        }

        const QString inv = invEdit->text().trimmed();
        if (inv.toUtf8().size() > 128) {
            QMessageBox::warning(&dlg,
                                 trUi("Ошибка ввода", "Input Error"),
                                 trUi("Инвайт-код превышает 128 байт (UTF-8).",
                                      "Invite code exceeds 128 bytes (UTF-8)."));
            invEdit->setFocus();
            return;
        }

        const QString pass = passEdit->text();
        if (pass.toUtf8().size() > 128) {
            QMessageBox::warning(&dlg,
                                 trUi("Ошибка ввода", "Input Error"),
                                 trUi("Пароль превышает 128 байт (UTF-8).",
                                      "Password exceeds 128 bytes (UTF-8)."));
            passEdit->setFocus();
            return;
        }

        if (bm.id.isEmpty()) {
            bm.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        }
        bm.name = name.isEmpty() ? host : name;
        bm.host = host;
        bm.port = static_cast<uint16_t>(portSpin->value());
        bm.serverPubKeyBase64Url = pk;
        bm.inviteCode = inv;
        bm.password = pass;
        bm.enableHeaderMasking = maskingCheck->isChecked();
        dlg.accept();
    });

    return dlg.exec() == QDialog::Accepted;
}

QWidget* SettingsDialog::createProfileServersTab() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("settingsTabPage"));
    page->setAttribute(Qt::WA_StyledBackground, true);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(14, 14, 14, 14);
    layout->setSpacing(12);

    // Профиль Ed25519
    auto* profGroup = new QGroupBox(page);
    auto* pf = new QFormLayout(profGroup);

    auto* nickRow = new QHBoxLayout();
    nicknameEdit_ = new QLineEdit(profGroup);
    nicknameEdit_->setMaxLength(32);
    auto* saveNickBtn = new QPushButton(profGroup);
    nickRow->addWidget(nicknameEdit_, 1);
    nickRow->addWidget(saveNickBtn);
    pf->addRow(makeTranslatableLabel("Никнейм:", "Nickname:", profGroup), nickRow);

    connect(saveNickBtn, &QPushButton::clicked, this, [this]() {
        const QString nick = nicknameEdit_->text().trimmed();
        if (!nick.isEmpty() && engine_) {
            engine_->setNickname(nick.toStdString());
            emit identityChanged();
        }
    });

    fingerprintLabel_ = new QLabel(QStringLiteral("—"), profGroup);
    fingerprintLabel_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    pf->addRow(makeTranslatableLabel("Отпечаток ключа:", "Key fingerprint:", profGroup), fingerprintLabel_);

    auto* keyBtnRow = new QHBoxLayout();
    auto* showRecBtn = new QPushButton(profGroup);
    auto* restoreBtn = new QPushButton(profGroup);
    keyBtnRow->addWidget(showRecBtn);
    keyBtnRow->addWidget(restoreBtn);
    keyBtnRow->addStretch(1);
    pf->addRow(QString(), keyBtnRow);

    connect(showRecBtn, &QPushButton::clicked, this, [this]() {
        if (!engine_) return;
        const auto rk = engine_->exportRecoveryKey();
        if (!rk.has_value()) {
            QMessageBox::warning(this,
                                 QStringLiteral("Recovery Key"),
                                 trUi("Профиль не инициализирован.", "Profile is not initialized."));
            return;
        }
        const QString keyStr = QString::fromStdString(*rk);
        QMessageBox box(this);
        box.setWindowTitle(trUi("Ваш Recovery Key", "Your Recovery Key"));
        box.setText(trUi(
            "Храните этот ключ в секрете. Любой, кто получит его, сможет восстановить вашу идентичность:",
            "Keep this key secret. Anyone who obtains it can restore your identity:"));
        box.setInformativeText(keyStr);
        QPushButton* copyBtn = box.addButton(trUi("Копировать", "Copy"), QMessageBox::ActionRole);
        box.addButton(QMessageBox::Ok);
        localizeMessageBox(box);
        box.exec();
        if (box.clickedButton() == copyBtn && QApplication::clipboard()) {
            QApplication::clipboard()->setText(keyStr);
        }
    });

    connect(restoreBtn, &QPushButton::clicked, this, [this]() {
        IdentityWizardDialog dlg(engine_, IdentityWizardDialog::Mode::RestoreOnly, this);
        if (dlg.exec() == QDialog::Accepted) {
            refreshIdentityInfo();
            emit identityChanged();
        }
    });

    layout->addWidget(profGroup);

    addRetranslator([profGroup, saveNickBtn, showRecBtn, restoreBtn]() {
        profGroup->setTitle(trUi("Профиль Ed25519", "Ed25519 Profile"));
        saveNickBtn->setText(trUi("Применить ник", "Apply Nickname"));
        showRecBtn->setText(trUi("Показать Recovery Key", "Show Recovery Key"));
        restoreBtn->setText(trUi("Восстановить профиль...", "Restore Profile..."));
    });

    // Импорт kvp:// и закладки серверов
    auto* srvGroup = new QGroupBox(page);
    auto* sl = new QVBoxLayout(srvGroup);

    auto* parseRow = new QHBoxLayout();
    kvpLinkEdit_ = new QLineEdit(srvGroup);
    kvpLinkEdit_->setPlaceholderText(QStringLiteral("kvp://host:42069?pk=...&inv=..."));
    installKvpLinkPasteNormalizer(kvpLinkEdit_);
    auto* parseBtn = new QPushButton(srvGroup);
    parseBtn->setObjectName(QStringLiteral("primaryButton"));
    parseRow->addWidget(kvpLinkEdit_, 1);
    parseRow->addWidget(parseBtn);
    sl->addLayout(parseRow);

    connect(parseBtn, &QPushButton::clicked, this, [this]() {
        if (!engine_) return;
        const QString raw = normalizeKvpLinkText(kvpLinkEdit_->text());
        if (raw != kvpLinkEdit_->text()) {
            kvpLinkEdit_->setText(raw);
        }
        const auto parsed = engine_->parseInviteLink(raw.toStdString());
        if (!parsed.has_value()) {
            QMessageBox::warning(this,
                                 trUi("Ошибка ссылки", "Invalid Link"),
                                 trUi("Некорректный формат ссылки kvp://<host>[:port]?pk=<key>[&inv=<code>]",
                                      "Invalid link format: kvp://<host>[:port]?pk=<key>[&inv=<code>]"));
            return;
        }
        const QString pkQStr = QString::fromStdString(parsed->serverPubKeyBase64Url);
        QString pkErr;
        if (!isValidServerPublicKey(pkQStr, &pkErr)) {
            QMessageBox::warning(this, trUi("Некорректный ключ сервера", "Invalid Server Key"), pkErr);
            return;
        }
        if (parsed->inviteCode.size() > 128) {
            QMessageBox::warning(this,
                                 trUi("Ошибка ссылки", "Invalid Link"),
                                 trUi("Инвайт-код в ссылке превышает 128 байт.",
                                      "Invite code in link exceeds 128 bytes."));
            return;
        }

        const QString defaultName = QStringLiteral("%1:%2")
            .arg(QString::fromStdString(parsed->host))
            .arg(parsed->port);
        QInputDialog nameDlg(this);
        nameDlg.setWindowTitle(trUi("Название сервера", "Server Name"));
        nameDlg.setLabelText(trUi("Название закладки:", "Bookmark name:"));
        nameDlg.setTextValue(defaultName);
        nameDlg.setOkButtonText(trUi("ОК", "OK"));
        nameDlg.setCancelButtonText(trUi("Отмена", "Cancel"));
        if (nameDlg.exec() != QDialog::Accepted) return;
        const QString name = nameDlg.textValue();

        ServerBookmark bm;
        bm.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        bm.name = name.trimmed().isEmpty() ? defaultName : name.trimmed().left(64);
        bm.host = QString::fromStdString(parsed->host);
        bm.port = parsed->port;
        bm.serverPubKeyBase64Url = pkQStr;
        bm.inviteCode = QString::fromStdString(parsed->inviteCode);
        bm.enableHeaderMasking = false;
        bookmarks_.push_back(bm);
        refreshBookmarksList();
        kvpLinkEdit_->clear();
    });

    bookmarksList_ = new QListWidget(srvGroup);
    sl->addWidget(bookmarksList_, 1);

    auto* bmBtnRow = new QHBoxLayout();
    auto* addManualBtn = new QPushButton(srvGroup);
    auto* editBmBtn = new QPushButton(srvGroup);
    auto* connBmBtn = new QPushButton(srvGroup);
    auto* delBmBtn = new QPushButton(srvGroup);
    delBmBtn->setObjectName(QStringLiteral("dangerButton"));
    bmBtnRow->addWidget(addManualBtn);
    bmBtnRow->addWidget(editBmBtn);
    bmBtnRow->addWidget(connBmBtn);
    bmBtnRow->addStretch(1);
    bmBtnRow->addWidget(delBmBtn);
    sl->addLayout(bmBtnRow);

    addRetranslator([srvGroup, parseBtn, addManualBtn, editBmBtn, connBmBtn, delBmBtn]() {
        srvGroup->setTitle(trUi("Импорт ссылки kvp:// и закладки серверов",
                                "Import kvp:// Link & Server Bookmarks"));
        parseBtn->setText(trUi("Добавить из kvp://", "Add from kvp://"));
        addManualBtn->setText(trUi("Добавить вручную", "Add Manually"));
        editBmBtn->setText(trUi("Изменить", "Edit"));
        connBmBtn->setText(trUi("Подключиться", "Connect"));
        delBmBtn->setText(trUi("Удалить", "Delete"));
    });

    connect(addManualBtn, &QPushButton::clicked, this, [this]() {
        ServerBookmark bm;
        if (showBookmarkEditorDialog(bm, true)) {
            bookmarks_.push_back(bm);
            refreshBookmarksList();
        }
    });

    auto editSelectedBookmark = [this]() {
        const int row = bookmarksList_->currentRow();
        if (row >= 0 && static_cast<size_t>(row) < bookmarks_.size()) {
            ServerBookmark edited = bookmarks_[static_cast<size_t>(row)];
            if (showBookmarkEditorDialog(edited, false)) {
                bookmarks_[static_cast<size_t>(row)] = edited;
                refreshBookmarksList();
                bookmarksList_->setCurrentRow(row);
            }
        }
    };
    connect(editBmBtn, &QPushButton::clicked, this, editSelectedBookmark);
    connect(bookmarksList_, &QListWidget::itemDoubleClicked, this, [editSelectedBookmark](QListWidgetItem*) {
        editSelectedBookmark();
    });

    connect(connBmBtn, &QPushButton::clicked, this, [this]() {
        const int row = bookmarksList_->currentRow();
        if (row >= 0 && static_cast<size_t>(row) < bookmarks_.size()) {
            const auto& bm = bookmarks_[static_cast<size_t>(row)];
            QString pkErr;
            if (!isValidServerPublicKey(bm.serverPubKeyBase64Url, &pkErr)) {
                QMessageBox::warning(this, trUi("Некорректный ключ сервера", "Invalid Server Key"), pkErr);
                return;
            }
            emit connectBookmarkRequested(bm);
        }
    });

    connect(delBmBtn, &QPushButton::clicked, this, [this]() {
        const int row = bookmarksList_->currentRow();
        if (row >= 0 && static_cast<size_t>(row) < bookmarks_.size()) {
            bookmarks_.erase(bookmarks_.begin() + row);
            refreshBookmarksList();
        }
    });

    layout->addWidget(srvGroup, 1);
    return page;
}

QWidget* SettingsDialog::createAppearanceNetworkTab() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("settingsTabPage"));
    page->setAttribute(Qt::WA_StyledBackground, true);
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(14, 14, 14, 14);
    layout->setSpacing(12);

    auto* uiGroup = new QGroupBox(page);
    auto* uf = new QFormLayout(uiGroup);

    languageCombo_ = new QComboBox(uiGroup);
    languageCombo_->addItem(QStringLiteral("Русский"), static_cast<int>(UiLanguage::Ru));
    languageCombo_->addItem(QStringLiteral("English"), static_cast<int>(UiLanguage::En));
    uf->addRow(makeTranslatableLabel("Язык интерфейса:", "Interface language:", uiGroup), languageCombo_);

    darkThemeCheck_ = new QCheckBox(uiGroup);
    uf->addRow(QString(), darkThemeCheck_);

    overlayEnabledCheck_ = new QCheckBox(uiGroup);
    uf->addRow(QString(), overlayEnabledCheck_);

    overlayCornerCombo_ = new QComboBox(uiGroup);
    overlayCornerCombo_->addItem(QString(), static_cast<int>(OverlayCorner::TopLeft));
    overlayCornerCombo_->addItem(QString(), static_cast<int>(OverlayCorner::TopRight));
    overlayCornerCombo_->addItem(QString(), static_cast<int>(OverlayCorner::BottomLeft));
    overlayCornerCombo_->addItem(QString(), static_cast<int>(OverlayCorner::BottomRight));
    uf->addRow(makeTranslatableLabel("Позиция оверлея:", "Overlay position:", uiGroup), overlayCornerCombo_);

    auto* opRow = new QHBoxLayout();
    overlayOpacitySlider_ = new QSlider(Qt::Horizontal, uiGroup);
    overlayOpacitySlider_->setRange(30, 100);
    overlayOpacityLabel_ = new QLabel(QStringLiteral("85%"), uiGroup);
    overlayOpacityLabel_->setMinimumWidth(44);
    opRow->addWidget(overlayOpacitySlider_, 1);
    opRow->addWidget(overlayOpacityLabel_);
    uf->addRow(makeTranslatableLabel("Непрозрачность оверлея:", "Overlay opacity:", uiGroup), opRow);
    connect(overlayOpacitySlider_, &QSlider::valueChanged, this, [this](int val) {
        overlayOpacityLabel_->setText(QStringLiteral("%1%").arg(val));
    });

    overlayShowChatCheck_ = new QCheckBox(uiGroup);
    uf->addRow(QString(), overlayShowChatCheck_);

    overlayChatDurationSpin_ = new QSpinBox(uiGroup);
    overlayChatDurationSpin_->setRange(1, 30);
    overlayChatDurationSpin_->setValue(3);
    uf->addRow(makeTranslatableLabel("Время отображения (сек):", "Display duration (sec):", uiGroup),
               overlayChatDurationSpin_);

    minimizeTrayCheck_ = new QCheckBox(uiGroup);
    uf->addRow(QString(), minimizeTrayCheck_);

    autoStartCheck_ = new QCheckBox(uiGroup);
    uf->addRow(QString(), autoStartCheck_);

    layout->addWidget(uiGroup);

    addRetranslator([this, uiGroup]() {
        uiGroup->setTitle(trUi("Интерфейс и системная интеграция", "Interface & System Integration"));
        darkThemeCheck_->setText(trUi("Тёмная тема Kestrel Voice (QSS)", "Kestrel Voice Dark Theme (QSS)"));
        overlayEnabledCheck_->setText(trUi("Показывать оверлей говорящих поверх окон",
                                           "Show speaking overlay on top of windows"));
        overlayCornerCombo_->setItemText(0, trUi("Левый верхний угол", "Top Left"));
        overlayCornerCombo_->setItemText(1, trUi("Правый верхний угол", "Top Right"));
        overlayCornerCombo_->setItemText(2, trUi("Левый нижний угол", "Bottom Left"));
        overlayCornerCombo_->setItemText(3, trUi("Правый нижний угол", "Bottom Right"));
        overlayShowChatCheck_->setText(trUi("Показывать сообщения чата в оверлее",
                                            "Show chat messages in overlay"));
        overlayChatDurationSpin_->setSuffix(trUi(" сек", " sec"));
        minimizeTrayCheck_->setText(trUi("Сворачивать в системный трей при закрытии окна",
                                         "Minimize to system tray on close"));
        autoStartCheck_->setText(trUi("Запускать вместе с ОС", "Launch on system startup"));
    });

    auto* netGroup = new QGroupBox(page);
    auto* nf = new QFormLayout(netGroup);

    auto* bitRow = new QHBoxLayout();
    opusBitrateSlider_ = new QSlider(Qt::Horizontal, netGroup);
    opusBitrateSlider_->setRange(16, 64);
    opusBitrateLabel_ = new QLabel(QStringLiteral("32 kbps"), netGroup);
    opusBitrateLabel_->setMinimumWidth(62);
    bitRow->addWidget(opusBitrateSlider_, 1);
    bitRow->addWidget(opusBitrateLabel_);
    nf->addRow(makeTranslatableLabel("Битрейт Opus:", "Opus bitrate:", netGroup), bitRow);
    connect(opusBitrateSlider_, &QSlider::valueChanged, this, [this](int val) {
        opusBitrateLabel_->setText(QStringLiteral("%1 kbps").arg(val));
        applyAudioPreview();
    });

    auto* jitRow = new QHBoxLayout();
    jitterTargetSlider_ = new QSlider(Qt::Horizontal, netGroup);
    jitterTargetSlider_->setRange(20, 120);
    jitterTargetLabel_ = new QLabel(netGroup);
    jitterTargetLabel_->setMinimumWidth(62);
    jitRow->addWidget(jitterTargetSlider_, 1);
    jitRow->addWidget(jitterTargetLabel_);
    nf->addRow(makeTranslatableLabel("Целевой джиттер-буфер:", "Target jitter buffer:", netGroup), jitRow);
    connect(jitterTargetSlider_, &QSlider::valueChanged, this, [this](int val) {
        jitterTargetLabel_->setText(trUi("%1 мс", "%1 ms").arg(val));
        applyAudioPreview();
    });

    auto* maskHint = new QLabel(netGroup);
    maskHint->setObjectName(QStringLiteral("secondaryLabel"));
    maskHint->setWordWrap(true);
    nf->addRow(QString(), maskHint);

    addRetranslator([this, netGroup, maskHint]() {
        netGroup->setTitle(trUi("Сеть и кодек Opus", "Network & Opus Codec"));
        if (jitterTargetSlider_ && jitterTargetLabel_) {
            jitterTargetLabel_->setText(trUi("%1 мс", "%1 ms").arg(jitterTargetSlider_->value()));
        }
        maskHint->setText(trUi(
            "Примечание: Header Masking настраивается индивидуально для каждой закладки сервера (вкладка «Профиль и серверы»).",
            "Note: Header Masking is configured per server bookmark (Profile & Servers tab)."));
    });

    layout->addWidget(netGroup);
    layout->addStretch(1);
    return page;
}

void SettingsDialog::loadFromState() {
    loadingState_ = true;
    refreshAudioDevices();

    inputGainSlider_->setValue(static_cast<int>(audio_.inputGainDb * 10.0f));
    masterVolSlider_->setValue(audio_.masterVolumePercent);

    const int actIdx = activationModeCombo_->findData(static_cast<int>(audio_.activationMode));
    if (actIdx >= 0) activationModeCombo_->setCurrentIndex(actIdx);

    vadThresholdSlider_->setValue(static_cast<int>(audio_.vadThresholdDb));
    vadMeter_->setThresholdDb(audio_.vadThresholdDb);
    vadHoldSpin_->setValue(audio_.vadHoldMs);
    pttDelaySpin_->setValue(audio_.pttReleaseDelayMs);

    rnnoiseCheck_->setChecked(audio_.rnnoiseEnabled);
    rnnoiseStrengthSlider_->setValue(static_cast<int>(audio_.rnnoiseStrength * 100.0f));
    agcCheck_->setChecked(audio_.agcEnabled);

    auto selectComboData = [](QComboBox* cb, int val) {
        const int idx = cb->findData(val);
        if (idx >= 0) cb->setCurrentIndex(idx);
    };
    selectComboData(outgoingPresetCombo_, static_cast<int>(audio_.outgoingRadioPreset));
    selectComboData(receiveModeCombo_, static_cast<int>(audio_.radioReceiveMode));
    selectComboData(forcedPresetCombo_, static_cast<int>(audio_.forcedReceivePreset));
    radioNoiseSlider_->setValue(static_cast<int>(audio_.radioNoiseIntensity * 100.0f));
    rogerBeepCheck_->setChecked(audio_.rogerBeepEnabled);

    pttHotkeyBtn_->setBinding(prefs_.pttHotkey);
    whisperHotkeyBtn_->setBinding(prefs_.whisperHotkey);
    const int wIdx = whisperRoomCombo_->findData(static_cast<uint>(prefs_.whisperTargetRoomId));
    if (wIdx >= 0) whisperRoomCombo_->setCurrentIndex(wIdx);
    muteHotkeyBtn_->setBinding(prefs_.muteHotkey);
    deafenHotkeyBtn_->setBinding(prefs_.deafenHotkey);
    cycleRadioHotkeyBtn_->setBinding(prefs_.cycleRadioHotkey);

    refreshIdentityInfo();
    refreshBookmarksList();

    selectComboData(languageCombo_, static_cast<int>(prefs_.language));
    darkThemeCheck_->setChecked(prefs_.darkThemeEnabled);
    overlayEnabledCheck_->setChecked(prefs_.overlayEnabled);
    selectComboData(overlayCornerCombo_, static_cast<int>(prefs_.overlayCorner));
    overlayOpacitySlider_->setValue(prefs_.overlayOpacityPercent);
    overlayShowChatCheck_->setChecked(prefs_.overlayShowChatMessages);
    overlayChatDurationSpin_->setValue(std::clamp(prefs_.overlayChatDurationSec, 1, 30));
    minimizeTrayCheck_->setChecked(prefs_.minimizeToTrayOnClose);
    autoStartCheck_->setChecked(prefs_.autoStartWithOs);

    opusBitrateSlider_->setValue(static_cast<int>(audio_.opusBitrateBps / 1000));
    jitterTargetSlider_->setValue(audio_.jitterTargetMs);

    loadingState_ = false;
}

void SettingsDialog::gatherAudioToState() {
    if (inputDeviceCombo_->currentIndex() >= 0) {
        audio_.inputDeviceId = inputDeviceCombo_->currentData().toString().toStdString();
    }
    if (outputDeviceCombo_->currentIndex() >= 0) {
        audio_.outputDeviceId = outputDeviceCombo_->currentData().toString().toStdString();
    }
    audio_.inputGainDb = static_cast<float>(inputGainSlider_->value()) / 10.0f;
    audio_.masterVolumePercent = static_cast<uint16_t>(masterVolSlider_->value());
    audio_.activationMode = static_cast<kvp::ActivationMode>(activationModeCombo_->currentData().toInt());
    audio_.vadThresholdDb = static_cast<float>(vadThresholdSlider_->value());
    audio_.vadHoldMs = static_cast<uint16_t>(vadHoldSpin_->value());
    audio_.pttReleaseDelayMs = static_cast<uint16_t>(pttDelaySpin_->value());
    audio_.rnnoiseEnabled = rnnoiseCheck_->isChecked();
    audio_.rnnoiseStrength = static_cast<float>(rnnoiseStrengthSlider_->value()) / 100.0f;
    audio_.agcEnabled = agcCheck_->isChecked();

    audio_.outgoingRadioPreset = static_cast<kvp::RadioPreset>(outgoingPresetCombo_->currentData().toInt());
    audio_.radioReceiveMode = static_cast<kvp::RadioReceiveMode>(receiveModeCombo_->currentData().toInt());
    audio_.forcedReceivePreset = static_cast<kvp::RadioPreset>(forcedPresetCombo_->currentData().toInt());
    audio_.radioNoiseIntensity = static_cast<float>(radioNoiseSlider_->value()) / 100.0f;
    audio_.rogerBeepEnabled = rogerBeepCheck_->isChecked();

    audio_.opusBitrateBps = static_cast<uint32_t>(opusBitrateSlider_->value() * 1000);
    audio_.jitterTargetMs = static_cast<uint16_t>(jitterTargetSlider_->value());
}

void SettingsDialog::gatherToState() {
    gatherAudioToState();

    prefs_.pttHotkey = pttHotkeyBtn_->binding();
    prefs_.whisperHotkey = whisperHotkeyBtn_->binding();
    prefs_.whisperTargetRoomId = whisperRoomCombo_->currentData().toUInt();
    prefs_.muteHotkey = muteHotkeyBtn_->binding();
    prefs_.deafenHotkey = deafenHotkeyBtn_->binding();
    prefs_.cycleRadioHotkey = cycleRadioHotkeyBtn_->binding();

    prefs_.language = static_cast<UiLanguage>(languageCombo_->currentData().toInt());
    prefs_.darkThemeEnabled = darkThemeCheck_->isChecked();
    prefs_.overlayEnabled = overlayEnabledCheck_->isChecked();
    prefs_.overlayCorner = static_cast<OverlayCorner>(overlayCornerCombo_->currentData().toInt());
    prefs_.overlayOpacityPercent = overlayOpacitySlider_->value();
    prefs_.overlayShowChatMessages = overlayShowChatCheck_->isChecked();
    prefs_.overlayChatDurationSec = std::clamp(overlayChatDurationSpin_->value(), 1, 30);
    prefs_.minimizeToTrayOnClose = minimizeTrayCheck_->isChecked();
    prefs_.autoStartWithOs = autoStartCheck_->isChecked();
}

void SettingsDialog::applyAudioPreview() {
    if (loadingState_ || !engine_) {
        return;
    }
    gatherAudioToState();
    engine_->applyAudioSettings(audio_);
    emit audioPreviewChanged(audio_);
}

void SettingsDialog::refreshAudioDevices() {
    if (!engine_) return;
    const QString prevIn = inputDeviceCombo_->count() > 0
        ? inputDeviceCombo_->currentData().toString()
        : QString::fromStdString(audio_.inputDeviceId);
    const QString prevOut = outputDeviceCombo_->count() > 0
        ? outputDeviceCombo_->currentData().toString()
        : QString::fromStdString(audio_.outputDeviceId);

    {
        const QSignalBlocker blockIn(inputDeviceCombo_);
        inputDeviceCombo_->clear();
        const auto inDevs = engine_->listInputDevices();
        const bool hasEmptyIn = std::any_of(inDevs.begin(), inDevs.end(),
                                            [](const kvp::AudioDeviceInfo& d) { return d.id.empty(); });
        if (!hasEmptyIn) {
            inputDeviceCombo_->addItem(
                trUi("Системное устройство по умолчанию", "System Default Device"),
                QString());
        }
        for (const auto& d : inDevs) {
            QString label = d.id.empty()
                ? trUi("Системное устройство по умолчанию", "System Default Device")
                : QString::fromStdString(d.name);
            if (d.isDefault && !d.id.empty() &&
                !label.contains(QStringLiteral("по умолчанию"), Qt::CaseInsensitive) &&
                !label.contains(QStringLiteral("default"), Qt::CaseInsensitive)) {
                label += trUi(" (по умолчанию)", " (default)");
            }
            inputDeviceCombo_->addItem(label, QString::fromStdString(d.id));
        }
        const int inIdx = inputDeviceCombo_->findData(prevIn);
        if (inIdx >= 0) {
            inputDeviceCombo_->setCurrentIndex(inIdx);
        } else if (inputDeviceCombo_->count() > 0) {
            inputDeviceCombo_->setCurrentIndex(0);
        }
    }

    {
        const QSignalBlocker blockOut(outputDeviceCombo_);
        outputDeviceCombo_->clear();
        const auto outDevs = engine_->listOutputDevices();
        const bool hasEmptyOut = std::any_of(outDevs.begin(), outDevs.end(),
                                             [](const kvp::AudioDeviceInfo& d) { return d.id.empty(); });
        if (!hasEmptyOut) {
            outputDeviceCombo_->addItem(
                trUi("Системное устройство по умолчанию", "System Default Device"),
                QString());
        }
        for (const auto& d : outDevs) {
            QString label = d.id.empty()
                ? trUi("Системное устройство по умолчанию", "System Default Device")
                : QString::fromStdString(d.name);
            if (d.isDefault && !d.id.empty() &&
                !label.contains(QStringLiteral("по умолчанию"), Qt::CaseInsensitive) &&
                !label.contains(QStringLiteral("default"), Qt::CaseInsensitive)) {
                label += trUi(" (по умолчанию)", " (default)");
            }
            outputDeviceCombo_->addItem(label, QString::fromStdString(d.id));
        }
        const int outIdx = outputDeviceCombo_->findData(prevOut);
        if (outIdx >= 0) {
            outputDeviceCombo_->setCurrentIndex(outIdx);
        } else if (outputDeviceCombo_->count() > 0) {
            outputDeviceCombo_->setCurrentIndex(0);
        }
    }
}

void SettingsDialog::onAudioDeviceError() {
    if (loopbackBtn_ && loopbackBtn_->isChecked()) {
        const QSignalBlocker blocker(loopbackBtn_);
        loopbackBtn_->setChecked(false);
        updateLoopbackButtonText();
        if (engine_) {
            engine_->setMicTestLoopbackEnabled(false, false);
        }
    }
}

void SettingsDialog::refreshBookmarksList() {
    bookmarksList_->clear();
    for (const auto& bm : bookmarks_) {
        QString label = QStringLiteral("%1  (%2:%3)")
            .arg(bm.name, bm.host)
            .arg(bm.port);
        if (!bm.inviteCode.isEmpty()) {
            label += QStringLiteral("  [inv]");
        }
        if (bm.enableHeaderMasking) {
            label += QStringLiteral("  [mask]");
        }
        bookmarksList_->addItem(label);
    }
}

void SettingsDialog::refreshIdentityInfo() {
    if (!engine_) return;
    const auto id = engine_->getIdentity();
    if (!loadingState_) {
        // Сохраняем редактируемое имя только если пользователь ещё не менял поле или при первичной загрузке
    }
    if (nicknameEdit_->text().isEmpty() || loadingState_) {
        nicknameEdit_->setText(QString::fromStdString(id.nickname));
    }
    fingerprintLabel_->setText(id.pubKeyFingerprintHex.empty()
                                   ? trUi("Не инициализирован", "Not initialized")
                                   : QString::fromStdString(id.pubKeyFingerprintHex));
}

void SettingsDialog::onInputLevelMeter(float rmsDb, bool vadTriggered) {
    if (vadMeter_) {
        vadMeter_->setLevel(rmsDb, vadTriggered);
    }
}

void SettingsDialog::stopLoopbackIfActive() {
    if (engine_ && loopbackBtn_ && loopbackBtn_->isChecked()) {
        const QSignalBlocker blocker(loopbackBtn_);
        loopbackBtn_->setChecked(false);
        updateLoopbackButtonText();
        engine_->setMicTestLoopbackEnabled(false, false);
    } else if (engine_) {
        engine_->setMicTestLoopbackEnabled(false, false);
    }
}

void SettingsDialog::done(int result) {
    stopLoopbackIfActive();
    if (result != QDialog::Accepted && engine_) {
        engine_->applyAudioSettings(appliedAudio_);
        emit audioPreviewChanged(appliedAudio_);
    }
    QDialog::done(result);
}

void SettingsDialog::closeEvent(QCloseEvent* event) {
    stopLoopbackIfActive();
    QDialog::closeEvent(event);
}

void SettingsDialog::onApplyClicked() {
    gatherToState();
    appliedAudio_ = audio_;
    if (currentUiLanguage() != prefs_.language) {
        setCurrentUiLanguage(prefs_.language);
        retranslateUi();
    }
    emit settingsApplied(audio_, prefs_, bookmarks_);
}

void SettingsDialog::onOkClicked() {
    stopLoopbackIfActive();
    gatherToState();
    appliedAudio_ = audio_;
    if (currentUiLanguage() != prefs_.language) {
        setCurrentUiLanguage(prefs_.language);
        retranslateUi();
    }
    emit settingsApplied(audio_, prefs_, bookmarks_);
    accept();
}

void SettingsDialog::onCancelClicked() {
    reject();
}

} // namespace kvp::ui
