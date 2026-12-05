#include "ui/IdentityWizardDialog.h"
#include "ui/ThemeHelper.h"
#include "ui/UiLocalization.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QTextEdit>
#include <QVBoxLayout>

namespace kvp::ui {

IdentityWizardDialog::IdentityWizardDialog(kvp::IVoiceCoreEngine* engine,
                                           Mode mode,
                                           QWidget* parent)
    : QDialog(parent)
    , engine_(engine) {
    setWindowTitle(mode == Mode::InitialSetup
                       ? trUi("Kestrel Voice — Настройка профиля Ed25519",
                              "Kestrel Voice — Ed25519 Profile Setup")
                       : trUi("Kestrel Voice — Восстановление профиля",
                              "Kestrel Voice — Restore Profile"));
    setWindowIcon(buildAppIcon());
    setMinimumSize(500, 390);
    setModal(true);
    setupUi(mode);
}

void IdentityWizardDialog::setupUi(Mode mode) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(16, 16, 16, 16);
    root->setSpacing(12);

    auto* header = new QLabel(
        trUi("Цифровой паспорт Ed25519 хранится локально и используется для беспарольной аутентификации на серверах Kestrel Voice.",
             "Your Ed25519 digital identity is stored locally and used for passwordless authentication on Kestrel Voice servers."),
        this);
    header->setObjectName(QStringLiteral("secondaryLabel"));
    header->setWordWrap(true);
    root->addWidget(header);

    tabs_ = new QTabWidget(this);
    root->addWidget(tabs_, 1);

    // Tab 1: Create new identity
    if (mode == Mode::InitialSetup) {
        auto* createPage = new QWidget(tabs_);
        auto* cl = new QVBoxLayout(createPage);
        cl->setContentsMargins(14, 14, 14, 14);
        cl->setSpacing(10);

        cl->addWidget(new QLabel(trUi("Никнейм (1–32 символа):", "Nickname (1–32 characters):"), createPage));
        auto* nickRow = new QHBoxLayout();
        createNickEdit_ = new QLineEdit(createPage);
        createNickEdit_->setMaxLength(32);
        createNickEdit_->setPlaceholderText(trUi("Например: Ghost_01", "e.g. Ghost_01"));
        createBtn_ = new QPushButton(trUi("Создать профиль", "Create Profile"), createPage);
        createBtn_->setObjectName(QStringLiteral("primaryButton"));
        nickRow->addWidget(createNickEdit_, 1);
        nickRow->addWidget(createBtn_);
        cl->addLayout(nickRow);

        createErrorLabel_ = new QLabel(createPage);
        createErrorLabel_->setStyleSheet(QStringLiteral("color: #EF4444;"));
        createErrorLabel_->hide();
        cl->addWidget(createErrorLabel_);

        auto* warnLabel = new QLabel(
            trUi("Одноразовый Recovery Key (сохраните в надёжном месте — при утере доступ к ролям на серверах восстановить нельзя):",
                 "One-time Recovery Key (save it in a safe place — if lost, server role access cannot be recovered):"),
            createPage);
        warnLabel->setObjectName(QStringLiteral("secondaryLabel"));
        warnLabel->setWordWrap(true);
        cl->addWidget(warnLabel);

        recoveryOutput_ = new QTextEdit(createPage);
        recoveryOutput_->setReadOnly(true);
        recoveryOutput_->setMaximumHeight(88);
        recoveryOutput_->setPlaceholderText(
            trUi("После создания профиля здесь появится 56-символьный Recovery Key...",
                 "Your 56-character Recovery Key will appear here after creating the profile..."));
        cl->addWidget(recoveryOutput_);

        auto* copyRow = new QHBoxLayout();
        copyRecoveryBtn_ = new QPushButton(trUi("Копировать Recovery Key", "Copy Recovery Key"), createPage);
        copyRecoveryBtn_->setEnabled(false);
        copyRow->addWidget(copyRecoveryBtn_);
        copyRow->addStretch(1);
        cl->addLayout(copyRow);

        savedConfirmCheck_ = new QCheckBox(
            trUi("Я сохранил Recovery Key в надёжном месте", "I have saved the Recovery Key in a safe place"),
            createPage);
        savedConfirmCheck_->setEnabled(false);
        cl->addWidget(savedConfirmCheck_);

        auto* bottomRow = new QHBoxLayout();
        bottomRow->addStretch(1);
        finishCreateBtn_ = new QPushButton(trUi("Продолжить", "Continue"), createPage);
        finishCreateBtn_->setObjectName(QStringLiteral("primaryButton"));
        finishCreateBtn_->setEnabled(false);
        bottomRow->addWidget(finishCreateBtn_);
        cl->addLayout(bottomRow);

        tabs_->addTab(createPage, trUi("Создать новый профиль", "Create New Profile"));

        connect(createBtn_, &QPushButton::clicked, this, &IdentityWizardDialog::onCreateProfileClicked);
        connect(copyRecoveryBtn_, &QPushButton::clicked, this, &IdentityWizardDialog::onCopyRecoveryClicked);
        connect(savedConfirmCheck_, &QCheckBox::toggled, finishCreateBtn_, &QPushButton::setEnabled);
        connect(finishCreateBtn_, &QPushButton::clicked, this, &QDialog::accept);
    }

    // Tab 2: Restore from Recovery Key
    auto* restorePage = new QWidget(tabs_);
    auto* rl = new QVBoxLayout(restorePage);
    rl->setContentsMargins(14, 14, 14, 14);
    rl->setSpacing(10);

    rl->addWidget(new QLabel(trUi("Никнейм:", "Nickname:"), restorePage));
    restoreNickEdit_ = new QLineEdit(restorePage);
    restoreNickEdit_->setMaxLength(32);
    restoreNickEdit_->setPlaceholderText(trUi("Ваш никнейм", "Your nickname"));
    if (engine_ && engine_->getIdentity().isInitialized) {
        restoreNickEdit_->setText(QString::fromStdString(engine_->getIdentity().nickname));
    }
    rl->addWidget(restoreNickEdit_);

    rl->addWidget(new QLabel(
        trUi("Recovery Key (56 символов Base32, дефисы игнорируются):",
             "Recovery Key (56 Base32 characters, hyphens ignored):"),
        restorePage));
    restoreKeyEdit_ = new QTextEdit(restorePage);
    restoreKeyEdit_->setMaximumHeight(96);
    restoreKeyEdit_->setPlaceholderText(QStringLiteral("XXXX-XXXX-XXXX-..."));
    rl->addWidget(restoreKeyEdit_);

    restoreErrorLabel_ = new QLabel(restorePage);
    restoreErrorLabel_->setStyleSheet(QStringLiteral("color: #EF4444;"));
    restoreErrorLabel_->setWordWrap(true);
    restoreErrorLabel_->hide();
    rl->addWidget(restoreErrorLabel_);

    rl->addStretch(1);
    auto* restoreBottom = new QHBoxLayout();
    restoreBottom->addStretch(1);
    if (mode == Mode::RestoreOnly) {
        auto* cancelBtn = new QPushButton(trUi("Отмена", "Cancel"), restorePage);
        connect(cancelBtn, &QPushButton::clicked, this, &QDialog::reject);
        restoreBottom->addWidget(cancelBtn);
    }
    restoreBtn_ = new QPushButton(trUi("Восстановить профиль", "Restore Profile"), restorePage);
    restoreBtn_->setObjectName(QStringLiteral("primaryButton"));
    restoreBottom->addWidget(restoreBtn_);
    rl->addLayout(restoreBottom);

    tabs_->addTab(restorePage, trUi("Восстановить по Recovery Key", "Restore from Recovery Key"));
    connect(restoreBtn_, &QPushButton::clicked, this, &IdentityWizardDialog::onRestoreProfileClicked);
}

void IdentityWizardDialog::onCreateProfileClicked() {
    createErrorLabel_->hide();
    const QString nick = createNickEdit_->text().trimmed();
    if (nick.isEmpty()) {
        createErrorLabel_->setText(trUi("Введите никнейм (1–32 символа).", "Enter a nickname (1–32 characters)."));
        createErrorLabel_->show();
        return;
    }
    if (!engine_) {
        return;
    }
    const auto recKey = engine_->createNewIdentity(nick.toStdString());
    if (!recKey.has_value()) {
        createErrorLabel_->setText(trUi("Не удалось создать идентичность Ed25519.", "Failed to create Ed25519 identity."));
        createErrorLabel_->show();
        return;
    }

    recoveryOutput_->setPlainText(QString::fromStdString(*recKey));
    copyRecoveryBtn_->setEnabled(true);
    savedConfirmCheck_->setEnabled(true);
    createNickEdit_->setEnabled(false);
    createBtn_->setEnabled(false);
}

void IdentityWizardDialog::onCopyRecoveryClicked() {
    if (QClipboard* cb = QApplication::clipboard()) {
        cb->setText(recoveryOutput_->toPlainText());
        copyRecoveryBtn_->setText(trUi("Скопировано!", "Copied!"));
    }
}

void IdentityWizardDialog::onRestoreProfileClicked() {
    restoreErrorLabel_->hide();
    const QString nick = restoreNickEdit_->text().trimmed();
    const QString key = restoreKeyEdit_->toPlainText().trimmed();
    if (nick.isEmpty()) {
        restoreErrorLabel_->setText(trUi("Введите никнейм.", "Enter a nickname."));
        restoreErrorLabel_->show();
        return;
    }
    if (key.isEmpty()) {
        restoreErrorLabel_->setText(trUi("Вставьте Recovery Key.", "Paste your Recovery Key."));
        restoreErrorLabel_->show();
        return;
    }
    if (!engine_ || !engine_->restoreIdentityFromRecoveryKey(key.toStdString(), nick.toStdString())) {
        restoreErrorLabel_->setText(
            trUi("Неверный Recovery Key (ошибка формата или контрольной суммы).",
                 "Invalid Recovery Key (invalid format or checksum)."));
        restoreErrorLabel_->show();
        return;
    }
    accept();
}

} // namespace kvp::ui
