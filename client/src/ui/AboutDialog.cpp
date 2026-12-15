#include "ui/AboutDialog.h"
#include "core/VoiceCoreEngine.h"
#include "ui/ThemeHelper.h"
#include "ui/UiLocalization.h"

#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPixmap>
#include <QPushButton>
#include <QVBoxLayout>

namespace kvp::ui {

AboutDialog::AboutDialog(QWidget* parent)
    : QDialog(parent) {
    setWindowTitle(trUi("О программе", "About"));
    setWindowIcon(buildAppIcon());
    setModal(true);
    setFixedWidth(460);

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(20, 18, 20, 18);
    root->setSpacing(12);

    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(12);

    auto* logoLabel = new QLabel(this);
    const QPixmap logoPm(QStringLiteral(":/kvp/kvp_logo_64.png"));
    if (!logoPm.isNull()) {
        logoLabel->setPixmap(logoPm.scaled(48, 48, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    }
    logoLabel->setFixedSize(48, 48);
    headerRow->addWidget(logoLabel);

    auto* titleBox = new QVBoxLayout();
    titleBox->setSpacing(2);
    auto* titleLabel = new QLabel(QStringLiteral("Kestrel Voice"), this);
    QFont tf = titleLabel->font();
    tf.setPointSize(tf.pointSize() + 4);
    tf.setBold(true);
    titleLabel->setFont(tf);
    titleBox->addWidget(titleLabel);

    auto* subtitleLabel = new QLabel(QStringLiteral("Kestrel Voice Protocol (KVP)"), this);
    subtitleLabel->setObjectName(QStringLiteral("secondaryLabel"));
    titleBox->addWidget(subtitleLabel);
    headerRow->addLayout(titleBox, 1);

    auto* versionBadge = new QLabel(
        QStringLiteral("v%1").arg(QString::fromLatin1(kvp::kClientVersion)), this);
    versionBadge->setObjectName(QStringLiteral("statusBadge"));
    versionBadge->setAlignment(Qt::AlignCenter);
    versionBadge->setStyleSheet(QStringLiteral("color: #3B82F6; border-color: #3B82F6;"));
    headerRow->addWidget(versionBadge, 0, Qt::AlignTop);
    root->addLayout(headerRow);

    auto* descLabel = new QLabel(
        trUi("Низколатентный игровой голосовой чат поверх Kestrel Voice Protocol (KVP) "
             "с 1-RTT криптографическим хендшейком, шифрованием и клиентской DSP-рацией.",
             "Low-latency gaming voice chat over Kestrel Voice Protocol (KVP) "
             "with a 1-RTT cryptographic handshake, encryption, and client-side radio DSP."),
        this);
    descLabel->setObjectName(QStringLiteral("secondaryLabel"));
    descLabel->setWordWrap(true);
    root->addWidget(descLabel);

    auto* infoCard = new QFrame(this);
    infoCard->setObjectName(QStringLiteral("panelCard"));
    auto* infoForm = new QFormLayout(infoCard);
    infoForm->setContentsMargins(14, 12, 14, 12);
    infoForm->setSpacing(8);

    auto* protoLabel = new QLabel(
        QStringLiteral("Kestrel Voice Protocol (KVP) v%1").arg(QString::fromLatin1(kvp::kProtocolVersion)),
        infoCard);
    infoForm->addRow(trUi("Протокол:", "Protocol:"), protoLabel);

    auto* authorLabel = new QLabel(QStringLiteral("BTemplar"), infoCard);
    QFont af = authorLabel->font();
    af.setBold(true);
    authorLabel->setFont(af);
    infoForm->addRow(trUi("Автор:", "Author:"), authorLabel);

    auto* githubLabel = new QLabel(
        QStringLiteral("<a href=\"https://github.com/BTemplar\" "
                       "style=\"color: #3B82F6; text-decoration: none;\">"
                       "https://github.com/BTemplar</a>"),
        infoCard);
    githubLabel->setTextFormat(Qt::RichText);
    githubLabel->setTextInteractionFlags(Qt::TextBrowserInteraction);
    githubLabel->setOpenExternalLinks(true);
    infoForm->addRow(trUi("GitHub:", "GitHub:"), githubLabel);

    root->addWidget(infoCard);

    auto* btnRow = new QHBoxLayout();
    btnRow->addStretch(1);
    auto* closeBtn = new QPushButton(trUi("Закрыть", "Close"), this);
    closeBtn->setObjectName(QStringLiteral("primaryButton"));
    closeBtn->setDefault(true);
    closeBtn->setMinimumWidth(100);
    connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
    btnRow->addWidget(closeBtn);
    root->addLayout(btnRow);
}

} // namespace kvp::ui
