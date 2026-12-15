#include "ui/VoiceOverlayWindow.h"
#include "ui/ChatMessageFormatter.h"
#include "ui/UiLocalization.h"

#include <QDateTime>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QPainter>
#include <QScreen>
#include <QShowEvent>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>

namespace kvp::ui {

namespace {

QString compactOverlayText(const QString& raw, int maxLen = 140) {
    QString s = raw;
    s.replace(QStringLiteral("\r\n"), QStringLiteral(" "));
    s.replace(QLatin1Char('\n'), QStringLiteral(" "));
    s.replace(QLatin1Char('\r'), QStringLiteral(" "));
    s.replace(QLatin1Char('\t'), QStringLiteral(" "));
    s = s.simplified();
    if (s.size() > maxLen) {
        s = s.left(maxLen - 1) + QStringLiteral("…");
    }
    return s;
}

} // namespace

VoiceOverlayWindow::VoiceOverlayWindow(QWidget* parent)
    : QWidget(parent) {
    setWindowFlags(Qt::WindowStaysOnTopHint |
                   Qt::FramelessWindowHint |
                   Qt::Tool |
                   Qt::WindowTransparentForInput);
    setAttribute(Qt::WA_TranslucentBackground);
    setAttribute(Qt::WA_ShowWithoutActivating);
    setMinimumWidth(220);
    setMaximumWidth(280);

    layout_ = new QVBoxLayout(this);
    layout_->setContentsMargins(10, 8, 10, 8);
    layout_->setSpacing(4);

    statusLabel_ = new QLabel(QStringLiteral("KVP OVERLAY"), this);
    statusLabel_->setStyleSheet(QStringLiteral("color: #8B95A7; font-size: 11px; font-weight: 600;"));
    lastStatusVisualState_ = 0;
    layout_->addWidget(statusLabel_);

    speakersContainer_ = new QWidget(this);
    speakersLayout_ = new QVBoxLayout(speakersContainer_);
    speakersLayout_->setContentsMargins(0, 2, 0, 0);
    speakersLayout_->setSpacing(3);
    layout_->addWidget(speakersContainer_);

    chatContainer_ = new QWidget(this);
    chatLayout_ = new QVBoxLayout(chatContainer_);
    chatLayout_->setContentsMargins(0, 4, 0, 0);
    chatLayout_->setSpacing(4);

    chatDivider_ = new QFrame(chatContainer_);
    chatDivider_->setFixedHeight(1);
    chatDivider_->setStyleSheet(QStringLiteral("background-color: rgba(45, 51, 67, 200); border: none;"));
    chatLayout_->addWidget(chatDivider_);

    chatMessagesLayout_ = new QVBoxLayout();
    chatMessagesLayout_->setContentsMargins(0, 0, 0, 0);
    chatMessagesLayout_->setSpacing(2);
    chatLayout_->addLayout(chatMessagesLayout_);

    chatContainer_->setVisible(false);
    layout_->addWidget(chatContainer_);

    chatCleanupTimer_ = new QTimer(this);
    chatCleanupTimer_->setSingleShot(true);
    connect(chatCleanupTimer_, &QTimer::timeout, this, &VoiceOverlayWindow::pruneExpiredChatMessages);
}

void VoiceOverlayWindow::configure(OverlayCorner corner,
                                   int opacityPercent,
                                   bool showChatMessages,
                                   int chatDurationSec) {
    corner_ = corner;
    opacityPercent_ = std::clamp(opacityPercent, 30, 100);
    showChatMessages_ = showChatMessages;
    chatDurationSec_ = std::clamp(chatDurationSec, 1, 30);
    setWindowOpacity(static_cast<double>(opacityPercent_) / 100.0);

    if (!showChatMessages_) {
        chatMessages_.clear();
        if (chatCleanupTimer_) {
            chatCleanupTimer_->stop();
        }
        dirty_ = true;
    } else if (!chatMessages_.empty()) {
        const qint64 maxExpiry = QDateTime::currentMSecsSinceEpoch() +
                                 static_cast<qint64>(chatDurationSec_) * 1000;
        for (auto& entry : chatMessages_) {
            entry.expiresAtMs = std::min(entry.expiresAtMs, maxExpiry);
        }
        scheduleChatCleanupTimer();
    }

    if (isVisible()) {
        if (dirty_) {
            rebuildContent();
        } else {
            reposition();
        }
    } else {
        dirty_ = true;
    }
}

void VoiceOverlayWindow::setLocalStatus(bool selfMuted, bool deafened, bool pttActive, bool whisperActive) {
    if (selfMuted_ == selfMuted &&
        deafened_ == deafened &&
        pttActive_ == pttActive &&
        whisperActive_ == whisperActive) {
        return;
    }
    selfMuted_ = selfMuted;
    deafened_ = deafened;
    pttActive_ = pttActive;
    whisperActive_ = whisperActive;
    dirty_ = true;
    if (isVisible()) {
        rebuildContent();
    }
}

void VoiceOverlayWindow::setUsers(const std::vector<kvp::UserInfo>& users) {
    users_ = users;
    dirty_ = true;
    if (isVisible()) {
        rebuildContent();
    }
}

void VoiceOverlayWindow::updateSpeaking(uint32_t userId, bool isSpeaking, kvp::RadioPreset preset) {
    bool changed = false;
    for (auto& u : users_) {
        if (u.id == userId) {
            if (u.isSpeaking != isSpeaking || u.activeRadioPreset != preset) {
                u.isSpeaking = isSpeaking;
                u.activeRadioPreset = preset;
                changed = true;
            }
            break;
        }
    }
    if (!changed) {
        return;
    }
    dirty_ = true;
    if (isVisible()) {
        rebuildContent();
    }
}

void VoiceOverlayWindow::addChatMessage(const kvp::ChatMessage& msg, uint32_t selfUserId) {
    if (!showChatMessages_) {
        return;
    }

    OverlayChatEntry entry;
    entry.senderId = msg.senderId;
    entry.senderNick = QString::fromUtf8(msg.senderNick.data(), static_cast<qsizetype>(msg.senderNick.size()));
    entry.fallbackText = QString::fromUtf8(msg.text.data(), static_cast<qsizetype>(msg.text.size()));
    entry.systemEvent = msg.systemEvent;
    entry.isSystem = msg.isSystem;
    entry.isSelf = (!msg.isSystem && selfUserId != 0 && msg.senderId == selfUserId);
    entry.expiresAtMs = QDateTime::currentMSecsSinceEpoch() +
                        static_cast<qint64>(chatDurationSec_) * 1000;

    chatMessages_.push_back(std::move(entry));
    while (chatMessages_.size() > kMaxOverlayChatMessages) {
        chatMessages_.pop_front();
    }

    scheduleChatCleanupTimer();
    dirty_ = true;
    if (isVisible()) {
        rebuildContent();
    }
}

void VoiceOverlayWindow::clearChatMessages() {
    if (chatMessages_.empty()) {
        return;
    }
    chatMessages_.clear();
    if (chatCleanupTimer_) {
        chatCleanupTimer_->stop();
    }
    dirty_ = true;
    if (isVisible()) {
        rebuildContent();
    }
}

void VoiceOverlayWindow::retranslateUi() {
    dirty_ = true;
    if (isVisible()) {
        rebuildContent();
    }
}

void VoiceOverlayWindow::showEvent(QShowEvent* event) {
    QWidget::showEvent(event);
    pruneExpiredChatMessages();
    if (dirty_) {
        rebuildContent();
    } else {
        reposition();
    }
}

void VoiceOverlayWindow::paintEvent(QPaintEvent* /*event*/) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setBrush(QColor(15, 17, 21, 215));
    const bool anySpeaking = std::any_of(users_.begin(), users_.end(),
                                         [](const kvp::UserInfo& u) { return u.isSpeaking; });
    const QColor borderColor = (pttActive_ || whisperActive_ || anySpeaking)
        ? QColor(34, 197, 94, 220)
        : QColor(45, 51, 67, 220);
    p.setPen(QPen(borderColor, 1.2));
    p.drawRoundedRect(rect().adjusted(1, 1, -1, -1), 8, 8);
}

void VoiceOverlayWindow::pruneExpiredChatMessages() {
    if (chatMessages_.empty()) {
        if (chatCleanupTimer_) {
            chatCleanupTimer_->stop();
        }
        return;
    }

    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    bool removed = false;
    while (!chatMessages_.empty() && chatMessages_.front().expiresAtMs <= nowMs) {
        chatMessages_.pop_front();
        removed = true;
    }
    for (auto it = chatMessages_.begin(); it != chatMessages_.end();) {
        if (it->expiresAtMs <= nowMs) {
            it = chatMessages_.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }

    scheduleChatCleanupTimer();
    if (removed) {
        dirty_ = true;
        if (isVisible()) {
            rebuildContent();
        }
    }
}

void VoiceOverlayWindow::scheduleChatCleanupTimer() {
    if (!chatCleanupTimer_) {
        return;
    }
    if (chatMessages_.empty()) {
        chatCleanupTimer_->stop();
        return;
    }

    qint64 earliest = chatMessages_.front().expiresAtMs;
    for (const auto& entry : chatMessages_) {
        earliest = std::min(earliest, entry.expiresAtMs);
    }
    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    const int delayMs = static_cast<int>(std::clamp<qint64>(earliest - nowMs + 10, 10, 60000));
    chatCleanupTimer_->start(delayMs);
}

void VoiceOverlayWindow::rebuildContent() {
    dirty_ = false;

    QStringList flags;
    if (deafened_) {
        flags << QStringLiteral("DEAFEN");
    } else if (selfMuted_) {
        flags << QStringLiteral("MUTE");
    } else if (whisperActive_) {
        flags << QStringLiteral("WHISPER");
    } else if (pttActive_) {
        flags << QStringLiteral("PTT TX");
    } else {
        flags << QStringLiteral("KVP OVERLAY");
    }
    statusLabel_->setText(flags.join(QStringLiteral(" · ")));

    const int nextVisualState = (deafened_ || selfMuted_) ? 2 : ((pttActive_ || whisperActive_) ? 1 : 0);
    if (nextVisualState != lastStatusVisualState_) {
        lastStatusVisualState_ = nextVisualState;
        if (nextVisualState == 2) {
            statusLabel_->setStyleSheet(QStringLiteral("color: #EF4444; font-size: 11px; font-weight: 700;"));
        } else if (nextVisualState == 1) {
            statusLabel_->setStyleSheet(QStringLiteral("color: #22C55E; font-size: 11px; font-weight: 700;"));
        } else {
            statusLabel_->setStyleSheet(QStringLiteral("color: #8B95A7; font-size: 11px; font-weight: 600;"));
        }
    }

    while (QLayoutItem* item = speakersLayout_->takeAt(0)) {
        if (item->widget()) {
            item->widget()->deleteLater();
        }
        delete item;
    }

    int count = 0;
    for (const auto& u : users_) {
        if (!u.isSpeaking) {
            continue;
        }
        const auto preset = u.localRadioOverride.value_or(u.activeRadioPreset);
        const bool radio = (preset != kvp::RadioPreset::Clean);
        QString badge;
        if (preset == kvp::RadioPreset::TacticalVHF) badge = QStringLiteral(" [VHF]");
        else if (preset == kvp::RadioPreset::CivilianCB) badge = QStringLiteral(" [CB]");
        else if (preset == kvp::RadioPreset::Intercom) badge = QStringLiteral(" [INT]");

        auto* row = new QWidget(speakersContainer_);
        auto* rowLayout = new QHBoxLayout(row);
        rowLayout->setContentsMargins(0, 0, 0, 0);
        rowLayout->setSpacing(6);

        auto* lbl = new QLabel(
            QStringLiteral("● %1%2").arg(QString::fromStdString(u.nickname), badge),
            row);
        lbl->setStyleSheet(radio
                               ? QStringLiteral("color: #F59E0B; font-size: 12px; font-weight: 600;")
                               : QStringLiteral("color: #22C55E; font-size: 12px; font-weight: 600;"));
        rowLayout->addWidget(lbl);

        if (u.isPrioritySpeaker) {
            auto* prioLbl = new QLabel(trUi("★ ПРИОР", "★ PRIO"), row);
            prioLbl->setStyleSheet(QStringLiteral(
                "color: #FDE047; background-color: rgba(250, 204, 21, 38); "
                "border: 1px solid #FACC15; border-radius: 4px; "
                "padding: 0px 4px; font-size: 10px; font-weight: 700;"));
            rowLayout->addWidget(prioLbl);
        }
        rowLayout->addStretch(1);

        speakersLayout_->addWidget(row);
        ++count;
    }

    if (count == 0) {
        auto* idle = new QLabel(trUi("Нет активных говорящих", "No active speakers"), speakersContainer_);
        idle->setStyleSheet(QStringLiteral("color: #64748B; font-size: 11px;"));
        speakersLayout_->addWidget(idle);
    }

    while (QLayoutItem* item = chatMessagesLayout_->takeAt(0)) {
        if (item->widget()) {
            item->widget()->deleteLater();
        }
        delete item;
    }

    const bool showChatBlock = showChatMessages_ && !chatMessages_.empty();
    chatContainer_->setVisible(showChatBlock);
    if (showChatBlock) {
        for (const auto& entry : chatMessages_) {
            auto* msgLbl = new QLabel(chatContainer_);
            msgLbl->setWordWrap(true);
            msgLbl->setTextFormat(Qt::RichText);
            msgLbl->setStyleSheet(QStringLiteral("font-size: 11px;"));

            if (entry.isSystem) {
                const QString sysText = compactOverlayText(
                    formatSystemEventText(entry.systemEvent, entry.fallbackText));
                msgLbl->setText(
                    QStringLiteral("<span style=\"color:#60A5FA;\">•</span> "
                                   "<span style=\"color:#94A3B8; font-style:italic;\">%1</span>")
                        .arg(sysText.toHtmlEscaped()));
            } else {
                const QString nick = entry.senderNick.isEmpty()
                    ? QStringLiteral("User #%1").arg(entry.senderId)
                    : entry.senderNick;
                const QString nickColor = entry.isSelf
                    ? QStringLiteral("#60A5FA")
                    : QStringLiteral("#93C5FD");
                const QString body = compactOverlayText(entry.fallbackText);
                msgLbl->setText(
                    QStringLiteral("<span style=\"color:%1; font-weight:600;\">%2:</span> "
                                   "<span style=\"color:#E6EAF2;\">%3</span>")
                        .arg(nickColor, nick.toHtmlEscaped(), body.toHtmlEscaped()));
            }
            chatMessagesLayout_->addWidget(msgLbl);
        }
    }

    if (layout_) {
        layout_->activate();
    }
    adjustSize();
    reposition();
    update();
}

void VoiceOverlayWindow::reposition() {
    QScreen* screen = QGuiApplication::primaryScreen();
    if (!screen) {
        return;
    }
    const QRect area = screen->availableGeometry();
    const int margin = 16;
    int x = area.left() + margin;
    int y = area.top() + margin;

    switch (corner_) {
    case OverlayCorner::TopLeft:
        x = area.left() + margin;
        y = area.top() + margin;
        break;
    case OverlayCorner::TopRight:
        x = area.right() - width() - margin;
        y = area.top() + margin;
        break;
    case OverlayCorner::BottomLeft:
        x = area.left() + margin;
        y = area.bottom() - height() - margin;
        break;
    case OverlayCorner::BottomRight:
        x = area.right() - width() - margin;
        y = area.bottom() - height() - margin;
        break;
    }
    move(x, y);
}

} // namespace kvp::ui
