#include "ui/RoomTreeWidget.h"
#include "ui/ThemeHelper.h"
#include "ui/UiLocalization.h"

#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPushButton>
#include <QSlider>
#include <QSpinBox>
#include <QStyledItemDelegate>
#include <QWidgetAction>

#include <algorithm>
#include <unordered_map>

namespace kvp::ui {
namespace {

enum ItemRole : int {
    RoleKind = Qt::UserRole + 1,      // 1 = Room, 2 = User
    RoleEntityId = Qt::UserRole + 2,  // roomId or userId
    RoleSpeaking = Qt::UserRole + 3,
    RoleRadioPreset = Qt::UserRole + 4,
    RoleMuted = Qt::UserRole + 5,
    RoleDeafened = Qt::UserRole + 6,
    RoleServerMuted = Qt::UserRole + 7,
    RoleLocalMuted = Qt::UserRole + 8,
    RoleIsSelf = Qt::UserRole + 9,
    RoleSubText = Qt::UserRole + 10,
    RolePrioritySpeaker = Qt::UserRole + 11
};

QString radioShortTag(kvp::RadioPreset preset) {
    switch (preset) {
    case kvp::RadioPreset::Clean: return {};
    case kvp::RadioPreset::TacticalVHF: return QStringLiteral("VHF");
    case kvp::RadioPreset::CivilianCB: return QStringLiteral("CB");
    case kvp::RadioPreset::Intercom: return QStringLiteral("INT");
    }
    return {};
}

class RoomUserDelegate final : public QStyledItemDelegate {
public:
    using QStyledItemDelegate::QStyledItemDelegate;

    void paint(QPainter* painter, const QStyleOptionViewItem& option,
               const QModelIndex& index) const override {
        const int kind = index.data(RoleKind).toInt();
        if (kind != 2) {
            QStyledItemDelegate::paint(painter, option, index);
            return;
        }

        painter->save();
        painter->setRenderHint(QPainter::Antialiasing, true);

        const bool speaking = index.data(RoleSpeaking).toBool();
        const bool isPriority = index.data(RolePrioritySpeaker).toBool();
        const auto preset = static_cast<kvp::RadioPreset>(index.data(RoleRadioPreset).toInt());
        const bool isRadio = (preset != kvp::RadioPreset::Clean);
        const bool selected = option.state.testFlag(QStyle::State_Selected);
        const bool hovered = option.state.testFlag(QStyle::State_MouseOver);

        QRect bgRect = option.rect.adjusted(2, 1, -2, -1);
        if (speaking) {
            const QColor accent = isRadio ? QColor(0xF5, 0x9E, 0x0B) : QColor(0x22, 0xC5, 0x5E);
            QColor fill = accent;
            fill.setAlpha(selected ? 75 : 42);
            painter->setBrush(fill);
            painter->setPen(QPen(accent, 1.8));
            painter->drawRoundedRect(bgRect, 5, 5);
        } else if (selected) {
            painter->setBrush(QColor(0x1E, 0x3A, 0x5F));
            painter->setPen(isPriority ? QPen(QColor(0xFA, 0xCC, 0x15, 140), 1.1) : QPen(Qt::NoPen));
            painter->drawRoundedRect(bgRect, 5, 5);
        } else if (hovered) {
            painter->setBrush(QColor(0x22, 0x27, 0x33));
            painter->setPen(isPriority ? QPen(QColor(0xFA, 0xCC, 0x15, 110), 1.0) : QPen(Qt::NoPen));
            painter->drawRoundedRect(bgRect, 5, 5);
        } else if (isPriority) {
            painter->setBrush(QColor(0xFA, 0xCC, 0x15, 18));
            painter->setPen(QPen(QColor(0xFA, 0xCC, 0x15, 100), 1.0));
            painter->drawRoundedRect(bgRect, 5, 5);
        }

        // Indicator dot
        const int dotSize = 9;
        const QRect dotRect(bgRect.left() + 8,
                            bgRect.center().y() - dotSize / 2,
                            dotSize, dotSize);
        QColor dotColor(0x47, 0x55, 0x69);
        if (index.data(RoleDeafened).toBool() || index.data(RoleMuted).toBool() ||
            index.data(RoleServerMuted).toBool() || index.data(RoleLocalMuted).toBool()) {
            dotColor = QColor(0xEF, 0x44, 0x44);
        }
        if (speaking) {
            dotColor = isRadio ? QColor(0xF5, 0x9E, 0x0B) : QColor(0x22, 0xC5, 0x5E);
        }
        painter->setBrush(dotColor);
        painter->setPen(isPriority ? QPen(QColor(0xFA, 0xCC, 0x15), 1.2) : QPen(Qt::NoPen));
        painter->drawEllipse(dotRect);

        // Main nickname + role text
        const QString title = index.data(Qt::DisplayRole).toString();
        const QString sub = index.data(RoleSubText).toString();

        int leftX = dotRect.right() + 8;
        QFont f = option.font;
        if (index.data(RoleIsSelf).toBool()) {
            f.setBold(true);
        }
        painter->setFont(f);
        painter->setPen(QColor(0xE6, 0xEA, 0xF2));

        const QFontMetrics fm(f);
        const int titleWidth = fm.horizontalAdvance(title);
        const QRect titleRect(leftX, bgRect.top(), std::min(titleWidth + 8, bgRect.right() - leftX), bgRect.height());
        painter->drawText(titleRect, Qt::AlignVCenter | Qt::AlignLeft, title);
        leftX += titleRect.width() + 4;

        // Priority Speaker badge
        if (isPriority && leftX + 60 < bgRect.right()) {
            const QString pTag = trUi("★ ПРИОР", "★ PRIO");
            QFont pf = option.font;
            pf.setPointSize(std::max(8, pf.pointSize() - 2));
            pf.setBold(true);
            painter->setFont(pf);
            const QFontMetrics pfm(pf);
            const int pw = pfm.horizontalAdvance(pTag) + 10;
            const QRect pRect(leftX, bgRect.center().y() - 9, pw, 18);
            painter->setBrush(QColor(0xFA, 0xCC, 0x15, 42));
            painter->setPen(QPen(QColor(0xFA, 0xCC, 0x15), 1.1));
            painter->drawRoundedRect(pRect, 4, 4);
            painter->setPen(QColor(0xFD, 0xE0, 0x47));
            painter->drawText(pRect, Qt::AlignCenter, pTag);
            leftX += pw + 6;
        }

        // Speaking Radio badge
        const QString rTag = radioShortTag(preset);
        if (speaking && !rTag.isEmpty() && leftX + 40 < bgRect.right()) {
            QFont bf = option.font;
            bf.setPointSize(std::max(8, bf.pointSize() - 2));
            bf.setBold(true);
            painter->setFont(bf);
            const QFontMetrics bfm(bf);
            const int bw = bfm.horizontalAdvance(rTag) + 10;
            const QRect bRect(leftX, bgRect.center().y() - 9, bw, 18);
            painter->setBrush(QColor(0xF5, 0x9E, 0x0B, 45));
            painter->setPen(QPen(QColor(0xF5, 0x9E, 0x0B), 1.0));
            painter->drawRoundedRect(bRect, 4, 4);
            painter->setPen(QColor(0xF5, 0x9E, 0x0B));
            painter->drawText(bRect, Qt::AlignCenter, rTag);
            leftX += bw + 6;
        }

        // Secondary tags (role, mute/deafen/vol)
        if (!sub.isEmpty() && leftX < bgRect.right() - 10) {
            QFont sf = option.font;
            sf.setPointSize(std::max(8, sf.pointSize() - 1));
            painter->setFont(sf);
            painter->setPen(QColor(0x8B, 0x95, 0xA7));
            const QRect subRect(leftX, bgRect.top(), bgRect.right() - leftX - 6, bgRect.height());
            const QString elided = QFontMetrics(sf).elidedText(sub, Qt::ElideRight, subRect.width());
            painter->drawText(subRect, Qt::AlignVCenter | Qt::AlignRight, elided);
        }

        painter->restore();
    }

    QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override {
        QSize s = QStyledItemDelegate::sizeHint(option, index);
        s.setHeight(std::max(s.height(), index.data(RoleKind).toInt() == 2 ? 28 : 26));
        return s;
    }
};

} // namespace

RoomTreeWidget::RoomTreeWidget(QWidget* parent)
    : QTreeWidget(parent) {
    setHeaderHidden(true);
    setIndentation(18);
    setAnimated(true);
    setContextMenuPolicy(Qt::CustomContextMenu);
    setItemDelegate(new RoomUserDelegate(this));

    connect(this, &QTreeWidget::itemDoubleClicked,
            this, &RoomTreeWidget::onItemDoubleClicked);
    connect(this, &QWidget::customContextMenuRequested,
            this, &RoomTreeWidget::onContextMenuRequested);
}

void RoomTreeWidget::setSelfInfo(uint32_t selfUserId, uint64_t selfPermissions) {
    const bool changed = (selfUserId_ != selfUserId || selfPermissions_ != selfPermissions);
    selfUserId_ = selfUserId;
    selfPermissions_ = selfPermissions;
    if (changed && !users_.empty()) {
        rebuildTree();
    }
}

void RoomTreeWidget::setRooms(const std::vector<kvp::RoomInfo>& rooms) {
    rooms_ = rooms;
    rebuildTree();
}

void RoomTreeWidget::setUsers(const std::vector<kvp::UserInfo>& users) {
    users_ = users;
    rebuildTree();
}

void RoomTreeWidget::upsertUser(const kvp::UserInfo& user) {
    bool found = false;
    for (auto& u : users_) {
        if (u.id == user.id) {
            const bool prevSpeaking = u.isSpeaking;
            const auto prevPreset = u.activeRadioPreset;
            u = user;
            if (!u.isSpeaking && prevSpeaking &&
                !u.isSelfMuted && !u.isDeafened && !u.isServerMuted) {
                u.isSpeaking = true;
                u.activeRadioPreset = prevPreset;
            }
            found = true;
            break;
        }
    }
    if (!found) {
        users_.push_back(user);
    }
    rebuildTree();
}

void RoomTreeWidget::removeUser(uint32_t userId) {
    users_.erase(std::remove_if(users_.begin(), users_.end(),
                                [userId](const kvp::UserInfo& u) { return u.id == userId; }),
                 users_.end());
    rebuildTree();
}

void RoomTreeWidget::setUserSpeaking(uint32_t userId, bool isSpeaking, kvp::RadioPreset preset) {
    kvp::RadioPreset effectivePreset = preset;
    for (auto& u : users_) {
        if (u.id == userId) {
            u.isSpeaking = isSpeaking;
            u.activeRadioPreset = preset;
            effectivePreset = u.localRadioOverride.value_or(preset);
            break;
        }
    }
    // Быстрое обновление данных элемента без полной перестройки дерева
    for (int i = 0; i < topLevelItemCount(); ++i) {
        std::vector<QTreeWidgetItem*> stack{topLevelItem(i)};
        while (!stack.empty()) {
            QTreeWidgetItem* item = stack.back();
            stack.pop_back();
            if (item->data(0, RoleKind).toInt() == 2 &&
                item->data(0, RoleEntityId).toUInt() == userId) {
                item->setData(0, RoleSpeaking, isSpeaking);
                item->setData(0, RoleRadioPreset, static_cast<int>(effectivePreset));
                const QModelIndex idx = indexFromItem(item, 0);
                if (idx.isValid()) {
                    viewport()->update(visualRect(idx));
                } else {
                    viewport()->update();
                }
                return;
            }
            for (int c = 0; c < item->childCount(); ++c) {
                stack.push_back(item->child(c));
            }
        }
    }
}

void RoomTreeWidget::clearAll() {
    rooms_.clear();
    users_.clear();
    selfUserId_ = 0;
    selfPermissions_ = kvp::Permission::None;
    clear();
}

void RoomTreeWidget::retranslateUi() {
    if (!rooms_.empty() || !users_.empty()) {
        rebuildTree();
    } else {
        viewport()->update();
    }
}

void RoomTreeWidget::rebuildTree() {
    clear();

    std::unordered_map<uint32_t, int> roomCounts;
    for (const auto& u : users_) {
        ++roomCounts[u.roomId];
    }

    std::unordered_map<uint32_t, QTreeWidgetItem*> roomItems;
    // Сначала создаём все элементы комнат
    for (const auto& r : rooms_) {
        const int cnt = roomCounts[r.id];
        QString label = QString::fromStdString(r.name);
        if (r.maxUsers > 0) {
            label += QStringLiteral("  (%1 / %2)").arg(cnt).arg(r.maxUsers);
        } else {
            label += QStringLiteral("  (%1)").arg(cnt);
        }
        if (!r.isPermanent) {
            label += trUi("  [Временная]", "  [Temporary]");
        }

        auto* item = new QTreeWidgetItem();
        item->setText(0, label);
        item->setData(0, RoleKind, 1);
        item->setData(0, RoleEntityId, r.id);
        QFont f = item->font(0);
        f.setBold(true);
        item->setFont(0, f);
        roomItems[r.id] = item;
    }

    // Выстраиваем иерархию parentId
    for (const auto& r : rooms_) {
        QTreeWidgetItem* item = roomItems[r.id];
        if (r.parentId != 0 && roomItems.count(r.parentId) > 0 && r.parentId != r.id) {
            roomItems[r.parentId]->addChild(item);
        } else {
            addTopLevelItem(item);
        }
    }

    // Добавляем участников внутрь их комнат
    for (const auto& u : users_) {
        auto it = roomItems.find(u.roomId);
        if (it == roomItems.end()) {
            continue;
        }
        auto* uItem = new QTreeWidgetItem(it->second);
        const bool isSelf = u.isSelf || (selfUserId_ != 0 && u.id == selfUserId_);
        QString name = QString::fromStdString(u.nickname);
        if (isSelf) {
            name += trUi(" (Вы)", " (You)");
        }
        uItem->setText(0, name);
        uItem->setData(0, RoleKind, 2);
        uItem->setData(0, RoleEntityId, u.id);
        uItem->setData(0, RoleSpeaking, u.isSpeaking);

        const kvp::RadioPreset displayPreset = u.localRadioOverride.value_or(u.activeRadioPreset);
        uItem->setData(0, RoleRadioPreset, static_cast<int>(displayPreset));
        uItem->setData(0, RoleMuted, u.isSelfMuted);
        uItem->setData(0, RoleDeafened, u.isDeafened);
        uItem->setData(0, RoleServerMuted, u.isServerMuted);
        uItem->setData(0, RoleLocalMuted, u.localMuted);
        uItem->setData(0, RoleIsSelf, isSelf);
        uItem->setData(0, RolePrioritySpeaker, u.isPrioritySpeaker);

        QStringList badges;
        if (!u.roleName.empty()) {
            badges << QStringLiteral("[%1]").arg(QString::fromStdString(u.roleName));
        }
        if (u.isServerMuted) badges << QStringLiteral("SRV-MUTE");
        if (u.isSelfMuted) badges << QStringLiteral("MUTE");
        if (u.isDeafened) badges << QStringLiteral("DEAF");
        if (u.localMuted) badges << QStringLiteral("LOCAL-MUTE");
        if (u.localVolumePercent != 100) {
            badges << QStringLiteral("%1%").arg(u.localVolumePercent);
        }
        uItem->setData(0, RoleSubText, badges.join(QStringLiteral(" · ")));
    }

    expandAll();
}

void RoomTreeWidget::onItemDoubleClicked(QTreeWidgetItem* item, int /*column*/) {
    if (!item) return;
    if (item->data(0, RoleKind).toInt() == 1) {
        const quint32 roomId = item->data(0, RoleEntityId).toUInt();
        emit joinRoomRequested(roomId);
    }
}

void RoomTreeWidget::onContextMenuRequested(const QPoint& pos) {
    QTreeWidgetItem* item = itemAt(pos);
    const QPoint globalPos = viewport()->mapToGlobal(pos);

    if (!item) {
        const bool canCreateAny =
            (selfPermissions_ & (kvp::Permission::CreateTempRoom | kvp::Permission::ManageRooms)) != 0;
        if (!rooms_.empty() && canCreateAny) {
            QMenu menu(this);
            QAction* createAct = menu.addAction(trUi("Создать комнату...", "Create Room..."));
            connect(createAct, &QAction::triggered, this, [this]() {
                showCreateRoomDialog(0, QString());
            });
            menu.exec(globalPos);
        }
        return;
    }

    const int kind = item->data(0, RoleKind).toInt();
    const uint32_t entityId = item->data(0, RoleEntityId).toUInt();

    if (kind == 1) {
        for (const auto& r : rooms_) {
            if (r.id == entityId) {
                showRoomMenu(r, globalPos);
                break;
            }
        }
    } else if (kind == 2) {
        for (const auto& u : users_) {
            if (u.id == entityId) {
                showUserMenu(u, globalPos);
                break;
            }
        }
    }
}

void RoomTreeWidget::showCreateRoomDialog(uint32_t defaultParentId, const QString& defaultParentName) {
    QDialog dlg(this);
    dlg.setWindowTitle(trUi("Создать комнату", "Create Room"));
    dlg.setMinimumWidth(400);

    auto* form = new QFormLayout(&dlg);
    auto* nameEdit = new QLineEdit(&dlg);
    nameEdit->setMaxLength(64);
    nameEdit->setPlaceholderText(trUi("Название комнаты (до 64 байт)", "Room name (up to 64 bytes)"));

    auto* parentCombo = new QComboBox(&dlg);
    parentCombo->addItem(trUi("Корневой уровень (верхний)", "Root level (top)"), static_cast<uint>(0));
    if (defaultParentId != 0) {
        parentCombo->addItem(trUi("Внутри «%1»", "Inside \"%1\"").arg(defaultParentName),
                             static_cast<uint>(defaultParentId));
        parentCombo->setCurrentIndex(1);
    }

    auto* maxSpin = new QSpinBox(&dlg);
    maxSpin->setRange(0, 64);
    maxSpin->setValue(10);
    maxSpin->setSpecialValueText(trUi("Без лимита", "Unlimited"));

    const bool canManageRooms = (selfPermissions_ & kvp::Permission::ManageRooms) != 0;
    const bool canCreateTemp = (selfPermissions_ & kvp::Permission::CreateTempRoom) != 0;

    auto* permanentCheck = new QCheckBox(
        trUi("Постоянная комната (сохраняется на сервере)",
             "Permanent room (saved on server)"),
        &dlg);
    if (canManageRooms) {
        permanentCheck->setEnabled(true);
        permanentCheck->setChecked(!canCreateTemp);
    } else {
        permanentCheck->setChecked(false);
        permanentCheck->setEnabled(false);
        permanentCheck->setToolTip(
            trUi("Доступно только администраторам (требуется право Permission::ManageRooms).",
                 "Available to administrators only (requires Permission::ManageRooms)."));
    }

    form->addRow(trUi("Название:", "Name:"), nameEdit);
    form->addRow(trUi("Расположение:", "Location:"), parentCombo);
    form->addRow(trUi("Лимит участников:", "User limit:"), maxSpin);
    form->addRow(QString(), permanentCheck);

    auto* btns = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    localizeButtonBox(btns);
    form->addRow(btns);

    connect(btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    connect(btns, &QDialogButtonBox::accepted, &dlg, [&]() {
        const QString name = nameEdit->text().trimmed();
        if (name.isEmpty()) {
            QMessageBox::warning(&dlg,
                                 trUi("Ошибка ввода", "Input Error"),
                                 trUi("Введите название комнаты.", "Enter a room name."));
            nameEdit->setFocus();
            return;
        }
        if (name.toUtf8().size() > 64) {
            QMessageBox::warning(&dlg,
                                 trUi("Ошибка ввода", "Input Error"),
                                 trUi("Название комнаты превышает 64 байта (UTF-8).",
                                      "Room name exceeds 64 bytes (UTF-8)."));
            nameEdit->setFocus();
            return;
        }
        dlg.accept();
    });

    if (dlg.exec() == QDialog::Accepted) {
        emit createRoomRequested(parentCombo->currentData().toUInt(),
                                 nameEdit->text().trimmed(),
                                 static_cast<quint32>(maxSpin->value()),
                                 permanentCheck->isChecked());
    }
}

void RoomTreeWidget::showRoomMenu(const kvp::RoomInfo& room, const QPoint& globalPos) {
    QMenu menu(this);
    QAction* joinAct = menu.addAction(trUi("Войти в комнату", "Join Room"));
    connect(joinAct, &QAction::triggered, this, [this, roomId = room.id]() {
        emit joinRoomRequested(roomId);
    });

    const bool canCreateAny =
        (selfPermissions_ & (kvp::Permission::CreateTempRoom | kvp::Permission::ManageRooms)) != 0;
    if (canCreateAny) {
        QAction* subAct = menu.addAction(trUi("Создать комнату / подкомнату...", "Create Room / Subroom..."));
        connect(subAct, &QAction::triggered, this,
                [this, parentId = room.id, parentName = QString::fromStdString(room.name)]() {
                    showCreateRoomDialog(parentId, parentName);
                });
    }

    if ((selfPermissions_ & kvp::Permission::IssueInvite) != 0) {
        QAction* invAct = menu.addAction(trUi("Создать инвайт-ссылку...", "Create Invite Link..."));
        connect(invAct, &QAction::triggered, this, [this]() {
            QDialog dlg(this);
            dlg.setWindowTitle(trUi("Создать инвайт-ссылку kvp://", "Create kvp:// Invite Link"));
            dlg.setMinimumWidth(380);
            auto* form = new QFormLayout(&dlg);

            auto* roleCombo = new QComboBox(&dlg);
            roleCombo->addItem(trUi("Администратор (Admin)", "Admin"), 1);
            roleCombo->addItem(trUi("Модератор (Moderator)", "Moderator"), 2);
            roleCombo->addItem(trUi("Участник (Member)", "Member"), 3);
            roleCombo->addItem(trUi("Гость (Guest)", "Guest"), 4);
            const int defaultRoleIdx = roleCombo->findData(3);
            if (defaultRoleIdx >= 0) {
                roleCombo->setCurrentIndex(defaultRoleIdx);
            }

            auto* usesSpin = new QSpinBox(&dlg);
            usesSpin->setRange(0, 1000);
            usesSpin->setValue(1);
            usesSpin->setSpecialValueText(trUi("Безлимитный", "Unlimited"));

            auto* ttlCombo = new QComboBox(&dlg);
            ttlCombo->addItem(trUi("1 час", "1 hour"), static_cast<uint>(3600));
            ttlCombo->addItem(trUi("24 часа", "24 hours"), static_cast<uint>(86400));
            ttlCombo->addItem(trUi("7 дней", "7 days"), static_cast<uint>(86400 * 7));
            ttlCombo->addItem(trUi("30 дней", "30 days"), static_cast<uint>(86400 * 30));
            ttlCombo->addItem(trUi("Бессрочный", "Never expires"), static_cast<uint>(0));

            form->addRow(trUi("Роль:", "Role:"), roleCombo);
            form->addRow(trUi("Макс. использований:", "Max uses:"), usesSpin);
            form->addRow(trUi("Срок действия (TTL):", "Expiration (TTL):"), ttlCombo);

            auto* btns = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
            localizeButtonBox(btns);
            form->addRow(btns);

            connect(btns, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
            connect(btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
            if (dlg.exec() == QDialog::Accepted) {
                emit createInviteRequested(static_cast<quint32>(roleCombo->currentData().toUInt()),
                                           static_cast<quint32>(usesSpin->value()),
                                           static_cast<quint32>(ttlCombo->currentData().toUInt()));
            }
        });
    }

    if ((selfPermissions_ & kvp::Permission::ManageRooms) != 0 && room.id != 1) {
        menu.addSeparator();
        QAction* delAct = menu.addAction(trUi("Удалить комнату...", "Delete Room..."));
        connect(delAct, &QAction::triggered, this,
                [this, roomId = room.id, roomName = QString::fromStdString(room.name)]() {
                    QMessageBox box(this);
                    box.setIcon(QMessageBox::Question);
                    box.setWindowTitle(trUi("Удалить комнату", "Delete Room"));
                    box.setText(trUi("Удалить комнату «%1»?", "Delete room \"%1\"?").arg(roomName));
                    box.setInformativeText(trUi("Все участники комнаты будут перемещены в Lobby.",
                                                "All users in this room will be moved to Lobby."));
                    QPushButton* deleteBtn = box.addButton(trUi("Удалить", "Delete"), QMessageBox::DestructiveRole);
                    deleteBtn->setObjectName(QStringLiteral("dangerButton"));
                    QPushButton* cancelBtn = box.addButton(trUi("Отмена", "Cancel"), QMessageBox::RejectRole);
                    box.setDefaultButton(cancelBtn);
                    box.exec();
                    if (box.clickedButton() == deleteBtn) {
                        emit deleteRoomRequested(roomId);
                    }
                });
    }

    menu.exec(globalPos);
}

void RoomTreeWidget::showUserMenu(const kvp::UserInfo& user, const QPoint& globalPos) {
    QMenu menu(this);
    const bool isSelf = user.isSelf || (selfUserId_ != 0 && user.id == selfUserId_);
    const bool canMuteOthers = (selfPermissions_ & kvp::Permission::MuteOthers) != 0;

    if (!isSelf) {
        // Локальная громкость 0..200%
        auto* volWidget = new QWidget(&menu);
        auto* vl = new QHBoxLayout(volWidget);
        vl->setContentsMargins(12, 6, 12, 6);
        vl->setSpacing(8);
        auto* titleLbl = new QLabel(trUi("Громкость:", "Volume:"), volWidget);
        auto* slider = new QSlider(Qt::Horizontal, volWidget);
        slider->setRange(0, 200);
        slider->setValue(user.localVolumePercent);
        slider->setMinimumWidth(120);
        auto* valLbl = new QLabel(QStringLiteral("%1%").arg(user.localVolumePercent), volWidget);
        valLbl->setMinimumWidth(38);
        vl->addWidget(titleLbl);
        vl->addWidget(slider);
        vl->addWidget(valLbl);

        connect(slider, &QSlider::valueChanged, this, [this, uid = user.id, valLbl](int val) {
            valLbl->setText(QStringLiteral("%1%").arg(val));
            emit userLocalVolumeChanged(uid, static_cast<quint16>(val));
        });

        auto* volAction = new QWidgetAction(&menu);
        volAction->setDefaultWidget(volWidget);
        menu.addAction(volAction);

        // Локальный мьют
        QAction* localMuteAct = menu.addAction(trUi("Локальный мьют", "Local Mute"));
        localMuteAct->setCheckable(true);
        localMuteAct->setChecked(user.localMuted);
        connect(localMuteAct, &QAction::toggled, this, [this, uid = user.id](bool checked) {
            emit userLocalMutedToggled(uid, checked);
        });

        // Персональный пресет рации
        QMenu* radioMenu = menu.addMenu(trUi("Эффект рации (персонально)", "Radio Effect (Personal)"));
        auto addRadioOpt = [&](const QString& title, std::optional<kvp::RadioPreset> opt) {
            QAction* act = radioMenu->addAction(title);
            act->setCheckable(true);
            act->setChecked(user.localRadioOverride == opt);
            connect(act, &QAction::triggered, this, [this, uid = user.id, opt]() {
                emit userLocalRadioOverrideChanged(uid, opt);
            });
        };
        addRadioOpt(trUi("Как у говорящего", "Follow Speaker"), std::nullopt);
        addRadioOpt(trUi("Чистый", "Clean"), kvp::RadioPreset::Clean);
        addRadioOpt(trUi("Тактическая УКВ", "Tactical VHF"), kvp::RadioPreset::TacticalVHF);
        addRadioOpt(trUi("Гражданская CB", "Civilian CB"), kvp::RadioPreset::CivilianCB);
        addRadioOpt(trUi("Шлемофон", "Intercom"), kvp::RadioPreset::Intercom);
    }

    // Модерация строго по битовой маске selfPermissions_
    // Priority Speaker доступен по Permission::MuteOthers как для себя, так и для других участников
    const uint64_t modMask = kvp::Permission::MuteOthers |
                             kvp::Permission::MoveUsers |
                             kvp::Permission::KickBan;
    const bool showSelfPriority = isSelf && canMuteOthers;
    const bool showOtherMod = !isSelf && ((selfPermissions_ & modMask) != 0);

    if (showSelfPriority || showOtherMod) {
        if (!menu.isEmpty()) {
            menu.addSeparator();
        }

        if (canMuteOthers) {
            QAction* prioAct = menu.addAction(trUi("Приоритетный говорящий", "Priority Speaker"));
            prioAct->setCheckable(true);
            prioAct->setChecked(user.isPrioritySpeaker);
            connect(prioAct, &QAction::triggered, this,
                    [this, uid = user.id, next = !user.isPrioritySpeaker]() {
                        emit userPrioritySpeakerToggled(uid, next);
                    });

            if (!isSelf) {
                QAction* srvMuteAct = menu.addAction(
                    user.isServerMuted
                        ? trUi("Снять серверный мьют", "Remove Server Mute")
                        : trUi("Серверный мьют", "Server Mute"));
                connect(srvMuteAct, &QAction::triggered, this,
                        [this, uid = user.id, next = !user.isServerMuted]() {
                            emit userServerMuteToggled(uid, next);
                        });
            }
        }

        if (!isSelf && (selfPermissions_ & kvp::Permission::MoveUsers) != 0) {
            QMenu* moveMenu = menu.addMenu(trUi("Переместить в комнату", "Move to Room"));
            for (const auto& r : rooms_) {
                if (r.id == user.roomId) continue;
                QAction* rAct = moveMenu->addAction(QString::fromStdString(r.name));
                connect(rAct, &QAction::triggered, this, [this, uid = user.id, rid = r.id]() {
                    emit userMoveRequested(uid, rid);
                });
            }
        }

        if (!isSelf && (selfPermissions_ & kvp::Permission::KickBan) != 0) {
            QAction* kickAct = menu.addAction(trUi("Кикнуть...", "Kick..."));
            connect(kickAct, &QAction::triggered, this, [this, uid = user.id, nick = user.nickname]() {
                QInputDialog dlg(this);
                dlg.setWindowTitle(trUi("Кикнуть участника", "Kick User"));
                dlg.setLabelText(trUi("Причина кика для %1:", "Kick reason for %1:").arg(QString::fromStdString(nick)));
                dlg.setTextValue(trUi("Нарушение правил", "Rule violation"));
                dlg.setOkButtonText(trUi("ОК", "OK"));
                dlg.setCancelButtonText(trUi("Отмена", "Cancel"));
                if (dlg.exec() == QDialog::Accepted) {
                    emit userKickRequested(uid, dlg.textValue());
                }
            });

            QAction* banAct = menu.addAction(trUi("Забанить...", "Ban..."));
            connect(banAct, &QAction::triggered, this, [this, uid = user.id, nick = user.nickname]() {
                QInputDialog dlg(this);
                dlg.setWindowTitle(trUi("Забанить участника", "Ban User"));
                dlg.setLabelText(trUi("Причина бана для %1:", "Ban reason for %1:").arg(QString::fromStdString(nick)));
                dlg.setTextValue(trUi("Нарушение правил", "Rule violation"));
                dlg.setOkButtonText(trUi("ОК", "OK"));
                dlg.setCancelButtonText(trUi("Отмена", "Cancel"));
                if (dlg.exec() == QDialog::Accepted) {
                    emit userBanRequested(uid, dlg.textValue());
                }
            });
        }
    }

    if (!menu.isEmpty()) {
        menu.exec(globalPos);
    }
}

} // namespace kvp::ui
