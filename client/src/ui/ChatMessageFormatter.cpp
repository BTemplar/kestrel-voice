#include "ui/ChatMessageFormatter.h"
#include "ui/UiLocalization.h"

namespace kvp::ui {

namespace {

QString fromUtf8Std(const std::string& s) {
    return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size()));
}

} // namespace

QString formatSystemEventText(const kvp::SystemEventData& evt, const QString& fallbackText) {
    const QString actor = fromUtf8Std(evt.actorNick);
    const QString target = fromUtf8Std(evt.targetNick);
    const QString room = fromUtf8Std(evt.roomName);
    const QString fromRoom = fromUtf8Std(evt.fromRoomName);
    const QString toRoom = fromUtf8Std(evt.toRoomName);

    switch (evt.eventType) {
    case kvp::SystemEventType::UserJoined:
        if (target.isEmpty()) {
            return fallbackText;
        }
        if (room.isEmpty()) {
            return trUi("%1 вошёл в комнату", "%1 joined the room").arg(target);
        }
        return trUi("%1 вошёл в комнату %2", "%1 joined %2").arg(target, room);

    case kvp::SystemEventType::UserLeft:
        if (target.isEmpty()) {
            return fallbackText;
        }
        if (room.isEmpty()) {
            return evt.flag
                ? trUi("%1 вышел из комнаты (таймаут)", "%1 left the room (timed out)").arg(target)
                : trUi("%1 вышел из комнаты", "%1 left the room").arg(target);
        }
        return evt.flag
            ? trUi("%1 вышел из комнаты %2 (таймаут)", "%1 left %2 (timed out)").arg(target, room)
            : trUi("%1 вышел из комнаты %2", "%1 left %2").arg(target, room);

    case kvp::SystemEventType::UserMovedRoom:
        if (target.isEmpty()) {
            return fallbackText;
        }
        if (!fromRoom.isEmpty() && !toRoom.isEmpty()) {
            if (!actor.isEmpty()) {
                return trUi("%1 переместил %2 из %3 в %4", "%1 moved %2 from %3 to %4")
                    .arg(actor, target, fromRoom, toRoom);
            }
            if (isRussianUi()) {
                return QStringLiteral("%1 перешёл из %2 в %3").arg(target, fromRoom, toRoom);
            }
            return evt.flag
                ? QStringLiteral("%1 joined %2 from %3").arg(target, toRoom, fromRoom)
                : QStringLiteral("%1 moved from %2 to %3").arg(target, fromRoom, toRoom);
        }
        if (!toRoom.isEmpty()) {
            if (!actor.isEmpty()) {
                return trUi("%1 переместил %2 в %3", "%1 moved %2 to %3")
                    .arg(actor, target, toRoom);
            }
            return trUi("%1 перешёл в %2", "%1 moved to %2").arg(target, toRoom);
        }
        return fallbackText;

    case kvp::SystemEventType::UserNickChanged:
        if (actor.isEmpty() || target.isEmpty()) {
            return fallbackText;
        }
        return trUi("Пользователь %1 сменил ник на %2", "User %1 changed nickname to %2")
            .arg(actor, target);

    case kvp::SystemEventType::RoomCreated:
        if (room.isEmpty()) {
            return fallbackText;
        }
        if (evt.flag) {
            return trUi("Создана постоянная комната «%1»", "Created permanent room \"%1\"").arg(room);
        }
        return trUi("Создана временная комната «%1»", "Created temporary room \"%1\"").arg(room);

    case kvp::SystemEventType::RoomDeleted:
        if (room.isEmpty()) {
            return fallbackText;
        }
        if (!actor.isEmpty()) {
            return trUi("Удалена комната «%1» (%2)", "Room \"%1\" deleted (%2)").arg(room, actor);
        }
        return trUi("Удалена комната «%1»", "Room \"%1\" deleted").arg(room);

    case kvp::SystemEventType::PrioritySpeakerChanged:
        if (target.isEmpty()) {
            return fallbackText;
        }
        return evt.flag
            ? trUi("%1 назначен приоритетным говорящим", "%1 is now Priority Speaker").arg(target)
            : trUi("%1 больше не приоритетный говорящий", "%1 is no longer Priority Speaker").arg(target);

    case kvp::SystemEventType::UserKicked:
        if (target.isEmpty()) {
            return fallbackText;
        }
        if (!room.isEmpty() && !actor.isEmpty()) {
            return trUi("%1 кикнут из %2 (%3)", "%1 was kicked from %2 by %3")
                .arg(target, room, actor);
        }
        if (!room.isEmpty()) {
            return trUi("%1 кикнут из %2", "%1 was kicked from %2").arg(target, room);
        }
        return trUi("%1 кикнут с сервера", "%1 was kicked from the server").arg(target);

    case kvp::SystemEventType::UserBanned:
        if (target.isEmpty()) {
            return fallbackText;
        }
        if (!room.isEmpty() && !actor.isEmpty()) {
            return trUi("%1 забанен в %2 (%3)", "%1 was banned from %2 by %3")
                .arg(target, room, actor);
        }
        if (!room.isEmpty()) {
            return trUi("%1 забанен в %2", "%1 was banned from %2").arg(target, room);
        }
        return trUi("%1 забанен на сервере", "%1 was banned from the server").arg(target);

    case kvp::SystemEventType::None:
    default:
        return fallbackText;
    }
}

QString formatChatMessageDisplayText(const kvp::ChatMessage& msg) {
    const QString rawText = fromUtf8Std(msg.text);
    if (!msg.isSystem) {
        return rawText;
    }
    return formatSystemEventText(msg.systemEvent, rawText);
}

} // namespace kvp::ui
