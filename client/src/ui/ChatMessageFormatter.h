#ifndef KVP_CHAT_MESSAGE_FORMATTER_H
#define KVP_CHAT_MESSAGE_FORMATTER_H

#include "core/VoiceCoreEngine.h"

#include <QString>

namespace kvp::ui {

QString formatSystemEventText(const kvp::SystemEventData& evt, const QString& fallbackText);
QString formatChatMessageDisplayText(const kvp::ChatMessage& msg);

} // namespace kvp::ui

#endif // KVP_CHAT_MESSAGE_FORMATTER_H
