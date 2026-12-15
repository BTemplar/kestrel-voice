#ifndef KVP_META_TYPES_H
#define KVP_META_TYPES_H

#include "core/VoiceCoreEngine.h"

#include <QMetaType>

#include <optional>
#include <vector>

Q_DECLARE_METATYPE(kvp::ConnectionState)
Q_DECLARE_METATYPE(kvp::ErrorCode)
Q_DECLARE_METATYPE(kvp::RadioPreset)
Q_DECLARE_METATYPE(kvp::RadioReceiveMode)
Q_DECLARE_METATYPE(kvp::ActivationMode)
Q_DECLARE_METATYPE(kvp::AntiLossLevel)
Q_DECLARE_METATYPE(kvp::SystemEventType)
Q_DECLARE_METATYPE(kvp::SystemEventData)
Q_DECLARE_METATYPE(kvp::RoomInfo)
Q_DECLARE_METATYPE(kvp::UserInfo)
Q_DECLARE_METATYPE(kvp::AudioSettings)
Q_DECLARE_METATYPE(kvp::NetworkTelemetry)
Q_DECLARE_METATYPE(kvp::ChatMessage)
Q_DECLARE_METATYPE(std::optional<kvp::RadioPreset>)
Q_DECLARE_METATYPE(std::vector<kvp::RoomInfo>)
Q_DECLARE_METATYPE(std::vector<kvp::UserInfo>)

#endif // KVP_META_TYPES_H
