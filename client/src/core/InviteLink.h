#pragma once

#include "core/VoiceCoreEngine.h"

#include <optional>
#include <string>

namespace kvp::core {

std::optional<ParsedInviteLink> parseInviteLinkUrl(const std::string& url);

} // namespace kvp::core
