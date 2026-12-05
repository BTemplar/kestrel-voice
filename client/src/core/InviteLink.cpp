#include "core/InviteLink.h"
#include "core/ByteOrder.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <string_view>

namespace kvp::core {

namespace {

bool isTrimWrapperChar(char c) {
    return std::isspace(static_cast<unsigned char>(c)) ||
           c == '"' || c == '\'' || c == '`' || c == '<' || c == '>';
}

std::string_view trimWrappersAndWhitespace(std::string_view sv) {
    while (!sv.empty() && isTrimWrapperChar(sv.front())) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && isTrimWrapperChar(sv.back())) {
        sv.remove_suffix(1);
    }
    return sv;
}

size_t findCaseInsensitive(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return 0;
    if (haystack.size() < needle.size()) return std::string_view::npos;
    for (size_t i = 0; i <= haystack.size() - needle.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
                std::tolower(static_cast<unsigned char>(needle[j]))) {
                match = false;
                break;
            }
        }
        if (match) return i;
    }
    return std::string_view::npos;
}

int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::optional<std::string> urlDecode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%') {
            if (i + 2 >= s.size()) return std::nullopt;
            int hi = hexDigit(s[i + 1]);
            int lo = hexDigit(s[i + 2]);
            if (hi < 0 || lo < 0) return std::nullopt;
            out.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
        } else if (s[i] == '+') {
            out.push_back(' ');
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

} // namespace

std::optional<ParsedInviteLink> parseInviteLinkUrl(const std::string& url) {
    // Strip internal CR/LF line breaks (e.g. terminal line-wrapping)
    std::string cleaned;
    cleaned.reserve(url.size());
    for (char c : url) {
        if (c != '\r' && c != '\n') {
            cleaned.push_back(c);
        }
    }

    constexpr std::string_view kScheme = "kvp://";
    std::string_view sv = trimWrappersAndWhitespace(cleaned);
    const size_t schemePos = findCaseInsensitive(sv, kScheme);
    if (schemePos == std::string_view::npos) {
        return std::nullopt;
    }
    sv.remove_prefix(schemePos + kScheme.size());
    sv = trimWrappersAndWhitespace(sv);

    const size_t qPos = sv.find('?');
    if (qPos == std::string_view::npos) {
        return std::nullopt; // pk= is mandatory
    }
    std::string_view authority = sv.substr(0, qPos);
    std::string_view query = sv.substr(qPos + 1);

    // Strip optional trailing slash before '?'
    if (!authority.empty() && authority.back() == '/') {
        authority.remove_suffix(1);
    }
    if (authority.empty()) {
        return std::nullopt;
    }

    ParsedInviteLink result;
    result.port = 42069;

    if (authority.front() == '[') {
        // IPv6 host [::1] or [::1]:port
        const size_t closeBracket = authority.find(']');
        if (closeBracket == std::string_view::npos) {
            return std::nullopt;
        }
        std::string_view hostPart = authority.substr(1, closeBracket - 1);
        if (hostPart.empty()) {
            return std::nullopt;
        }
        result.host = std::string(hostPart);
        std::string_view rest = authority.substr(closeBracket + 1);
        if (!rest.empty()) {
            if (rest.front() != ':') {
                return std::nullopt;
            }
            rest.remove_prefix(1);
            if (rest.empty()) return std::nullopt;
            uint32_t portVal = 0;
            auto [ptr, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), portVal);
            if (ec != std::errc{} || ptr != rest.data() + rest.size() || portVal == 0 || portVal > 65535) {
                return std::nullopt;
            }
            result.port = static_cast<uint16_t>(portVal);
        }
    } else {
        const size_t colonPos = authority.find(':');
        if (colonPos == std::string_view::npos) {
            result.host = std::string(authority);
        } else {
            std::string_view hostPart = authority.substr(0, colonPos);
            std::string_view portPart = authority.substr(colonPos + 1);
            if (hostPart.empty() || portPart.empty()) {
                return std::nullopt;
            }
            // Reject multiple colons without brackets
            if (portPart.find(':') != std::string_view::npos) {
                return std::nullopt;
            }
            uint32_t portVal = 0;
            auto [ptr, ec] = std::from_chars(portPart.data(), portPart.data() + portPart.size(), portVal);
            if (ec != std::errc{} || ptr != portPart.data() + portPart.size() || portVal == 0 || portVal > 65535) {
                return std::nullopt;
            }
            result.host = std::string(hostPart);
            result.port = static_cast<uint16_t>(portVal);
        }
    }

    if (result.host.empty()) {
        return std::nullopt;
    }

    bool hasPk = false;
    while (!query.empty()) {
        const size_t amp = query.find('&');
        std::string_view pair = (amp == std::string_view::npos) ? query : query.substr(0, amp);
        if (amp == std::string_view::npos) {
            query = {};
        } else {
            query.remove_prefix(amp + 1);
        }
        if (pair.empty()) continue;

        const size_t eq = pair.find('=');
        if (eq == std::string_view::npos) continue;
        std::string_view k = pair.substr(0, eq);
        std::string_view v = pair.substr(eq + 1);

        if (k == "pk") {
            auto decoded = urlDecode(v);
            if (!decoded) return std::nullopt;
            auto rawPk = util::decodeBase64Url(*decoded);
            if (!rawPk || rawPk->size() != 32) {
                return std::nullopt;
            }
            result.serverPubKeyBase64Url = *decoded;
            hasPk = true;
        } else if (k == "inv") {
            auto decoded = urlDecode(v);
            if (!decoded) return std::nullopt;
            result.inviteCode = *decoded;
        }
    }

    if (!hasPk) {
        return std::nullopt;
    }
    return result;
}

} // namespace kvp::core
