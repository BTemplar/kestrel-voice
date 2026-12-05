#include "core/ByteOrder.h"

#include <sodium.h>

#include <cctype>
#include <mutex>

namespace kvp::util {

namespace {

void ensureSodium() {
    static std::once_flag flag;
    std::call_once(flag, []() {
        (void)sodium_init();
    });
}

int hexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

constexpr char kBase32Alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

int base32Val(char c) {
    unsigned char uc = static_cast<unsigned char>(c);
    char up = static_cast<char>(std::toupper(uc));
    if (up >= 'A' && up <= 'Z') return up - 'A';
    if (up >= '2' && up <= '7') return 26 + (up - '2');
    return -1;
}

} // namespace

std::string toHex(std::span<const uint8_t> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

std::optional<std::vector<uint8_t>> fromHex(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        return std::nullopt;
    }
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hexVal(hex[i]);
        int lo = hexVal(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string encodeBase64Url(std::span<const uint8_t> data) {
    ensureSodium();
    const size_t maxLen = sodium_base64_encoded_len(data.size(), sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    std::string out(maxLen, '\0');
    sodium_bin2base64(out.data(), out.size(), data.data(), data.size(),
                      sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    // sodium_bin2base64 null-terminates
    const size_t nul = out.find('\0');
    if (nul != std::string::npos) {
        out.resize(nul);
    }
    return out;
}

std::optional<std::vector<uint8_t>> decodeBase64Url(std::string_view input) {
    ensureSodium();
    if (input.empty()) {
        return std::vector<uint8_t>{};
    }
    // Reject whitespace or padding characters strictly for RawURLEncoding
    for (char c : input) {
        const bool ok = (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') ||
                        c == '-' || c == '_';
        if (!ok) {
            return std::nullopt;
        }
    }
    std::vector<uint8_t> out(input.size());
    size_t binLen = 0;
    const char* endPtr = nullptr;
    if (sodium_base642bin(out.data(), out.size(),
                          input.data(), input.size(),
                          nullptr, &binLen, &endPtr,
                          sodium_base64_VARIANT_URLSAFE_NO_PADDING) != 0) {
        return std::nullopt;
    }
    if (endPtr != input.data() + input.size()) {
        return std::nullopt;
    }
    out.resize(binLen);
    return out;
}

std::string encodeBase32NoPad(std::span<const uint8_t> data) {
    std::string out;
    out.reserve((data.size() * 8 + 4) / 5);
    uint32_t buffer = 0;
    int bitsLeft = 0;
    for (uint8_t b : data) {
        buffer = (buffer << 8) | b;
        bitsLeft += 8;
        while (bitsLeft >= 5) {
            bitsLeft -= 5;
            out.push_back(kBase32Alphabet[(buffer >> bitsLeft) & 0x1F]);
        }
    }
    if (bitsLeft > 0) {
        out.push_back(kBase32Alphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
    }
    return out;
}

std::optional<std::vector<uint8_t>> decodeBase32NoPad(std::string_view input) {
    if (input.empty()) {
        return std::vector<uint8_t>{};
    }
    std::vector<uint8_t> out;
    out.reserve((input.size() * 5) / 8);
    uint32_t buffer = 0;
    int bitsLeft = 0;
    for (char c : input) {
        int val = base32Val(c);
        if (val < 0) {
            return std::nullopt;
        }
        buffer = (buffer << 5) | static_cast<uint32_t>(val);
        bitsLeft += 5;
        if (bitsLeft >= 8) {
            bitsLeft -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bitsLeft) & 0xFF));
        }
    }
    // Check that leftover trailing padding bits are zero
    if (bitsLeft > 0) {
        const uint32_t mask = (1u << bitsLeft) - 1u;
        if ((buffer & mask) != 0) {
            return std::nullopt;
        }
    }
    return out;
}

} // namespace kvp::util
