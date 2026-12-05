#pragma once

#include "core/VoiceCoreEngine.h"

#include <array>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace kvp::core {

struct IdentitySnapshot {
    bool initialized = false;
    std::string nickname;
    std::array<uint8_t, 32> pubKey{};
};

class IdentityManager {
public:
    IdentityManager() = default;
    ~IdentityManager();

    IdentityManager(const IdentityManager&) = delete;
    IdentityManager& operator=(const IdentityManager&) = delete;

    bool initialize(const std::string& configDirPath);

    IdentityInfo getIdentityInfo() const;
    IdentitySnapshot snapshot() const;
    bool isInitialized() const;

    std::optional<std::string> createNewIdentity(const std::string& nickname);
    bool restoreFromRecoveryKey(const std::string& recoveryKey, const std::string& nickname);
    std::optional<std::string> exportRecoveryKey() const;
    void setNickname(const std::string& nickname);

    // Deterministic helpers exposed for testing against tests/vectors.json
    bool loadFromSeed(const std::array<uint8_t, 32>& seed, const std::string& nickname);
    static std::string encodeRecoveryKey(const std::array<uint8_t, 32>& seed);
    static std::optional<std::array<uint8_t, 32>> decodeRecoveryKey(const std::string& recoveryKey);

    const std::array<uint8_t, 32>& publicKey() const { return pubKey_; }
    const std::array<uint8_t, 32>& seed() const { return seed_; }
    std::optional<std::array<uint8_t, 64>> signDetached(std::span<const uint8_t> message) const;

    // AudioSettings persistence in configDirPath
    AudioSettings loadAudioSettings() const;
    void saveAudioSettings(const AudioSettings& settings) const;

private:
    bool loadFromSeedUnlocked(const std::array<uint8_t, 32>& seed, const std::string& nickname);
    bool saveToStorageUnlocked() const;
    bool loadFromStorageUnlocked();

    static std::string computeFingerprintHex(const std::array<uint8_t, 32>& pubKey);

    mutable std::mutex mutex_;
    std::string configDir_;
    std::string nickname_;
    std::array<uint8_t, 32> seed_{};
    std::array<uint8_t, 32> pubKey_{};
    std::array<uint8_t, 64> secretKey_{};
    bool initialized_ = false;
};

} // namespace kvp::core
