#include "core/IdentityManager.h"
#include "core/ByteOrder.h"

#include <sodium.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#elif defined(KVP_HAVE_LIBSECRET)
#include <libsecret/secret.h>
#endif

namespace kvp::core {

namespace {

void ensureSodiumInit() {
    static std::once_flag once;
    std::call_once(once, []() {
        (void)sodium_init();
    });
}

std::filesystem::path pathFromUtf8(const std::string& utf8Path) {
#if defined(_WIN32)
    if (utf8Path.empty()) {
        return {};
    }
    const int wideLen = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS,
        utf8Path.data(), static_cast<int>(utf8Path.size()),
        nullptr, 0);
    if (wideLen > 0) {
        std::wstring wide(static_cast<size_t>(wideLen), L'\0');
        if (MultiByteToWideChar(
                CP_UTF8, MB_ERR_INVALID_CHARS,
                utf8Path.data(), static_cast<int>(utf8Path.size()),
                wide.data(), wideLen) > 0) {
            return std::filesystem::path(std::move(wide));
        }
    }
    // Fallback if caller supplied an ACP path instead of UTF-8
    return std::filesystem::path(utf8Path);
#else
    return std::filesystem::path(utf8Path);
#endif
}

constexpr const char kRecoveryDomain[] = "KVP-RECOVERY-v1";
constexpr uint8_t kStorageMagic[4] = {'K', 'V', 'P', '1'};
constexpr uint8_t kModeDpapi = 1;
constexpr uint8_t kModeLocalEnc = 2;

std::array<uint8_t, 32> deriveLocalStorageKey(const std::string& configDir) {
    std::array<uint8_t, 32> key{};
    crypto_generichash_state st;
    crypto_generichash_init(&st, nullptr, 0, key.size());
    constexpr char kLabel[] = "KVP-LOCAL-KEYSTORE-v1";
    crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(kLabel), sizeof(kLabel) - 1);
    crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(configDir.data()), configDir.size());
#if defined(__linux__)
    std::ifstream mid("/etc/machine-id");
    std::string machineId;
    if (std::getline(mid, machineId)) {
        crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(machineId.data()), machineId.size());
    }
#endif
    crypto_generichash_final(&st, key.data(), key.size());
    return key;
}

std::vector<uint8_t> protectLocal(std::span<const uint8_t> plain, const std::string& configDir) {
    auto key = deriveLocalStorageKey(configDir);
    std::array<uint8_t, crypto_aead_chacha20poly1305_ietf_NPUBBYTES> nonce{};
    randombytes_buf(nonce.data(), nonce.size());

    std::vector<uint8_t> out(nonce.size() + plain.size() + crypto_aead_chacha20poly1305_ietf_ABYTES);
    std::memcpy(out.data(), nonce.data(), nonce.size());
    unsigned long long cLen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(
        out.data() + nonce.size(), &cLen,
        plain.data(), plain.size(),
        nullptr, 0,
        nullptr, nonce.data(), key.data());
    out.resize(nonce.size() + static_cast<size_t>(cLen));
    sodium_memzero(key.data(), key.size());
    return out;
}

std::optional<std::vector<uint8_t>> unprotectLocal(std::span<const uint8_t> blob, const std::string& configDir) {
    constexpr size_t kNonceLen = crypto_aead_chacha20poly1305_ietf_NPUBBYTES;
    constexpr size_t kTagLen = crypto_aead_chacha20poly1305_ietf_ABYTES;
    if (blob.size() < kNonceLen + kTagLen) {
        return std::nullopt;
    }
    auto key = deriveLocalStorageKey(configDir);
    std::vector<uint8_t> plain(blob.size() - kNonceLen - kTagLen);
    unsigned long long pLen = 0;
    const int rc = crypto_aead_chacha20poly1305_ietf_decrypt(
        plain.data(), &pLen,
        nullptr,
        blob.data() + kNonceLen, blob.size() - kNonceLen,
        nullptr, 0,
        blob.data(), key.data());
    sodium_memzero(key.data(), key.size());
    if (rc != 0) {
        return std::nullopt;
    }
    plain.resize(static_cast<size_t>(pLen));
    return plain;
}

#if defined(_WIN32)
std::optional<std::vector<uint8_t>> protectDpapi(std::span<const uint8_t> plain) {
    DATA_BLOB inBlob{};
    inBlob.pbData = const_cast<BYTE*>(plain.data());
    inBlob.cbData = static_cast<DWORD>(plain.size());

    constexpr char kEntropy[] = "KVP-DPAPI-ENTROPY-v1";
    DATA_BLOB entropy{};
    entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
    entropy.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);

    DATA_BLOB outBlob{};
    if (!CryptProtectData(&inBlob, L"Kestrel Voice Identity Seed", &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return std::nullopt;
    }
    std::vector<uint8_t> out(outBlob.pbData, outBlob.pbData + outBlob.cbData);
    LocalFree(outBlob.pbData);
    return out;
}

std::optional<std::vector<uint8_t>> unprotectDpapi(std::span<const uint8_t> cipher) {
    DATA_BLOB inBlob{};
    inBlob.pbData = const_cast<BYTE*>(cipher.data());
    inBlob.cbData = static_cast<DWORD>(cipher.size());

    constexpr char kEntropy[] = "KVP-DPAPI-ENTROPY-v1";
    DATA_BLOB entropy{};
    entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
    entropy.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);

    DATA_BLOB outBlob{};
    if (!CryptUnprotectData(&inBlob, nullptr, &entropy, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &outBlob)) {
        return std::nullopt;
    }
    std::vector<uint8_t> out(outBlob.pbData, outBlob.pbData + outBlob.cbData);
    SecureZeroMemory(outBlob.pbData, outBlob.cbData);
    LocalFree(outBlob.pbData);
    return out;
}
#endif

#if defined(KVP_HAVE_LIBSECRET)
const SecretSchema* kvpSecretSchema() {
    static const SecretSchema schema = {
        "org.kestrel.voicechat.identity",
        SECRET_SCHEMA_NONE,
        {
            {"profile_dir", SECRET_SCHEMA_ATTRIBUTE_STRING},
            {nullptr, static_cast<SecretSchemaAttributeType>(0)}
        },
        0, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr
    };
    return &schema;
}
#endif

std::string sanitizeNickname(const std::string& nick) {
    std::string out = nick;
    // Strip control chars / newlines and clamp to 32 bytes UTF-8
    out.erase(std::remove_if(out.begin(), out.end(), [](unsigned char c) {
        return c < 0x20;
    }), out.end());
    if (out.size() > 32) {
        out.resize(32);
    }
    if (out.empty()) {
        out = "Operator";
    }
    return out;
}

} // namespace

IdentityManager::~IdentityManager() {
    std::lock_guard<std::mutex> lock(mutex_);
    sodium_memzero(seed_.data(), seed_.size());
    sodium_memzero(secretKey_.data(), secretKey_.size());
}

bool IdentityManager::initialize(const std::string& configDirPath) {
    ensureSodiumInit();
    std::lock_guard<std::mutex> lock(mutex_);
    configDir_ = configDirPath;
    if (!configDir_.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(pathFromUtf8(configDir_), ec);
        if (ec) {
            return false;
        }
    }
    initialized_ = false;
    (void)loadFromStorageUnlocked();
    return true;
}

IdentityInfo IdentityManager::getIdentityInfo() const {
    std::lock_guard<std::mutex> lock(mutex_);
    IdentityInfo info;
    info.nickname = nickname_;
    info.isInitialized = initialized_;
    if (initialized_) {
        info.pubKeyFingerprintHex = computeFingerprintHex(pubKey_);
    }
    return info;
}

IdentitySnapshot IdentityManager::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    IdentitySnapshot snap;
    snap.initialized = initialized_;
    snap.nickname = nickname_;
    snap.pubKey = pubKey_;
    return snap;
}

bool IdentityManager::isInitialized() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return initialized_;
}

std::optional<std::string> IdentityManager::createNewIdentity(const std::string& nickname) {
    ensureSodiumInit();
    std::lock_guard<std::mutex> lock(mutex_);
    std::array<uint8_t, 32> newSeed{};
    randombytes_buf(newSeed.data(), newSeed.size());
    if (!loadFromSeedUnlocked(newSeed, sanitizeNickname(nickname))) {
        sodium_memzero(newSeed.data(), newSeed.size());
        return std::nullopt;
    }
    auto recovery = encodeRecoveryKey(newSeed);
    sodium_memzero(newSeed.data(), newSeed.size());
    if (!saveToStorageUnlocked()) {
        return std::nullopt;
    }
    return recovery;
}

bool IdentityManager::restoreFromRecoveryKey(const std::string& recoveryKey, const std::string& nickname) {
    ensureSodiumInit();
    auto seedOpt = decodeRecoveryKey(recoveryKey);
    if (!seedOpt) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const bool ok = loadFromSeedUnlocked(*seedOpt, sanitizeNickname(nickname));
    sodium_memzero(seedOpt->data(), seedOpt->size());
    if (!ok) {
        return false;
    }
    return saveToStorageUnlocked();
}

std::optional<std::string> IdentityManager::exportRecoveryKey() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_) {
        return std::nullopt;
    }
    return encodeRecoveryKey(seed_);
}

void IdentityManager::setNickname(const std::string& nickname) {
    std::lock_guard<std::mutex> lock(mutex_);
    nickname_ = sanitizeNickname(nickname);
    if (initialized_) {
        (void)saveToStorageUnlocked();
    }
}

bool IdentityManager::loadFromSeed(const std::array<uint8_t, 32>& seed, const std::string& nickname) {
    ensureSodiumInit();
    std::lock_guard<std::mutex> lock(mutex_);
    return loadFromSeedUnlocked(seed, nickname);
}

bool IdentityManager::loadFromSeedUnlocked(const std::array<uint8_t, 32>& seed, const std::string& nickname) {
    ensureSodiumInit();
    std::array<uint8_t, 32> pk{};
    std::array<uint8_t, 64> sk{};
    if (crypto_sign_seed_keypair(pk.data(), sk.data(), seed.data()) != 0) {
        sodium_memzero(sk.data(), sk.size());
        return false;
    }
    seed_ = seed;
    pubKey_ = pk;
    secretKey_ = sk;
    nickname_ = sanitizeNickname(nickname);
    initialized_ = true;
    sodium_memzero(sk.data(), sk.size());
    return true;
}

std::string IdentityManager::encodeRecoveryKey(const std::array<uint8_t, 32>& seed) {
    ensureSodiumInit();
    std::array<uint8_t, 32> digest{};
    crypto_generichash_state st;
    crypto_generichash_init(&st, nullptr, 0, digest.size());
    crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(kRecoveryDomain), sizeof(kRecoveryDomain) - 1);
    crypto_generichash_update(&st, seed.data(), seed.size());
    crypto_generichash_final(&st, digest.data(), digest.size());

    std::array<uint8_t, 35> payload{};
    std::memcpy(payload.data(), seed.data(), 32);
    std::memcpy(payload.data() + 32, digest.data(), 3);

    const std::string raw = util::encodeBase32NoPad(payload);
    sodium_memzero(payload.data(), payload.size());

    std::string formatted;
    formatted.reserve(raw.size() + 14);
    for (size_t i = 0; i < raw.size(); ++i) {
        if (i > 0 && (i % 4) == 0) {
            formatted.push_back('-');
        }
        formatted.push_back(raw[i]);
    }
    return formatted;
}

std::optional<std::array<uint8_t, 32>> IdentityManager::decodeRecoveryKey(const std::string& recoveryKey) {
    ensureSodiumInit();
    std::string cleaned;
    cleaned.reserve(56);
    for (char c : recoveryKey) {
        if (c == '-' || std::isspace(static_cast<unsigned char>(c))) {
            continue;
        }
        cleaned.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    if (cleaned.size() != 56) {
        return std::nullopt;
    }
    auto decoded = util::decodeBase32NoPad(cleaned);
    if (!decoded || decoded->size() != 35) {
        return std::nullopt;
    }

    std::array<uint8_t, 32> digest{};
    crypto_generichash_state st;
    crypto_generichash_init(&st, nullptr, 0, digest.size());
    crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(kRecoveryDomain), sizeof(kRecoveryDomain) - 1);
    crypto_generichash_update(&st, decoded->data(), 32);
    crypto_generichash_final(&st, digest.data(), digest.size());

    if (sodium_memcmp(decoded->data() + 32, digest.data(), 3) != 0) {
        sodium_memzero(decoded->data(), decoded->size());
        return std::nullopt;
    }

    std::array<uint8_t, 32> seed{};
    std::memcpy(seed.data(), decoded->data(), 32);
    sodium_memzero(decoded->data(), decoded->size());
    return seed;
}

std::optional<std::array<uint8_t, 64>> IdentityManager::signDetached(std::span<const uint8_t> message) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initialized_) {
        return std::nullopt;
    }
    std::array<uint8_t, 64> sig{};
    unsigned long long sigLen = 0;
    if (crypto_sign_detached(sig.data(), &sigLen, message.data(), message.size(), secretKey_.data()) != 0 ||
        sigLen != sig.size()) {
        return std::nullopt;
    }
    return sig;
}

std::string IdentityManager::computeFingerprintHex(const std::array<uint8_t, 32>& pubKey) {
    std::array<uint8_t, 32> digest{};
    crypto_generichash(digest.data(), digest.size(), pubKey.data(), pubKey.size(), nullptr, 0);
    return util::toHex(std::span<const uint8_t>(digest.data(), 8));
}

bool IdentityManager::saveToStorageUnlocked() const {
    if (configDir_.empty() || !initialized_) {
        return false;
    }

    const std::filesystem::path dirPath = pathFromUtf8(configDir_);

#if defined(KVP_HAVE_LIBSECRET)
    {
        const std::string seedB64 = util::encodeBase64Url(seed_);
        GError* err = nullptr;
        const gboolean stored = secret_password_store_sync(
            kvpSecretSchema(),
            SECRET_COLLECTION_DEFAULT,
            "Kestrel Voice Identity Seed",
            seedB64.c_str(),
            nullptr,
            &err,
            "profile_dir", configDir_.c_str(),
            nullptr);
        if (err) {
            g_error_free(err);
        }
        if (stored) {
            std::filesystem::path nickPath = dirPath / "identity.meta";
            std::ofstream metaOut(nickPath, std::ios::binary | std::ios::trunc);
            if (metaOut) {
                metaOut << nickname_;
                return true;
            }
        }
    }
#endif

    // Plaintext envelope: NickLen(1B) || NickUTF8 || Seed(32B)
    std::vector<uint8_t> plain;
    plain.reserve(1 + nickname_.size() + 32);
    plain.push_back(static_cast<uint8_t>(nickname_.size()));
    plain.insert(plain.end(), nickname_.begin(), nickname_.end());
    plain.insert(plain.end(), seed_.begin(), seed_.end());

    uint8_t mode = kModeLocalEnc;
    std::vector<uint8_t> protectedBlob;

#if defined(_WIN32)
    if (auto dpapi = protectDpapi(plain)) {
        mode = kModeDpapi;
        protectedBlob = std::move(*dpapi);
    } else {
        protectedBlob = protectLocal(plain, configDir_);
    }
#else
    protectedBlob = protectLocal(plain, configDir_);
#endif

    sodium_memzero(plain.data(), plain.size());

    const std::filesystem::path idPath = dirPath / "identity.dat";
    std::ofstream out(idPath, std::ios::binary | std::ios::trunc);
    if (!out) {
        return false;
    }
    out.write(reinterpret_cast<const char*>(kStorageMagic), 4);
    out.put(static_cast<char>(mode));
    out.write(reinterpret_cast<const char*>(protectedBlob.data()),
              static_cast<std::streamsize>(protectedBlob.size()));
    return out.good();
}

bool IdentityManager::loadFromStorageUnlocked() {
    if (configDir_.empty()) {
        return false;
    }

    const std::filesystem::path dirPath = pathFromUtf8(configDir_);

#if defined(KVP_HAVE_LIBSECRET)
    {
        GError* err = nullptr;
        gchar* secret = secret_password_lookup_sync(
            kvpSecretSchema(), nullptr, &err,
            "profile_dir", configDir_.c_str(), nullptr);
        if (err) {
            g_error_free(err);
        }
        if (secret) {
            auto seedBytes = util::decodeBase64Url(secret);
            secret_password_free(secret);
            if (seedBytes && seedBytes->size() == 32) {
                std::string nick = "Operator";
                std::filesystem::path nickPath = dirPath / "identity.meta";
                std::ifstream metaIn(nickPath, std::ios::binary);
                if (metaIn) {
                    std::ostringstream ss;
                    ss << metaIn.rdbuf();
                    if (!ss.str().empty()) nick = ss.str();
                }
                std::array<uint8_t, 32> s{};
                std::memcpy(s.data(), seedBytes->data(), 32);
                sodium_memzero(seedBytes->data(), seedBytes->size());
                const bool ok = loadFromSeedUnlocked(s, nick);
                sodium_memzero(s.data(), s.size());
                if (ok) return true;
            }
        }
    }
#endif

    const std::filesystem::path idPath = dirPath / "identity.dat";
    std::ifstream in(idPath, std::ios::binary);
    if (!in) {
        return false;
    }
    std::vector<uint8_t> raw((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
    if (raw.size() < 6 || std::memcmp(raw.data(), kStorageMagic, 4) != 0) {
        return false;
    }

    const uint8_t mode = raw[4];
    const std::span<const uint8_t> blob(raw.data() + 5, raw.size() - 5);
    std::optional<std::vector<uint8_t>> plain;

    if (mode == kModeDpapi) {
#if defined(_WIN32)
        plain = unprotectDpapi(blob);
#endif
    } else if (mode == kModeLocalEnc) {
        plain = unprotectLocal(blob, configDir_);
    }

    if (!plain || plain->size() < 34) {
        return false;
    }
    const uint8_t nickLen = (*plain)[0];
    if (plain->size() != 1u + static_cast<size_t>(nickLen) + 32u) {
        sodium_memzero(plain->data(), plain->size());
        return false;
    }
    std::string nick(reinterpret_cast<const char*>(plain->data() + 1), nickLen);
    std::array<uint8_t, 32> seed{};
    std::memcpy(seed.data(), plain->data() + 1 + nickLen, 32);
    sodium_memzero(plain->data(), plain->size());

    const bool ok = loadFromSeedUnlocked(seed, nick);
    sodium_memzero(seed.data(), seed.size());
    return ok;
}

AudioSettings IdentityManager::loadAudioSettings() const {
    std::lock_guard<std::mutex> lock(mutex_);
    AudioSettings s;
    if (configDir_.empty()) return s;
    const std::filesystem::path path = pathFromUtf8(configDir_) / "audio_settings.cfg";
    std::ifstream in(path);
    if (!in) return s;

    std::string line;
    while (std::getline(in, line)) {
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string k = line.substr(0, eq);
        const std::string v = line.substr(eq + 1);
        try {
            if (k == "inputDeviceId") s.inputDeviceId = v;
            else if (k == "outputDeviceId") s.outputDeviceId = v;
            else if (k == "inputGainDb") s.inputGainDb = std::stof(v);
            else if (k == "masterVolumePercent") s.masterVolumePercent = static_cast<uint16_t>(std::stoul(v));
            else if (k == "agcEnabled") s.agcEnabled = (v == "1");
            else if (k == "rnnoiseEnabled") s.rnnoiseEnabled = (v == "1");
            else if (k == "rnnoiseStrength") s.rnnoiseStrength = std::stof(v);
            else if (k == "activationMode") s.activationMode = static_cast<ActivationMode>(std::stoul(v));
            else if (k == "vadThresholdDb") s.vadThresholdDb = std::stof(v);
            else if (k == "vadHoldMs") s.vadHoldMs = static_cast<uint16_t>(std::stoul(v));
            else if (k == "pttReleaseDelayMs") s.pttReleaseDelayMs = static_cast<uint16_t>(std::stoul(v));
            else if (k == "opusBitrateBps") s.opusBitrateBps = static_cast<uint32_t>(std::stoul(v));
            else if (k == "jitterTargetMs") s.jitterTargetMs = static_cast<uint16_t>(std::stoul(v));
            else if (k == "outgoingRadioPreset") s.outgoingRadioPreset = static_cast<RadioPreset>(std::stoul(v));
            else if (k == "radioReceiveMode") s.radioReceiveMode = static_cast<RadioReceiveMode>(std::stoul(v));
            else if (k == "forcedReceivePreset") s.forcedReceivePreset = static_cast<RadioPreset>(std::stoul(v));
            else if (k == "radioNoiseIntensity") s.radioNoiseIntensity = std::stof(v);
            else if (k == "rogerBeepEnabled") s.rogerBeepEnabled = (v == "1");
        } catch (...) {
        }
    }
    return s;
}

void IdentityManager::saveAudioSettings(const AudioSettings& s) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (configDir_.empty()) return;
    const std::filesystem::path path = pathFromUtf8(configDir_) / "audio_settings.cfg";
    std::ofstream out(path, std::ios::trunc);
    if (!out) return;
    out << "inputDeviceId=" << s.inputDeviceId << "\n"
        << "outputDeviceId=" << s.outputDeviceId << "\n"
        << "inputGainDb=" << s.inputGainDb << "\n"
        << "masterVolumePercent=" << s.masterVolumePercent << "\n"
        << "agcEnabled=" << (s.agcEnabled ? 1 : 0) << "\n"
        << "rnnoiseEnabled=" << (s.rnnoiseEnabled ? 1 : 0) << "\n"
        << "rnnoiseStrength=" << s.rnnoiseStrength << "\n"
        << "activationMode=" << static_cast<unsigned>(s.activationMode) << "\n"
        << "vadThresholdDb=" << s.vadThresholdDb << "\n"
        << "vadHoldMs=" << s.vadHoldMs << "\n"
        << "pttReleaseDelayMs=" << s.pttReleaseDelayMs << "\n"
        << "opusBitrateBps=" << s.opusBitrateBps << "\n"
        << "jitterTargetMs=" << s.jitterTargetMs << "\n"
        << "outgoingRadioPreset=" << static_cast<unsigned>(s.outgoingRadioPreset) << "\n"
        << "radioReceiveMode=" << static_cast<unsigned>(s.radioReceiveMode) << "\n"
        << "forcedReceivePreset=" << static_cast<unsigned>(s.forcedReceivePreset) << "\n"
        << "radioNoiseIntensity=" << s.radioNoiseIntensity << "\n"
        << "rogerBeepEnabled=" << (s.rogerBeepEnabled ? 1 : 0) << "\n";
}

} // namespace kvp::core
