#include "core/VoiceCoreEngine.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <random>
#include <sstream>
#include <thread>
#include <tuple>
#include <unordered_map>

namespace kvp {
namespace {

constexpr uint64_t kMockAdminPermissions =
    Permission::Speak |
    Permission::CreateTempRoom |
    Permission::MuteOthers |
    Permission::MoveUsers |
    Permission::KickBan |
    Permission::IssueInvite |
    Permission::ManageRooms;

uint64_t currentUnixMs() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
}

bool isWhitespaceAscii(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

bool isValidMockChatText(const std::string& text, bool& outIsEmptyOnly, std::string& outError) {
    outIsEmptyOnly = true;
    for (unsigned char c : text) {
        if (!isWhitespaceAscii(c)) {
            outIsEmptyOnly = false;
            break;
        }
    }
    if (outIsEmptyOnly) {
        outError = "Chat message must not be empty";
        return false;
    }
    if (text.size() > kMaxChatMessageBytes) {
        outError = "Chat message exceeds 1024 UTF-8 bytes limit";
        return false;
    }
    for (unsigned char c : text) {
        if (c < 0x20 && c != '\n' && c != '\t') {
            outError = "Chat message contains forbidden control characters";
            return false;
        }
    }
    return true;
}

std::string generateBase32RecoveryKey() {
    static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<size_t> dist(0, 31);

    std::string raw;
    raw.reserve(56);
    for (int i = 0; i < 56; ++i) {
        raw.push_back(kAlphabet[dist(gen)]);
    }

    std::string formatted;
    formatted.reserve(56 + 13);
    for (size_t i = 0; i < raw.size(); ++i) {
        if (i > 0 && (i % 4) == 0) {
            formatted.push_back('-');
        }
        formatted.push_back(raw[i]);
    }
    return formatted;
}

std::string normalizeRecoveryKey(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input) {
        if (c == '-' || std::isspace(c)) {
            continue;
        }
        out.push_back(static_cast<char>(std::toupper(c)));
    }
    return out;
}

bool isValidBase32RecoveryKey(const std::string& normalized) {
    if (normalized.size() != 56) {
        return false;
    }
    for (char c : normalized) {
        const bool isAlpha = (c >= 'A' && c <= 'Z');
        const bool isDigit = (c >= '2' && c <= '7');
        if (!isAlpha && !isDigit) {
            return false;
        }
    }
    return true;
}

std::string formatRecoveryKey(const std::string& normalized) {
    std::string formatted;
    formatted.reserve(normalized.size() + 13);
    for (size_t i = 0; i < normalized.size(); ++i) {
        if (i > 0 && (i % 4) == 0) {
            formatted.push_back('-');
        }
        formatted.push_back(normalized[i]);
    }
    return formatted;
}

std::string computeMockFingerprint(const std::string& seedMaterial) {
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 0x9e3779b97f4a7c15ULL;
    for (unsigned char c : seedMaterial) {
        h1 ^= c;
        h1 *= 1099511628211ULL;
        h2 ^= (c + 0x9e3779b97f4a7c15ULL + (h2 << 6) + (h2 >> 2));
    }
    std::ostringstream oss;
    oss << std::hex << std::uppercase << std::setfill('0')
        << std::setw(8) << static_cast<uint32_t>(h1 >> 32) << ":"
        << std::setw(8) << static_cast<uint32_t>(h2 & 0xFFFFFFFFULL);
    return oss.str();
}

std::string toLowerAscii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string urlDecode(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            auto hexVal = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            int hi = hexVal(s[i + 1]);
            int lo = hexVal(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        } else if (s[i] == '+') {
            out.push_back(' ');
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

class MockVoiceCoreEngine final : public IVoiceCoreEngine {
public:
    MockVoiceCoreEngine() = default;

    ~MockVoiceCoreEngine() override {
        shutdown();
    }

    bool initialize(const std::string& configDirPath) override {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (initialized_) {
            return true;
        }
        configDir_ = configDirPath;
        std::error_code ec;
        if (!configDir_.empty()) {
            std::filesystem::create_directories(configDir_, ec);
        }
        loadIdentityFromDiskLocked();
        initialized_ = true;
        stopWorker_ = false;
        workerThread_ = std::thread(&MockVoiceCoreEngine::workerLoop, this);
        return true;
    }

    void shutdown() override {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (!initialized_) {
                return;
            }
            stopWorker_ = true;
            connectionState_ = ConnectionState::Disconnected;
            pendingConnect_ = false;
            loopbackEnabled_ = false;
        }
        workerCv_.notify_all();
        if (workerThread_.joinable()) {
            workerThread_.join();
        }
        {
            std::lock_guard<std::mutex> lLock(listenerMutex_);
            listener_ = nullptr;
        }
        std::lock_guard<std::mutex> lock(stateMutex_);
        initialized_ = false;
    }

    void setListener(IVoiceCoreListener* listener) override {
        std::lock_guard<std::mutex> lLock(listenerMutex_);
        listener_ = listener;
    }

    IdentityInfo getIdentity() const override {
        std::lock_guard<std::mutex> lock(stateMutex_);
        return identity_;
    }

    std::optional<std::string> createNewIdentity(const std::string& nickname) override {
        if (nickname.empty() || nickname.size() > 32) {
            return std::nullopt;
        }
        std::lock_guard<std::mutex> lock(stateMutex_);
        recoveryKey_ = generateBase32RecoveryKey();
        identity_.nickname = nickname;
        identity_.pubKeyFingerprintHex = computeMockFingerprint(recoveryKey_);
        identity_.isInitialized = true;
        saveIdentityToDiskLocked();
        return recoveryKey_;
    }

    bool restoreIdentityFromRecoveryKey(const std::string& recoveryKey,
                                        const std::string& nickname) override {
        const std::string normalized = normalizeRecoveryKey(recoveryKey);
        if (!isValidBase32RecoveryKey(normalized) || nickname.empty() || nickname.size() > 32) {
            return false;
        }
        std::lock_guard<std::mutex> lock(stateMutex_);
        recoveryKey_ = formatRecoveryKey(normalized);
        identity_.nickname = nickname;
        identity_.pubKeyFingerprintHex = computeMockFingerprint(recoveryKey_);
        identity_.isInitialized = true;
        saveIdentityToDiskLocked();
        return true;
    }

    std::optional<std::string> exportRecoveryKey() const override {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (!identity_.isInitialized || recoveryKey_.empty()) {
            return std::nullopt;
        }
        return recoveryKey_;
    }

    void setNickname(const std::string& nickname) override {
        if (nickname.empty() || nickname.size() > 32) {
            return;
        }
        std::optional<UserInfo> updatedSelf;
        std::optional<ChatMessage> sysMsg;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            const std::string oldNick = identity_.nickname;
            identity_.nickname = nickname;
            saveIdentityToDiskLocked();
            if (connectionState_ == ConnectionState::Connected) {
                for (auto& u : users_) {
                    if (u.isSelf) {
                        u.nickname = nickname;
                        updatedSelf = u;
                        break;
                    }
                }
                if (!oldNick.empty() && oldNick != nickname) {
                    SystemEventData evt;
                    evt.eventType = SystemEventType::UserNickChanged;
                    evt.actorNick = oldNick;
                    evt.targetNick = nickname;
                    sysMsg = makeSystemChatMessage(oldNick + " changed nickname to " + nickname, evt);
                }
            }
        }
        if (updatedSelf.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updatedSelf); });
        }
        if (sysMsg.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onChatMessage(*sysMsg); });
        }
    }

    std::optional<ParsedInviteLink> parseInviteLink(const std::string& url) const override {
        std::string trimmed = url;
        while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.front()))) {
            trimmed.erase(trimmed.begin());
        }
        while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.back()))) {
            trimmed.pop_back();
        }
        std::string cleaned;
        cleaned.reserve(trimmed.size());
        for (char c : trimmed) {
            if (c != '\r' && c != '\n') {
                cleaned.push_back(c);
            }
        }
        auto isWrap = [](char ch) {
            return std::isspace(static_cast<unsigned char>(ch)) ||
                   ch == '"' || ch == '\'' || ch == '`' || ch == '<' || ch == '>';
        };
        while (!cleaned.empty() && isWrap(cleaned.front())) {
            cleaned.erase(cleaned.begin());
        }
        while (!cleaned.empty() && isWrap(cleaned.back())) {
            cleaned.pop_back();
        }
        const std::string lowerCleaned = toLowerAscii(cleaned);
        const size_t schemePos = lowerCleaned.find("kvp://");
        if (schemePos == std::string::npos) {
            return std::nullopt;
        }

        std::string rest = cleaned.substr(schemePos + 6);
        while (!rest.empty() && isWrap(rest.back())) {
            rest.pop_back();
        }
        const size_t qPos = rest.find('?');
        if (qPos == std::string::npos) {
            return std::nullopt;
        }
        std::string authority = rest.substr(0, qPos);
        if (!authority.empty() && authority.back() == '/') {
            authority.pop_back();
        }
        if (authority.empty()) {
            return std::nullopt;
        }

        ParsedInviteLink parsed;
        if (authority.front() == '[') {
            const size_t closeBracket = authority.find(']');
            if (closeBracket == std::string::npos || closeBracket == 1) {
                return std::nullopt;
            }
            parsed.host = authority.substr(1, closeBracket - 1);
            if (closeBracket + 1 < authority.size()) {
                if (authority[closeBracket + 1] != ':') {
                    return std::nullopt;
                }
                const std::string portStr = authority.substr(closeBracket + 2);
                if (!parsePort(portStr, parsed.port)) {
                    return std::nullopt;
                }
            }
        } else {
            const size_t colonPos = authority.rfind(':');
            if (colonPos != std::string::npos) {
                parsed.host = authority.substr(0, colonPos);
                const std::string portStr = authority.substr(colonPos + 1);
                if (!parsePort(portStr, parsed.port)) {
                    return std::nullopt;
                }
            } else {
                parsed.host = authority;
            }
        }

        if (parsed.host.empty()) {
            return std::nullopt;
        }

        const std::string query = rest.substr(qPos + 1);
        size_t start = 0;
        while (start <= query.size()) {
            const size_t amp = query.find('&', start);
            const std::string pair = (amp == std::string::npos)
                ? query.substr(start)
                : query.substr(start, amp - start);
            const size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                const std::string key = toLowerAscii(pair.substr(0, eq));
                const std::string val = urlDecode(pair.substr(eq + 1));
                if (key == "pk") {
                    parsed.serverPubKeyBase64Url = val;
                } else if (key == "inv") {
                    parsed.inviteCode = val;
                }
            }
            if (amp == std::string::npos) {
                break;
            }
            start = amp + 1;
        }

        if (parsed.serverPubKeyBase64Url.empty()) {
            return std::nullopt;
        }
        return parsed;
    }

    void connect(const ConnectParams& params) override {
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (!identity_.isInitialized) {
                dispatchErrorAsync(ErrorCode::IdentityNotInitialized,
                                   "Идентичность Ed25519 не инициализирована.");
                return;
            }
            if (params.host.empty() || params.serverPubKeyBase64Url.empty()) {
                dispatchErrorAsync(ErrorCode::InvalidInviteLink,
                                   "Некорректные параметры сервера или отсутствует публичный ключ pk.");
                return;
            }
            connectParams_ = params;
            connectionState_ = ConnectionState::Handshaking;
            pendingConnect_ = true;
            connectStartedAt_ = std::chrono::steady_clock::now();
            chatTokens_ = 5.0;
            chatLastRefill_ = connectStartedAt_;
        }
        dispatchListener([](IVoiceCoreListener& l) {
            l.onConnectionStateChanged(ConnectionState::Handshaking);
        });
        workerCv_.notify_all();
    }

    void disconnect() override {
        bool wasConnected = false;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            wasConnected = (connectionState_ != ConnectionState::Disconnected);
            pendingConnect_ = false;
            connectionState_ = ConnectionState::Disconnected;
            rooms_.clear();
            users_.clear();
            pttActive_ = false;
            whisperTargetRoom_.reset();
        }
        if (wasConnected) {
            dispatchListener([](IVoiceCoreListener& l) {
                l.onConnectionStateChanged(ConnectionState::Disconnected);
            });
        }
    }

    ConnectionState getConnectionState() const override {
        std::lock_guard<std::mutex> lock(stateMutex_);
        return connectionState_;
    }

    void joinRoom(uint32_t roomId) override {
        std::optional<UserInfo> updatedSelf;
        std::optional<ChatMessage> sysMsg;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (connectionState_ != ConnectionState::Connected) {
                return;
            }
            std::string targetRoomName;
            bool roomExists = false;
            for (const auto& r : rooms_) {
                if (r.id == roomId) {
                    roomExists = true;
                    targetRoomName = r.name;
                    break;
                }
            }
            if (!roomExists) {
                return;
            }
            for (auto& u : users_) {
                if (u.isSelf) {
                    if (u.roomId != roomId) {
                        std::string fromRoomName;
                        for (const auto& r : rooms_) {
                            if (r.id == u.roomId) {
                                fromRoomName = r.name;
                                break;
                            }
                        }
                        u.roomId = roomId;
                        u.isPrioritySpeaker = false;
                        SystemEventData evt;
                        evt.eventType = SystemEventType::UserMovedRoom;
                        evt.targetNick = u.nickname;
                        evt.fromRoomName = fromRoomName;
                        evt.toRoomName = targetRoomName;
                        evt.flag = true;
                        sysMsg = makeSystemChatMessage(
                            u.nickname + " joined " + targetRoomName + " from " + fromRoomName, evt);
                    }
                    updatedSelf = u;
                    break;
                }
            }
        }
        if (updatedSelf.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updatedSelf); });
        }
        if (sysMsg.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onChatMessage(*sysMsg); });
        }
    }

    void createRoom(const std::string& name,
                    uint32_t parentId,
                    uint32_t maxUsers,
                    bool isPermanent) override {
        if (name.empty()) {
            return;
        }
        std::vector<RoomInfo> roomsCopy;
        std::optional<UserInfo> updatedSelf;
        std::optional<ChatMessage> sysMsg;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (connectionState_ != ConnectionState::Connected) {
                return;
            }
            uint64_t selfPerms = kMockAdminPermissions;
            for (const auto& u : users_) {
                if (u.isSelf) {
                    selfPerms = u.permissions;
                    break;
                }
            }
            if (isPermanent && (selfPerms & Permission::ManageRooms) == 0) {
                dispatchErrorAsync(ErrorCode::PermissionDenied,
                                   "Требуется право Permission::ManageRooms для создания постоянной комнаты.");
                return;
            }
            if (!isPermanent && (selfPerms & (Permission::CreateTempRoom | Permission::ManageRooms)) == 0) {
                dispatchErrorAsync(ErrorCode::PermissionDenied,
                                   "Недостаточно прав для создания комнаты.");
                return;
            }

            RoomInfo room;
            room.id = nextRoomId_++;
            room.parentId = parentId;
            room.name = name;
            room.maxUsers = maxUsers;
            room.bitrateLimitBps = audioSettings_.opusBitrateBps;
            room.minRolePriority = 0;
            room.isPermanent = isPermanent;
            rooms_.push_back(room);
            roomsCopy = rooms_;

            for (auto& u : users_) {
                if (u.isSelf) {
                    u.roomId = room.id;
                    u.isPrioritySpeaker = false;
                    updatedSelf = u;
                    break;
                }
            }
            {
                SystemEventData evt;
                evt.eventType = SystemEventType::RoomCreated;
                evt.roomName = room.name;
                evt.actorNick = identity_.nickname.empty() ? "Operator" : identity_.nickname;
                evt.flag = isPermanent;
                sysMsg = makeSystemChatMessage(
                    (isPermanent ? std::string("Created permanent room \"")
                                 : std::string("Created temporary room \"")) +
                        room.name + "\"",
                    evt);
            }
        }
        dispatchListener([&](IVoiceCoreListener& l) { l.onRoomListUpdated(roomsCopy); });
        if (updatedSelf.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updatedSelf); });
        }
        if (sysMsg.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onChatMessage(*sysMsg); });
        }
    }

    void createTempRoom(const std::string& name, uint32_t parentId, uint32_t maxUsers) override {
        createRoom(name, parentId, maxUsers, false);
    }

    void deleteRoom(uint32_t roomId) override {
        if (roomId == 1) {
            dispatchErrorAsync(ErrorCode::PermissionDenied,
                               "Корневую комнату Lobby (ID=1) удалить нельзя.");
            return;
        }

        std::vector<RoomInfo> roomsCopy;
        std::vector<UserInfo> movedUsers;
        std::optional<ChatMessage> sysMsg;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (connectionState_ != ConnectionState::Connected) {
                return;
            }
            uint64_t selfPerms = kMockAdminPermissions;
            for (const auto& u : users_) {
                if (u.isSelf) {
                    selfPerms = u.permissions;
                    break;
                }
            }
            if ((selfPerms & Permission::ManageRooms) == 0) {
                dispatchErrorAsync(ErrorCode::PermissionDenied,
                                   "Требуется право Permission::ManageRooms для удаления комнаты.");
                return;
            }

            std::string deletedName;
            for (const auto& r : rooms_) {
                if (r.id == roomId) {
                    deletedName = r.name;
                    break;
                }
            }

            const size_t beforeSize = rooms_.size();
            rooms_.erase(std::remove_if(rooms_.begin(), rooms_.end(),
                                        [roomId](const RoomInfo& r) { return r.id == roomId; }),
                         rooms_.end());
            if (rooms_.size() == beforeSize) {
                return;
            }
            for (auto& r : rooms_) {
                if (r.parentId == roomId) {
                    r.parentId = 0;
                }
            }
            if (whisperTargetRoom_.has_value() && *whisperTargetRoom_ == roomId) {
                whisperTargetRoom_.reset();
            }
            for (auto& u : users_) {
                if (u.roomId == roomId) {
                    u.roomId = 1;
                    u.isPrioritySpeaker = false;
                    movedUsers.push_back(u);
                }
            }
            roomsCopy = rooms_;
            {
                SystemEventData evt;
                evt.eventType = SystemEventType::RoomDeleted;
                evt.roomName = deletedName;
                evt.actorNick = identity_.nickname.empty() ? "Operator" : identity_.nickname;
                evt.flag = true;
                sysMsg = makeSystemChatMessage("Room \"" + deletedName + "\" deleted", evt);
            }
        }

        dispatchListener([&](IVoiceCoreListener& l) { l.onRoomListUpdated(roomsCopy); });
        for (const auto& u : movedUsers) {
            dispatchListener([&u](IVoiceCoreListener& l) { l.onUserUpdated(u); });
        }
        if (sysMsg.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onChatMessage(*sysMsg); });
        }
    }

    void sendChatMessage(const std::string& text) override {
        bool isEmptyOnly = false;
        std::string errReason;
        if (!isValidMockChatText(text, isEmptyOnly, errReason)) {
            if (!isEmptyOnly) {
                dispatchErrorAsync(ErrorCode::InternalError, errReason);
            }
            return;
        }

        ChatMessage msg;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (connectionState_ != ConnectionState::Connected &&
                connectionState_ != ConnectionState::Roaming) {
                return;
            }

            // Token-bucket rate limit: 5 burst, 1 msg / 1000 ms
            const auto now = std::chrono::steady_clock::now();
            const double elapsedSec =
                std::chrono::duration<double>(now - chatLastRefill_).count();
            chatLastRefill_ = now;
            if (elapsedSec > 0.0) {
                chatTokens_ = std::min(5.0, chatTokens_ + elapsedSec);
            }
            if (chatTokens_ < 1.0) {
                dispatchErrorAsync(ErrorCode::InternalError, "chat rate limit exceeded");
                return;
            }
            chatTokens_ -= 1.0;

            msg.senderId = selfUserId_;
            msg.senderNick = identity_.nickname.empty() ? "Operator" : identity_.nickname;
            for (const auto& u : users_) {
                if (u.isSelf) {
                    msg.senderId = u.id;
                    msg.senderNick = u.nickname;
                    break;
                }
            }
            msg.text = text;
            msg.timestampMs = currentUnixMs();
            msg.isSystem = false;
        }

        dispatchListener([&msg](IVoiceCoreListener& l) {
            l.onChatMessage(msg);
        });
    }

    void setSelfMuted(bool muted) override {
        std::optional<UserInfo> updatedSelf;
        bool speakingChanged = false;
        RadioPreset preset = RadioPreset::Clean;
        bool speakingNow = false;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            selfMuted_ = muted;
            for (auto& u : users_) {
                if (u.isSelf) {
                    u.isSelfMuted = muted;
                    if (muted && u.isSpeaking) {
                        u.isSpeaking = false;
                        speakingChanged = true;
                        speakingNow = false;
                        preset = u.activeRadioPreset;
                    }
                    updatedSelf = u;
                    break;
                }
            }
        }
        if (updatedSelf.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updatedSelf); });
            if (speakingChanged) {
                dispatchListener([&](IVoiceCoreListener& l) {
                    l.onUserSpeakingChanged(updatedSelf->id, speakingNow, preset);
                });
            }
        }
    }

    void setDeafened(bool deafened) override {
        std::optional<UserInfo> updatedSelf;
        bool speakingChanged = false;
        RadioPreset preset = RadioPreset::Clean;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            deafened_ = deafened;
            for (auto& u : users_) {
                if (u.isSelf) {
                    u.isDeafened = deafened;
                    if (deafened) {
                        u.isSelfMuted = true;
                        selfMuted_ = true;
                        if (u.isSpeaking) {
                            u.isSpeaking = false;
                            speakingChanged = true;
                            preset = u.activeRadioPreset;
                        }
                    }
                    updatedSelf = u;
                    break;
                }
            }
        }
        if (updatedSelf.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updatedSelf); });
            if (speakingChanged) {
                dispatchListener([&](IVoiceCoreListener& l) {
                    l.onUserSpeakingChanged(updatedSelf->id, false, preset);
                });
            }
        }
    }

    void setPushToTalkActive(bool active) override {
        std::optional<UserInfo> updatedSelf;
        bool changed = false;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            pttActive_ = active;
            for (auto& u : users_) {
                if (u.isSelf) {
                    const bool effectiveSpeak = active && !u.isSelfMuted && !u.isDeafened && !u.isServerMuted;
                    if (u.isSpeaking != effectiveSpeak) {
                        u.isSpeaking = effectiveSpeak;
                        changed = true;
                        updatedSelf = u;
                    }
                    break;
                }
            }
        }
        if (changed && updatedSelf.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) {
                l.onUserSpeakingChanged(updatedSelf->id, updatedSelf->isSpeaking, updatedSelf->activeRadioPreset);
            });
        }
    }

    void setWhisperTargetRoom(std::optional<uint32_t> roomId) override {
        std::lock_guard<std::mutex> lock(stateMutex_);
        whisperTargetRoom_ = roomId;
    }

    void setOutgoingRadioPreset(RadioPreset preset) override {
        std::optional<UserInfo> updatedSelf;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            audioSettings_.outgoingRadioPreset = preset;
            for (auto& u : users_) {
                if (u.isSelf) {
                    u.activeRadioPreset = preset;
                    updatedSelf = u;
                    break;
                }
            }
        }
        if (updatedSelf.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updatedSelf); });
        }
    }

    void setUserLocalVolume(uint32_t userId, uint16_t volumePercent) override {
        const uint16_t clamped = std::min<uint16_t>(volumePercent, 200);
        std::optional<UserInfo> updated;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            for (auto& u : users_) {
                if (u.id == userId) {
                    u.localVolumePercent = clamped;
                    updated = u;
                    break;
                }
            }
        }
        if (updated.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updated); });
        }
    }

    void setUserLocalMuted(uint32_t userId, bool muted) override {
        std::optional<UserInfo> updated;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            for (auto& u : users_) {
                if (u.id == userId) {
                    u.localMuted = muted;
                    updated = u;
                    break;
                }
            }
        }
        if (updated.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updated); });
        }
    }

    void setUserLocalRadioOverride(uint32_t userId, std::optional<RadioPreset> preset) override {
        std::optional<UserInfo> updated;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            for (auto& u : users_) {
                if (u.id == userId) {
                    u.localRadioOverride = preset;
                    updated = u;
                    break;
                }
            }
        }
        if (updated.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updated); });
        }
    }

    void kickUser(uint32_t userId, const std::string& /*reason*/) override {
        removeUserById(userId, SystemEventType::UserKicked);
    }

    void banUser(uint32_t userId, const std::string& /*reason*/) override {
        removeUserById(userId, SystemEventType::UserBanned);
    }

    void setUserServerMute(uint32_t userId, bool muted) override {
        std::optional<UserInfo> updated;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            for (auto& u : users_) {
                if (u.id == userId) {
                    u.isServerMuted = muted;
                    if (muted) {
                        u.isSpeaking = false;
                    }
                    updated = u;
                    break;
                }
            }
        }
        if (updated.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updated); });
        }
    }

    void setUserPrioritySpeaker(uint32_t userId, bool enabled) override {
        std::optional<UserInfo> updated;
        std::optional<ChatMessage> sysMsg;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (connectionState_ != ConnectionState::Connected) {
                return;
            }
            uint64_t selfPerms = kMockAdminPermissions;
            int32_t selfPriority = 0;
            for (const auto& u : users_) {
                if (u.isSelf) {
                    selfPerms = u.permissions;
                    selfPriority = u.rolePriority;
                    break;
                }
            }
            if ((selfPerms & Permission::MuteOthers) == 0) {
                dispatchErrorAsync(ErrorCode::PermissionDenied,
                                   "Требуется право Permission::MuteOthers для управления приоритетным говорящим.");
                return;
            }
            for (auto& u : users_) {
                if (u.id == userId) {
                    if (!u.isSelf && selfPriority < u.rolePriority) {
                        dispatchErrorAsync(ErrorCode::PermissionDenied,
                                           "Недостаточный приоритет роли для изменения статуса участника.");
                        return;
                    }
                    u.isPrioritySpeaker = enabled;
                    updated = u;
                    SystemEventData evt;
                    evt.eventType = SystemEventType::PrioritySpeakerChanged;
                    evt.targetNick = u.nickname;
                    evt.actorNick = identity_.nickname.empty() ? "Operator" : identity_.nickname;
                    evt.flag = enabled;
                    sysMsg = makeSystemChatMessage(
                        u.nickname + (enabled ? " is now Priority Speaker" : " is no longer Priority Speaker"),
                        evt);
                    break;
                }
            }
        }
        if (updated.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updated); });
        }
        if (sysMsg.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onChatMessage(*sysMsg); });
        }
    }

    void moveUserToRoom(uint32_t userId, uint32_t targetRoomId) override {
        std::optional<UserInfo> updated;
        std::optional<ChatMessage> sysMsg;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            std::string targetName;
            bool roomExists = false;
            for (const auto& r : rooms_) {
                if (r.id == targetRoomId) {
                    roomExists = true;
                    targetName = r.name;
                    break;
                }
            }
            if (!roomExists) {
                return;
            }
            for (auto& u : users_) {
                if (u.id == userId) {
                    if (u.roomId != targetRoomId) {
                        std::string fromName;
                        for (const auto& r : rooms_) {
                            if (r.id == u.roomId) {
                                fromName = r.name;
                                break;
                            }
                        }
                        u.roomId = targetRoomId;
                        u.isPrioritySpeaker = false;
                        SystemEventData evt;
                        evt.eventType = SystemEventType::UserMovedRoom;
                        evt.actorNick = identity_.nickname.empty() ? "Operator" : identity_.nickname;
                        evt.targetNick = u.nickname;
                        evt.fromRoomName = fromName;
                        evt.toRoomName = targetName;
                        evt.flag = true;
                        sysMsg = makeSystemChatMessage(u.nickname + " moved to " + targetName, evt);
                    }
                    updated = u;
                    break;
                }
            }
        }
        if (updated.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updated); });
        }
        if (sysMsg.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onChatMessage(*sysMsg); });
        }
    }

    void requestCreateInvite(uint32_t roleId, uint32_t maxUses, uint32_t ttlSeconds) override {
        std::string url;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (connectionState_ != ConnectionState::Connected) {
                dispatchErrorAsync(ErrorCode::PermissionDenied, "Подключитесь к серверу для создания инвайта.");
                return;
            }
            const std::string host = connectParams_.host.empty() ? "127.0.0.1" : connectParams_.host;
            const uint16_t port = connectParams_.port == 0 ? 42069 : connectParams_.port;
            const std::string pk = connectParams_.serverPubKeyBase64Url.empty()
                ? "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                : connectParams_.serverPubKeyBase64Url;

            std::ostringstream oss;
            oss << "kvp://" << host << ":" << port
                << "?pk=" << pk
                << "&inv=MOCK-R" << roleId << "-U" << maxUses << "-T" << ttlSeconds;
            url = oss.str();
        }
        dispatchListener([&](IVoiceCoreListener& l) { l.onInviteCreated(url); });
    }

    std::vector<AudioDeviceInfo> listInputDevices() const override {
        return {
            AudioDeviceInfo{"", "Системное устройство по умолчанию (Микрофон)", true},
            AudioDeviceInfo{"mic_hyperx", "HyperX QuadCast S (Mock USB Mic)", false},
            AudioDeviceInfo{"mic_rode", "Rode NT-USB Mini (Mock Studio Mic)", false}
        };
    }

    std::vector<AudioDeviceInfo> listOutputDevices() const override {
        return {
            AudioDeviceInfo{"", "Системное устройство по умолчанию (Динамики)", true},
            AudioDeviceInfo{"out_beyerdynamic", "Beyerdynamic DT 770 Pro (Mock)", false},
            AudioDeviceInfo{"out_hdmi", "Monitor Audio Out (Mock HDMI)", false}
        };
    }

    void refreshAudioDevices() override {
        dispatchListener([](IVoiceCoreListener& l) { l.onAudioDevicesChanged(); });
    }

    AudioSettings getAudioSettings() const override {
        std::lock_guard<std::mutex> lock(stateMutex_);
        return audioSettings_;
    }

    void applyAudioSettings(const AudioSettings& settings) override {
        std::optional<UserInfo> updatedSelf;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            const bool presetChanged = (audioSettings_.outgoingRadioPreset != settings.outgoingRadioPreset);
            audioSettings_ = settings;
            if (presetChanged && connectionState_ == ConnectionState::Connected) {
                for (auto& u : users_) {
                    if (u.isSelf) {
                        u.activeRadioPreset = settings.outgoingRadioPreset;
                        updatedSelf = u;
                        break;
                    }
                }
            }
        }
        if (updatedSelf.has_value()) {
            dispatchListener([&](IVoiceCoreListener& l) { l.onUserUpdated(*updatedSelf); });
        }
    }

    void setMicTestLoopbackEnabled(bool enabled, bool previewRadioEffect) override {
        std::lock_guard<std::mutex> lock(stateMutex_);
        loopbackEnabled_ = enabled;
        loopbackPreviewRadio_ = previewRadioEffect;
    }

private:
    static ChatMessage makeSystemChatMessage(std::string text, SystemEventData sysEvt = {}) {
        ChatMessage m;
        m.senderId = 0;
        m.senderNick.clear();
        m.text = std::move(text);
        m.timestampMs = currentUnixMs();
        m.isSystem = true;
        m.systemEvent = std::move(sysEvt);
        return m;
    }

    static bool parsePort(const std::string& portStr, uint16_t& outPort) {
        if (portStr.empty()) {
            return false;
        }
        unsigned long val = 0;
        for (char c : portStr) {
            if (!std::isdigit(static_cast<unsigned char>(c))) {
                return false;
            }
            val = val * 10 + static_cast<unsigned long>(c - '0');
            if (val > 65535) {
                return false;
            }
        }
        if (val == 0) {
            return false;
        }
        outPort = static_cast<uint16_t>(val);
        return true;
    }

    std::filesystem::path identityFilePathLocked() const {
        if (configDir_.empty()) {
            return {};
        }
        return std::filesystem::path(configDir_) / "mock_identity.txt";
    }

    void loadIdentityFromDiskLocked() {
        const auto path = identityFilePathLocked();
        if (path.empty() || !std::filesystem::exists(path)) {
            return;
        }
        std::ifstream ifs(path);
        if (!ifs.is_open()) {
            return;
        }
        std::string nick;
        std::string key;
        if (std::getline(ifs, nick) && std::getline(ifs, key)) {
            const std::string norm = normalizeRecoveryKey(key);
            if (!nick.empty() && isValidBase32RecoveryKey(norm)) {
                recoveryKey_ = formatRecoveryKey(norm);
                identity_.nickname = nick;
                identity_.pubKeyFingerprintHex = computeMockFingerprint(recoveryKey_);
                identity_.isInitialized = true;
            }
        }
    }

    void saveIdentityToDiskLocked() const {
        const auto path = identityFilePathLocked();
        if (path.empty() || !identity_.isInitialized) {
            return;
        }
        std::ofstream ofs(path, std::ios::trunc);
        if (ofs.is_open()) {
            ofs << identity_.nickname << '\n' << recoveryKey_ << '\n';
        }
    }

    void removeUserById(uint32_t userId, SystemEventType reasonType = SystemEventType::UserLeft) {
        bool removed = false;
        std::optional<ChatMessage> sysMsg;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            std::string removedNick;
            std::string roomName;
            for (const auto& u : users_) {
                if (u.id == userId && !u.isSelf) {
                    removedNick = u.nickname;
                    for (const auto& r : rooms_) {
                        if (r.id == u.roomId) {
                            roomName = r.name;
                            break;
                        }
                    }
                    break;
                }
            }
            auto it = std::remove_if(users_.begin(), users_.end(),
                                     [userId](const UserInfo& u) { return u.id == userId && !u.isSelf; });
            if (it != users_.end()) {
                users_.erase(it, users_.end());
                removed = true;
                SystemEventData evt;
                evt.eventType = reasonType;
                evt.targetNick = removedNick;
                evt.roomName = roomName;
                std::string fallback;
                if (reasonType == SystemEventType::UserKicked) {
                    evt.actorNick = identity_.nickname.empty() ? "Operator" : identity_.nickname;
                    fallback = removedNick + " was kicked from " + roomName + " by " + evt.actorNick;
                } else if (reasonType == SystemEventType::UserBanned) {
                    evt.actorNick = identity_.nickname.empty() ? "Operator" : identity_.nickname;
                    fallback = removedNick + " was banned from " + roomName + " by " + evt.actorNick;
                } else {
                    fallback = removedNick + " left " + roomName;
                }
                sysMsg = makeSystemChatMessage(std::move(fallback), evt);
            }
        }
        if (removed) {
            dispatchListener([userId](IVoiceCoreListener& l) { l.onUserLeft(userId); });
            if (sysMsg.has_value()) {
                dispatchListener([&](IVoiceCoreListener& l) { l.onChatMessage(*sysMsg); });
            }
        }
    }

    void populateMockWorldLocked() {
        rooms_.clear();
        users_.clear();

        rooms_.push_back(RoomInfo{1, 0, "Lobby", 0, 64000, 0, true});
        rooms_.push_back(RoomInfo{2, 0, "Alpha Squad [Тактика]", 10, 48000, 0, true});
        rooms_.push_back(RoomInfo{3, 2, "Bravo Recon", 5, 32000, 0, true});
        rooms_.push_back(RoomInfo{4, 0, "AFK / Тишина", 0, 16000, 0, true});
        nextRoomId_ = 5;

        UserInfo selfUser;
        selfUser.id = selfUserId_;
        selfUser.roomId = 2;
        selfUser.nickname = identity_.nickname.empty() ? "Operator" : identity_.nickname;
        selfUser.roleName = "Admin";
        selfUser.rolePriority = 100;
        selfUser.permissions = kMockAdminPermissions;
        selfUser.isSelf = true;
        selfUser.isSelfMuted = selfMuted_;
        selfUser.isDeafened = deafened_;
        selfUser.activeRadioPreset = audioSettings_.outgoingRadioPreset;
        users_.push_back(selfUser);

        UserInfo u1;
        u1.id = 101;
        u1.roomId = 2;
        u1.nickname = "Ghost_Leader";
        u1.roleName = "Moderator";
        u1.rolePriority = 50;
        u1.permissions = Permission::Speak | Permission::CreateTempRoom | Permission::MuteOthers | Permission::MoveUsers;
        u1.isSpeaking = true;
        u1.isPrioritySpeaker = true;
        u1.activeRadioPreset = RadioPreset::TacticalVHF;
        u1.packetLossPercent = 1.2f;
        users_.push_back(u1);

        UserInfo u2;
        u2.id = 102;
        u2.roomId = 2;
        u2.nickname = "Viper_02";
        u2.roleName = "Member";
        u2.rolePriority = 10;
        u2.permissions = Permission::Speak | Permission::CreateTempRoom;
        u2.isSpeaking = true;
        u2.activeRadioPreset = RadioPreset::Clean;
        u2.packetLossPercent = 0.4f;
        users_.push_back(u2);

        UserInfo u3;
        u3.id = 103;
        u3.roomId = 3;
        u3.nickname = "Echo_Radio";
        u3.roleName = "Member";
        u3.rolePriority = 10;
        u3.permissions = Permission::Speak;
        u3.isSpeaking = true;
        u3.activeRadioPreset = RadioPreset::CivilianCB;
        u3.packetLossPercent = 3.8f;
        users_.push_back(u3);

        UserInfo u4;
        u4.id = 104;
        u4.roomId = 1;
        u4.nickname = "Rook_99";
        u4.roleName = "Guest";
        u4.rolePriority = 0;
        u4.permissions = Permission::Speak;
        u4.isSelfMuted = true;
        u4.isDeafened = true;
        u4.activeRadioPreset = RadioPreset::Intercom;
        users_.push_back(u4);
    }

    template <typename Fn>
    void dispatchListener(Fn&& fn) {
        std::lock_guard<std::mutex> lLock(listenerMutex_);
        if (listener_ != nullptr) {
            fn(*listener_);
        }
    }

    void dispatchErrorAsync(ErrorCode code, std::string msg) {
        dispatchListener([code, &msg](IVoiceCoreListener& l) {
            l.onError(code, msg);
        });
    }

    void workerLoop() {
        using namespace std::chrono;
        uint64_t tick = 0;
        auto lastTelemetry = steady_clock::now();
        auto lastSpeakerSwap = steady_clock::now();

        std::unique_lock<std::mutex> lock(stateMutex_);
        while (!stopWorker_) {
            workerCv_.wait_for(lock, milliseconds(50), [this]() { return stopWorker_; });
            if (stopWorker_) {
                break;
            }
            ++tick;
            const auto now = steady_clock::now();

            // 1. Complete pending 1-RTT mock handshake after ~250 ms
            if (pendingConnect_ && (now - connectStartedAt_) >= milliseconds(250)) {
                pendingConnect_ = false;
                connectionState_ = ConnectionState::Connected;
                populateMockWorldLocked();
                const uint32_t selfId = selfUserId_;
                const uint64_t selfPerms = kMockAdminPermissions;
                const auto roomsCopy = rooms_;
                const auto usersCopy = users_;
                const std::string selfNick = identity_.nickname.empty() ? "Operator" : identity_.nickname;
                SystemEventData joinEvt;
                joinEvt.eventType = SystemEventType::UserJoined;
                joinEvt.targetNick = selfNick;
                joinEvt.roomName = "Alpha Squad [Тактика]";
                const ChatMessage sysJoin = makeSystemChatMessage(
                    selfNick + " joined Alpha Squad [Тактика]", joinEvt);
                ChatMessage sampleMsg;
                sampleMsg.senderId = 101;
                sampleMsg.senderNick = "Ghost_Leader";
                sampleMsg.text = "Канал связи готов, приём.";
                sampleMsg.timestampMs = currentUnixMs();
                sampleMsg.isSystem = false;
                lock.unlock();

                dispatchListener([selfId, selfPerms, &roomsCopy, &usersCopy, &sysJoin, &sampleMsg](IVoiceCoreListener& l) {
                    l.onConnectionStateChanged(ConnectionState::Connected);
                    l.onServerWelcome(selfId, selfPerms);
                    l.onRoomListUpdated(roomsCopy);
                    l.onUserListUpdated(usersCopy);
                    l.onChatMessage(sysJoin);
                    l.onChatMessage(sampleMsg);
                });

                lock.lock();
                if (stopWorker_) {
                    break;
                }
            }

            // 2. Live 20 Hz input level meter (for Settings -> Звук и рация & local VAD/PTT)
            const double phase = static_cast<double>(tick) * 0.28;
            const double speechBurst = 0.5 + 0.5 * std::sin(phase * 0.45);
            const double microMod = 0.5 + 0.5 * std::sin(phase * 2.1);
            float rmsDb = -56.0f + static_cast<float>(speechBurst * 26.0 + microMod * 8.0);
            rmsDb = std::clamp(rmsDb + audioSettings_.inputGainDb * 0.35f, -60.0f, 0.0f);
            if ((selfMuted_ || deafened_) && !loopbackEnabled_) {
                rmsDb = -60.0f;
            }
            bool vadTriggered = false;
            if (audioSettings_.activationMode == ActivationMode::VoiceActivity) {
                vadTriggered = (rmsDb >= audioSettings_.vadThresholdDb) && (!selfMuted_ && !deafened_);
            } else {
                vadTriggered = pttActive_ && (!selfMuted_ && !deafened_);
            }
            if (loopbackEnabled_) {
                vadTriggered = (rmsDb >= audioSettings_.vadThresholdDb);
            }

            std::optional<std::pair<uint32_t, std::pair<bool, RadioPreset>>> selfVadSpeakChange;
            if (connectionState_ == ConnectionState::Connected &&
                audioSettings_.activationMode == ActivationMode::VoiceActivity) {
                for (auto& u : users_) {
                    if (u.isSelf) {
                        const bool shouldSpeak = vadTriggered && !u.isServerMuted;
                        if (u.isSpeaking != shouldSpeak) {
                            u.isSpeaking = shouldSpeak;
                            selfVadSpeakChange = std::make_pair(
                                u.id, std::make_pair(shouldSpeak, u.activeRadioPreset));
                        }
                        break;
                    }
                }
            }

            // 3. Periodic speaking simulation & telemetry when connected
            std::vector<std::tuple<uint32_t, bool, RadioPreset>> speakerEvents;
            std::optional<NetworkTelemetry> telemetryEvent;

            if (connectionState_ == ConnectionState::Connected) {
                if ((now - lastSpeakerSwap) >= milliseconds(1300)) {
                    lastSpeakerSwap = now;
                    const size_t cycle = (tick / 26) % 4;
                    for (auto& u : users_) {
                        if (u.isSelf || u.isSelfMuted || u.isDeafened || u.isServerMuted) {
                            continue;
                        }
                        bool nextSpeak = u.isSpeaking;
                        RadioPreset nextPreset = u.activeRadioPreset;
                        if (u.id == 101) {
                            nextSpeak = (cycle != 2);
                            nextPreset = RadioPreset::TacticalVHF;
                        } else if (u.id == 102) {
                            nextSpeak = (cycle == 0 || cycle == 2);
                            nextPreset = RadioPreset::Clean;
                        } else if (u.id == 103) {
                            nextSpeak = (cycle == 1 || cycle == 3);
                            nextPreset = (cycle == 3) ? RadioPreset::Intercom : RadioPreset::CivilianCB;
                        }
                        if (nextSpeak != u.isSpeaking || nextPreset != u.activeRadioPreset) {
                            u.isSpeaking = nextSpeak;
                            u.activeRadioPreset = nextPreset;
                            speakerEvents.emplace_back(u.id, nextSpeak, nextPreset);
                        }
                    }
                }

                if ((now - lastTelemetry) >= milliseconds(1400)) {
                    lastTelemetry = now;
                    NetworkTelemetry t;
                    const uint64_t step = (tick / 28) % 6;
                    t.rttMs = 26 + static_cast<uint32_t>((tick * 7) % 19);
                    t.txLossPercent = (step == 4) ? 4.2f : ((step == 5) ? 9.6f : 0.4f);
                    t.rxLossPercent = (step == 4) ? 4.8f : ((step == 5) ? 10.5f : 0.6f);
                    if (t.rxLossPercent > 8.0f) {
                        t.antiLossLevel = AntiLossLevel::Piggyback;
                    } else if (t.rxLossPercent > 3.0f) {
                        t.antiLossLevel = AntiLossLevel::OpusFEC;
                    } else {
                        t.antiLossLevel = AntiLossLevel::Normal;
                    }
                    t.currentBitrateBps = audioSettings_.opusBitrateBps;
                    telemetryEvent = t;
                }
            }

            lock.unlock();

            dispatchListener([rmsDb, vadTriggered](IVoiceCoreListener& l) {
                l.onInputLevelMeter(rmsDb, vadTriggered);
            });

            if (selfVadSpeakChange.has_value()) {
                const uint32_t uid = selfVadSpeakChange->first;
                const bool spk = selfVadSpeakChange->second.first;
                const RadioPreset pre = selfVadSpeakChange->second.second;
                dispatchListener([uid, spk, pre](IVoiceCoreListener& l) {
                    l.onUserSpeakingChanged(uid, spk, pre);
                });
            }

            for (const auto& ev : speakerEvents) {
                const uint32_t uid = std::get<0>(ev);
                const bool spk = std::get<1>(ev);
                const RadioPreset pre = std::get<2>(ev);
                dispatchListener([uid, spk, pre](IVoiceCoreListener& l) {
                    l.onUserSpeakingChanged(uid, spk, pre);
                });
            }

            if (telemetryEvent.has_value()) {
                dispatchListener([&](IVoiceCoreListener& l) {
                    l.onTelemetryUpdated(*telemetryEvent);
                });
            }

            lock.lock();
        }
    }

    mutable std::mutex stateMutex_;
    std::mutex listenerMutex_;
    IVoiceCoreListener* listener_ = nullptr;

    std::string configDir_;
    bool initialized_ = false;
    IdentityInfo identity_;
    std::string recoveryKey_;

    ConnectParams connectParams_;
    ConnectionState connectionState_ = ConnectionState::Disconnected;
    bool pendingConnect_ = false;
    std::chrono::steady_clock::time_point connectStartedAt_{};
    double chatTokens_ = 5.0;
    std::chrono::steady_clock::time_point chatLastRefill_{};

    uint32_t selfUserId_ = 100;
    uint32_t nextRoomId_ = 5;
    bool selfMuted_ = false;
    bool deafened_ = false;
    bool pttActive_ = false;
    std::optional<uint32_t> whisperTargetRoom_;
    bool loopbackEnabled_ = false;
    bool loopbackPreviewRadio_ = false;

    AudioSettings audioSettings_;
    std::vector<RoomInfo> rooms_;
    std::vector<UserInfo> users_;

    bool stopWorker_ = false;
    std::condition_variable workerCv_;
    std::thread workerThread_;
};

} // namespace

std::unique_ptr<IVoiceCoreEngine> createMockVoiceCoreEngine() {
    return std::make_unique<MockVoiceCoreEngine>();
}

} // namespace kvp
