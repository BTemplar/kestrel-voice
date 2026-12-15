#ifndef KVP_VOICE_CORE_ENGINE_H
#define KVP_VOICE_CORE_ENGINE_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace kvp {

// -----------------------------------------------------------------------------
// Константы версий и перечисления Kestrel Voice Protocol (KVP)
// -----------------------------------------------------------------------------

// Версия спецификации протокола Kestrel Voice Protocol (KVP v1.1.0 поверх ProtoVersion = 0x01)
inline constexpr uint16_t kProtocolVersionMajor = 1;
inline constexpr uint16_t kProtocolVersionMinor = 1;
inline constexpr uint16_t kProtocolVersionPatch = 0;
inline constexpr const char* kProtocolVersion = "1.1.0";

// Устаревшие алиасы обратной совместимости (CR-006: используйте kProtocolVersion*)
inline constexpr uint16_t kCoreVersionMajor = kProtocolVersionMajor;
inline constexpr uint16_t kCoreVersionMinor = kProtocolVersionMinor;
inline constexpr uint16_t kCoreVersionPatch = kProtocolVersionPatch;
inline constexpr const char* kCoreVersion = kProtocolVersion;

// Версия клиента / UI (третья цифра зарезервирована под багфиксы)
inline constexpr uint16_t kClientVersionMajor = 1;
inline constexpr uint16_t kClientVersionMinor = 3;
inline constexpr uint16_t kClientVersionPatch = 1;
inline constexpr const char* kClientVersion = "1.3.1";

inline constexpr size_t kMaxChatMessageBytes = 1024;

enum class ConnectionState : uint8_t {
    Disconnected = 0,
    Handshaking,
    Connected,
    Reconnecting,
    Roaming
};

enum class ErrorCode : uint16_t {
    None = 0,
    InvalidInviteLink,
    InvalidRecoveryKey,
    IdentityNotInitialized,
    AuthFailed,
    InviteExpiredOrUsed,
    UserBanned,
    SessionReplaced,
    RoomFull,
    PermissionDenied,
    NetworkTimeout,
    AudioDeviceError,
    InternalError,
    NicknameTaken,
    NicknameLimitReached
};

// Совпадает с 2-битным полем RadioPreset в UDP-заголовке Kestrel Voice Protocol Voice (Flags)
enum class RadioPreset : uint8_t {
    Clean       = 0, // 00 — чистый голос
    TacticalVHF = 1, // 01 — тактическая УКВ-рация (350–3200 Гц, жёсткая компрессия)
    CivilianCB  = 2, // 10 — гражданская рация (шире полоса, мягче перегруз)
    Intercom    = 3  // 11 — бортовая гарнитура / шлемофон
};

// Политика применения эффекта рации на стороне получателя
enum class RadioReceiveMode : uint8_t {
    FollowSender = 0, // Применять пресет, который выбрал говорящий
    ForceAlwaysOn,    // Слышать всех через рацию
    ForceAlwaysOff    // Всегда слышать чистый голос
};

enum class ActivationMode : uint8_t {
    VoiceActivity = 0,
    PushToTalk
};

enum class AntiLossLevel : uint8_t {
    Normal    = 0, // Потери 0–3%: 1 фрейм Opus 20 мс
    OpusFEC   = 1, // Потери 3–8%: встроенный In-Band FEC
    Piggyback = 2  // Потери > 8%: дублирование прошлого фрейма (Flags.Piggyback = 1)
};

// Тип структурированного системного события в чате (CR-006; синхронно с CMD_CHAT_MESSAGE 0x0D)
enum class SystemEventType : uint8_t {
    None                   = 0, // Обычное сообщение или нетипизированное событие (использовать text)
    UserJoined             = 1, // Вход участника (targetNick, roomName)
    UserLeft               = 2, // Выход/отключение (targetNick, roomName, flag: false=disconnect, true=timeout)
    UserMovedRoom          = 3, // Переход между комнатами (targetNick, fromRoomName, toRoomName, actorNick [опц.], flag: false=из старой, true=в новой)
    UserNickChanged        = 4, // Смена ника (actorNick=старый ник, targetNick=новый ник)
    RoomCreated            = 5, // Создание комнаты (roomName, actorNick [опц.], flag: true=permanent, false=temporary)
    RoomDeleted            = 6, // Удаление комнаты (roomName, actorNick [опц.], flag: true=принудительно, false=автоудаление)
    PrioritySpeakerChanged = 7, // Изменение Priority Speaker (targetNick, actorNick [опц.], flag: true=вкл, false=выкл)
    UserKicked             = 8, // Кик модератором (actorNick, targetNick, roomName)
    UserBanned             = 9  // Бан модератором (actorNick, targetNick, roomName)
};

// Битовая маска прав (идентична roles.permissions в SQLite на Go-сервере)
namespace Permission {
    constexpr uint64_t None           = 0ULL;
    constexpr uint64_t Speak          = 1ULL << 0;
    constexpr uint64_t CreateTempRoom = 1ULL << 1;
    constexpr uint64_t MuteOthers     = 1ULL << 2;
    constexpr uint64_t MoveUsers      = 1ULL << 3;
    constexpr uint64_t KickBan        = 1ULL << 4;
    constexpr uint64_t IssueInvite    = 1ULL << 5;
    constexpr uint64_t ManageRooms    = 1ULL << 6;
}

// -----------------------------------------------------------------------------
// Структуры данных (DTO)
// -----------------------------------------------------------------------------

struct AudioDeviceInfo {
    std::string id;
    std::string name;
    bool isDefault = false;
};

struct IdentityInfo {
    std::string nickname;
    std::string pubKeyFingerprintHex; // Короткий отпечаток Ed25519 для отображения в UI
    bool isInitialized = false;
};

struct ParsedInviteLink {
    std::string host;
    uint16_t port = 42069;
    std::string serverPubKeyBase64Url; // Параметр pk= (32 байта X25519)
    std::string inviteCode;            // Параметр inv= (опционально)
};

struct ConnectParams {
    std::string host;
    uint16_t port = 42069;
    std::string serverPubKeyBase64Url;
    std::string inviteCode;            // Передаётся при первой регистрации в invite_only
    std::string serverPassword;        // Передаётся в режиме password
    bool enableHeaderMasking = false;  // Выключено в dev-режиме до Волны 3
};

struct RoomInfo {
    uint32_t id = 0;
    uint32_t parentId = 0; // 0 = корневая комната
    std::string name;
    uint32_t maxUsers = 0; // 0 = без лимита
    uint32_t bitrateLimitBps = 64000;
    int32_t minRolePriority = 0;
    bool isPermanent = true;
};

struct UserInfo {
    uint32_t id = 0;
    uint32_t roomId = 0;
    std::string nickname;
    std::string roleName;
    int32_t rolePriority = 0;
    uint64_t permissions = Permission::None;

    bool isSelf = false;
    bool isServerMuted = false;
    bool isSelfMuted = false;
    bool isDeafened = false;
    bool isSpeaking = false;
    bool isPrioritySpeaker = false;

    RadioPreset activeRadioPreset = RadioPreset::Clean;

    // Локальные (клиентские) настройки воспроизведения для этого участника
    uint16_t localVolumePercent = 100; // 0..200%
    bool localMuted = false;
    std::optional<RadioPreset> localRadioOverride; // Если задано — перекрывает пресет игрока
    float packetLossPercent = 0.0f;
};

struct AudioSettings {
    std::string inputDeviceId;  // Пусто = системное устройство по умолчанию
    std::string outputDeviceId;

    float inputGainDb = 0.0f;            // -12.0 .. +24.0 dB
    uint16_t masterVolumePercent = 100;  // 0..200%

    bool agcEnabled = true;
    bool rnnoiseEnabled = true;
    float rnnoiseStrength = 0.85f;       // 0.0 .. 1.0

    ActivationMode activationMode = ActivationMode::VoiceActivity;
    float vadThresholdDb = -42.0f;       // -60.0 .. 0.0 dB
    uint16_t vadHoldMs = 250;            // Хвост удержания VAD (100..600 мс)
    uint16_t pttReleaseDelayMs = 200;    // Задержка отпускания PTT (0..500 мс)

    uint32_t opusBitrateBps = 32000;     // 16000..64000
    uint16_t jitterTargetMs = 40;        // 20..120 мс

    // Настройки рации
    RadioPreset outgoingRadioPreset = RadioPreset::Clean;
    RadioReceiveMode radioReceiveMode = RadioReceiveMode::FollowSender;
    RadioPreset forcedReceivePreset = RadioPreset::TacticalVHF;
    float radioNoiseIntensity = 0.35f;   // 0.0 .. 1.0 (базовый squelch-шум)
    bool rogerBeepEnabled = true;
};

struct NetworkTelemetry {
    uint32_t rttMs = 0;
    float txLossPercent = 0.0f;
    float rxLossPercent = 0.0f;
    AntiLossLevel antiLossLevel = AntiLossLevel::Normal;
    uint32_t currentBitrateBps = 32000;
};

// Структурированные параметры системного события для клиентской локализации (CR-006)
struct SystemEventData {
    SystemEventType eventType = SystemEventType::None;
    std::string actorNick;
    std::string targetNick;
    std::string roomName;
    std::string fromRoomName;
    std::string toRoomName;
    bool flag = false;
};

// Сообщение текстового чата комнаты или системное событие (CR-005, CR-006)
struct ChatMessage {
    uint32_t senderId = 0;       // 0 для системных событий (isSystem == true)
    std::string senderNick;      // Ник отправителя (пусто при isSystem == true)
    std::string text;            // UTF-8 текст (1..kMaxChatMessageBytes) или резервный fallback системного события
    uint64_t timestampMs = 0;    // Серверное время Unix ms
    bool isSystem = false;       // true = системное событие комнаты
    SystemEventData systemEvent; // Параметры для локализации системного события на клиенте (CR-006)
};

// -----------------------------------------------------------------------------
// Интерфейс событий (Core -> UI)
// ВАЖНО: методы могут вызываться из рабочих потоков ядра!
// Реализация на стороне Qt обязана переводить вызовы в GUI-поток (QueuedConnection).
// -----------------------------------------------------------------------------

class IVoiceCoreListener {
public:
    virtual ~IVoiceCoreListener() = default;

    virtual void onConnectionStateChanged(ConnectionState state) = 0;
    virtual void onError(ErrorCode code, const std::string& details) = 0;

    virtual void onServerWelcome(uint32_t selfUserId, uint64_t selfPermissions) = 0;
    virtual void onRoomListUpdated(const std::vector<RoomInfo>& rooms) = 0;
    virtual void onUserListUpdated(const std::vector<UserInfo>& users) = 0;

    virtual void onUserJoined(const UserInfo& user) = 0;
    virtual void onUserLeft(uint32_t userId) = 0;
    virtual void onUserUpdated(const UserInfo& user) = 0;
    virtual void onUserSpeakingChanged(uint32_t userId, bool isSpeaking, RadioPreset preset) = 0;

    // Текстовый чат комнаты и системные события (CR-005, CR-006)
    virtual void onChatMessage(const ChatMessage& msg) = 0;

    // Вызывается ~20 раз/сек (для живой шкалы VAD и калибровки микрофона)
    virtual void onInputLevelMeter(float rmsDb, bool vadTriggered) = 0;

    // Вызывается раз в 1–2 секунды
    virtual void onTelemetryUpdated(const NetworkTelemetry& telemetry) = 0;

    // Ответ на запрос создания инвайта (если есть право Permission::IssueInvite)
    virtual void onInviteCreated(const std::string& fullInviteUrl) = 0;

    // Горячее подключение/отключение гарнитуры в ОС
    virtual void onAudioDevicesChanged() = 0;
};

// -----------------------------------------------------------------------------
// Главный фасад клиентского ядра (UI -> Core)
// Все методы потокобезопасны для вызова из GUI-потока и не должны блокировать UI.
// -----------------------------------------------------------------------------

class IVoiceCoreEngine {
public:
    virtual ~IVoiceCoreEngine() = default;

    // Жизненный цикл
    virtual bool initialize(const std::string& configDirPath) = 0;
    virtual void shutdown() = 0;
    virtual void setListener(IVoiceCoreListener* listener) = 0;

    // Паспорт Ed25519 и восстановление
    virtual IdentityInfo getIdentity() const = 0;
    // Создаёт новый профиль и возвращает одноразовый Recovery Key (Base32)
    virtual std::optional<std::string> createNewIdentity(const std::string& nickname) = 0;
    virtual bool restoreIdentityFromRecoveryKey(const std::string& recoveryKey,
                                                const std::string& nickname) = 0;
    virtual std::optional<std::string> exportRecoveryKey() const = 0;
    virtual void setNickname(const std::string& nickname) = 0;

    // Подключение и парсинг ссылок kvp://
    virtual std::optional<ParsedInviteLink> parseInviteLink(const std::string& url) const = 0;
    virtual void connect(const ConnectParams& params) = 0;
    virtual void disconnect() = 0;
    virtual ConnectionState getConnectionState() const = 0;

    // Управление комнатами
    virtual void joinRoom(uint32_t roomId) = 0;
    // isPermanent = false требует Permission::CreateTempRoom; true требует Permission::ManageRooms
    virtual void createRoom(const std::string& name,
                            uint32_t parentId,
                            uint32_t maxUsers,
                            bool isPermanent) = 0;
    // Обёртка обратной совместимости для создания временной комнаты
    virtual void createTempRoom(const std::string& name, uint32_t parentId, uint32_t maxUsers) {
        createRoom(name, parentId, maxUsers, false);
    }
    // Удаление комнаты (требует Permission::ManageRooms; корневую комнату удалить нельзя)
    virtual void deleteRoom(uint32_t roomId) = 0;

    // Текстовый чат в текущей комнате клиента (CR-005)
    virtual void sendChatMessage(const std::string& text) = 0;

    // Локальное управление голосом и хоткеи
    virtual void setSelfMuted(bool muted) = 0;
    virtual void setDeafened(bool deafened) = 0;
    virtual void setPushToTalkActive(bool active) = 0;
    virtual void setWhisperTargetRoom(std::optional<uint32_t> roomId) = 0;
    virtual void setOutgoingRadioPreset(RadioPreset preset) = 0;

    // Индивидуальные настройки для конкретных собеседников
    virtual void setUserLocalVolume(uint32_t userId, uint16_t volumePercent) = 0;
    virtual void setUserLocalMuted(uint32_t userId, bool muted) = 0;
    virtual void setUserLocalRadioOverride(uint32_t userId, std::optional<RadioPreset> preset) = 0;

    // Модерация и инвайты (требуют соответствующих флагов в Permission)
    virtual void kickUser(uint32_t userId, const std::string& reason) = 0;
    virtual void banUser(uint32_t userId, const std::string& reason) = 0;
    virtual void setUserServerMute(uint32_t userId, bool muted) = 0;
    virtual void setUserPrioritySpeaker(uint32_t userId, bool enabled) = 0;
    virtual void moveUserToRoom(uint32_t userId, uint32_t targetRoomId) = 0;
    virtual void requestCreateInvite(uint32_t roleId, uint32_t maxUses, uint32_t ttlSeconds) = 0;

    // Аудиоустройства, настройки и локальный тест микрофона
    virtual std::vector<AudioDeviceInfo> listInputDevices() const = 0;
    virtual std::vector<AudioDeviceInfo> listOutputDevices() const = 0;
    // Явная переинициализация аудиоконтекста и перечитывание списка устройств (например, после AudioDeviceError)
    virtual void refreshAudioDevices() = 0;
    virtual AudioSettings getAudioSettings() const = 0;
    virtual void applyAudioSettings(const AudioSettings& settings) = 0;

    // Локальный лупбэк для вкладки «Звук и рация» (работает даже без подключения к серверу)
    virtual void setMicTestLoopbackEnabled(bool enabled, bool previewRadioEffect) = 0;
};

// Фабрика боевого ядра (реализуется Агентом 3 в kvp_core)
std::unique_ptr<IVoiceCoreEngine> createVoiceCoreEngine();

// Фабрика заглушки (реализуется Агентом 4 в kvp_mock при -DKVP_USE_MOCK_CORE=ON)
std::unique_ptr<IVoiceCoreEngine> createMockVoiceCoreEngine();

} // namespace kvp

#endif // KVP_VOICE_CORE_ENGINE_H
