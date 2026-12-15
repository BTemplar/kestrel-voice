#include "core/VoiceCoreEngine.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace {

std::string escapeChatInline(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
        case '\\':
            out += "\\\\";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default:
            out.push_back(c);
            break;
        }
    }
    return out;
}

std::string unescapeChatInline(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            const char nxt = s[i + 1];
            if (nxt == '\\') {
                out.push_back('\\');
                ++i;
                continue;
            }
            if (nxt == 'n') {
                out.push_back('\n');
                ++i;
                continue;
            }
            if (nxt == 'r') {
                out.push_back('\r');
                ++i;
                continue;
            }
            if (nxt == 't') {
                out.push_back('\t');
                ++i;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

struct ProbeArgs {
    std::string configDir;
    std::string nick = "FacadeProbeUser";
    std::string recoveryKey;
    std::string inviteFile;
    std::string rawUrl;
    std::string host;
    uint16_t port = 42069;
    std::string pk;
    std::string inv;
    std::string password;
    bool headerMasking = false;
    bool restartAfterWizard = false;
    bool utf8CyrillicSubdir = false;
    bool dumpRooms = false;
    bool dumpChat = false;
    bool stdinCmds = false;
    bool applyNick = false;
    std::string createPermRoom;
    std::string createTempRoom;
    uint32_t joinRoomId = 0;
    uint32_t deleteRoomId = 0;
    int stayMs = 0;
    int timeoutMs = 12000;
};

void printUsage() {
    std::cerr << "Usage: kvp_facade_probe --config-dir <dir> [options]\n"
              << "  --nick <name>\n"
              << "  --apply-nick               Apply --nick via engine->setNickname() even if identity exists\n"
              << "  --recovery-key <key>\n"
              << "  --invite-file <path>       Read raw file bytes (including spaces/CRLF) and pass to parseInviteLink()\n"
              << "  --url <kvp://...>          Pass raw string to engine->parseInviteLink()\n"
              << "  --host <host>              Direct ConnectParams (bookmark flow)\n"
              << "  --port <port>              Direct ConnectParams port (default 42069)\n"
              << "  --pk <base64url>           Direct ConnectParams serverPubKeyBase64Url\n"
              << "  --inv <code>               Direct ConnectParams inviteCode\n"
              << "  --password <pw>            Direct ConnectParams serverPassword\n"
              << "  --header-masking <0|1>     ConnectParams.enableHeaderMasking (default 0)\n"
              << "  --restart-after-wizard     Shutdown and re-create engine after identity creation\n"
              << "  --utf8-cyrillic-subdir     Create UTF-16 Cyrillic subdir and pass UTF-8 std::string (like QString::toStdString)\n"
              << "  --dump-rooms               Print ROOM_ITEM / USER_ITEM / USER_JOINED / USER_UPDATED lines\n"
              << "  --dump-chat                Print CHAT_MSG lines (incl. CR-006 SystemEventData) for onChatMessage()\n"
              << "  --stdin-cmds               Read interactive commands from stdin after WELCOME\n"
              << "  --create-perm-room <name>  Call engine->createRoom(name, 0, 10, true) after WELCOME\n"
              << "  --create-temp-room <name>  Call engine->createRoom(name, 0, 10, false) after WELCOME\n"
              << "  --join-room <id>           Call engine->joinRoom(id) after WELCOME\n"
              << "  --delete-room <id>         Call engine->deleteRoom(id) after WELCOME\n"
              << "  --stay-ms <ms>             Stay connected for <ms> after WELCOME & actions\n"
              << "  --timeout-ms <ms>          Wait timeout (default 12000)\n";
}

bool parseArgs(const std::vector<std::string>& rawArgs, ProbeArgs& args) {
    for (size_t i = 1; i < rawArgs.size(); ++i) {
        const std::string& a = rawArgs[i];
        auto needVal = [&](const char* flag) -> std::optional<std::string> {
            if (i + 1 >= rawArgs.size()) {
                std::cerr << "Missing value for " << flag << "\n";
                return std::nullopt;
            }
            return rawArgs[++i];
        };
        if (a == "--config-dir") {
            auto v = needVal("--config-dir");
            if (!v) return false;
            args.configDir = *v;
        } else if (a == "--nick") {
            auto v = needVal("--nick");
            if (!v) return false;
            args.nick = *v;
        } else if (a == "--apply-nick") {
            args.applyNick = true;
        } else if (a == "--recovery-key") {
            auto v = needVal("--recovery-key");
            if (!v) return false;
            args.recoveryKey = *v;
        } else if (a == "--invite-file") {
            auto v = needVal("--invite-file");
            if (!v) return false;
            args.inviteFile = *v;
        } else if (a == "--url") {
            auto v = needVal("--url");
            if (!v) return false;
            args.rawUrl = *v;
        } else if (a == "--host") {
            auto v = needVal("--host");
            if (!v) return false;
            args.host = *v;
        } else if (a == "--port") {
            auto v = needVal("--port");
            if (!v) return false;
            args.port = static_cast<uint16_t>(std::stoul(*v));
        } else if (a == "--pk") {
            auto v = needVal("--pk");
            if (!v) return false;
            args.pk = *v;
        } else if (a == "--inv") {
            auto v = needVal("--inv");
            if (!v) return false;
            args.inv = *v;
        } else if (a == "--password") {
            auto v = needVal("--password");
            if (!v) return false;
            args.password = *v;
        } else if (a == "--header-masking") {
            auto v = needVal("--header-masking");
            if (!v) return false;
            args.headerMasking = (*v == "1" || *v == "true");
        } else if (a == "--restart-after-wizard") {
            args.restartAfterWizard = true;
        } else if (a == "--utf8-cyrillic-subdir") {
            args.utf8CyrillicSubdir = true;
        } else if (a == "--dump-rooms") {
            args.dumpRooms = true;
        } else if (a == "--dump-chat") {
            args.dumpChat = true;
        } else if (a == "--stdin-cmds") {
            args.stdinCmds = true;
        } else if (a == "--create-perm-room") {
            auto v = needVal("--create-perm-room");
            if (!v) return false;
            args.createPermRoom = *v;
        } else if (a == "--create-temp-room") {
            auto v = needVal("--create-temp-room");
            if (!v) return false;
            args.createTempRoom = *v;
        } else if (a == "--join-room") {
            auto v = needVal("--join-room");
            if (!v) return false;
            args.joinRoomId = static_cast<uint32_t>(std::stoul(*v));
        } else if (a == "--delete-room") {
            auto v = needVal("--delete-room");
            if (!v) return false;
            args.deleteRoomId = static_cast<uint32_t>(std::stoul(*v));
        } else if (a == "--stay-ms") {
            auto v = needVal("--stay-ms");
            if (!v) return false;
            args.stayMs = std::stoi(*v);
        } else if (a == "--timeout-ms") {
            auto v = needVal("--timeout-ms");
            if (!v) return false;
            args.timeoutMs = std::stoi(*v);
        } else if (a == "--help" || a == "-h") {
            printUsage();
            return false;
        } else {
            std::cerr << "Unknown arg: " << a << "\n";
            return false;
        }
    }
    return !args.configDir.empty();
}

class ProbeListener final : public kvp::IVoiceCoreListener {
public:
    ProbeListener(bool dumpRooms, bool dumpChat)
        : dumpRooms_(dumpRooms), dumpChat_(dumpChat) {}

    void onConnectionStateChanged(kvp::ConnectionState state) override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            lastState_ = state;
            if (state == kvp::ConnectionState::Disconnected && connectIssued_) {
                disconnectedAfterConnect_ = true;
                cv_.notify_all();
            }
        }
        std::lock_guard<std::mutex> iolk(ioMu_);
        std::cout << "STATE=" << static_cast<int>(state) << "\n" << std::flush;
    }

    void onError(kvp::ErrorCode code, const std::string& details) override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (code != kvp::ErrorCode::AudioDeviceError) {
                lastErr_ = code;
                lastErrDetails_ = details;
                hasConnectError_ = true;
                cv_.notify_all();
            }
        }
        std::lock_guard<std::mutex> iolk(ioMu_);
        // Mirror MainWindow/VoiceCoreEngine behavior: record non-audio errors
        std::cout << "ERROR code=" << static_cast<uint16_t>(code)
                  << " details=" << details << "\n" << std::flush;
    }

    void onServerWelcome(uint32_t selfUserId, uint64_t selfPermissions) override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            welcomed_ = true;
            selfUserId_ = selfUserId;
            selfPermissions_ = selfPermissions;
            cv_.notify_all();
        }
        std::lock_guard<std::mutex> iolk(ioMu_);
        std::cout << "WELCOME user_id=" << selfUserId
                  << " perms=" << selfPermissions << "\n" << std::flush;
    }

    void onRoomListUpdated(const std::vector<kvp::RoomInfo>& rooms) override {
        std::lock_guard<std::mutex> lk(ioMu_);
        std::cout << "ROOMS count=" << rooms.size() << "\n";
        if (dumpRooms_) {
            for (const auto& r : rooms) {
                std::cout << "ROOM_ITEM id=" << r.id
                          << " parent=" << r.parentId
                          << " max=" << r.maxUsers
                          << " perm=" << (r.isPermanent ? 1 : 0)
                          << " name=" << r.name << "\n";
            }
        }
        std::cout << std::flush;
    }

    void onUserListUpdated(const std::vector<kvp::UserInfo>& users) override {
        std::lock_guard<std::mutex> lk(ioMu_);
        std::cout << "USERS count=" << users.size() << "\n";
        if (dumpRooms_) {
            for (const auto& u : users) {
                std::cout << "USER_ITEM id=" << u.id
                          << " room=" << u.roomId
                          << " is_self=" << (u.isSelf ? 1 : 0)
                          << " priority=" << (u.isPrioritySpeaker ? 1 : 0)
                          << " nick=" << u.nickname << "\n";
            }
        }
        std::cout << std::flush;
    }

    void onUserJoined(const kvp::UserInfo& u) override {
        if (!dumpRooms_) return;
        std::lock_guard<std::mutex> lk(ioMu_);
        std::cout << "USER_JOINED id=" << u.id
                  << " room=" << u.roomId
                  << " is_self=" << (u.isSelf ? 1 : 0)
                  << " priority=" << (u.isPrioritySpeaker ? 1 : 0)
                  << " nick=" << u.nickname << "\n" << std::flush;
    }

    void onUserLeft(uint32_t userId) override {
        if (!dumpRooms_) return;
        std::lock_guard<std::mutex> lk(ioMu_);
        std::cout << "USER_LEFT id=" << userId << "\n" << std::flush;
    }

    void onUserUpdated(const kvp::UserInfo& u) override {
        if (!dumpRooms_) return;
        std::lock_guard<std::mutex> lk(ioMu_);
        std::cout << "USER_UPDATED id=" << u.id
                  << " room=" << u.roomId
                  << " is_self=" << (u.isSelf ? 1 : 0)
                  << " priority=" << (u.isPrioritySpeaker ? 1 : 0)
                  << " nick=" << u.nickname << "\n" << std::flush;
    }

    void onUserSpeakingChanged(uint32_t, bool, kvp::RadioPreset) override {}

    void onChatMessage(const kvp::ChatMessage& msg) override {
        if (!dumpChat_) return;
        std::lock_guard<std::mutex> lk(ioMu_);
        std::cout << "CHAT_MSG sys=" << (msg.isSystem ? 1 : 0)
                  << " sender=" << msg.senderId
                  << " ts=" << msg.timestampMs
                  << " ev=" << static_cast<int>(msg.systemEvent.eventType)
                  << " flag=" << (msg.systemEvent.flag ? 1 : 0)
                  << " actor=" << escapeChatInline(msg.systemEvent.actorNick)
                  << " target=" << escapeChatInline(msg.systemEvent.targetNick)
                  << " room=" << escapeChatInline(msg.systemEvent.roomName)
                  << " from=" << escapeChatInline(msg.systemEvent.fromRoomName)
                  << " to=" << escapeChatInline(msg.systemEvent.toRoomName)
                  << " nick=" << escapeChatInline(msg.senderNick)
                  << " text=" << escapeChatInline(msg.text) << "\n" << std::flush;
    }

    void onInputLevelMeter(float, bool) override {}
    void onTelemetryUpdated(const kvp::NetworkTelemetry&) override {}
    void onInviteCreated(const std::string&) override {}
    void onAudioDevicesChanged() override {}

    void markConnectIssued() {
        std::lock_guard<std::mutex> lk(mu_);
        connectIssued_ = true;
    }

    int waitResult(int timeoutMs) {
        std::unique_lock<std::mutex> lk(mu_);
        cv_.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&]() {
            return welcomed_ || hasConnectError_ || disconnectedAfterConnect_;
        });
        if (welcomed_) {
            return 0;
        }
        if (hasConnectError_) {
            return 5;
        }
        if (disconnectedAfterConnect_) {
            return 7;
        }
        std::lock_guard<std::mutex> iolk(ioMu_);
        std::cout << "TIMEOUT waiting for welcome/error after " << timeoutMs << "ms\n" << std::flush;
        return 6;
    }

private:
    bool dumpRooms_ = false;
    bool dumpChat_ = false;
    std::mutex ioMu_;
    std::mutex mu_;
    std::condition_variable cv_;
    bool connectIssued_ = false;
    bool welcomed_ = false;
    bool hasConnectError_ = false;
    bool disconnectedAfterConnect_ = false;
    kvp::ConnectionState lastState_ = kvp::ConnectionState::Disconnected;
    kvp::ErrorCode lastErr_ = kvp::ErrorCode::None;
    std::string lastErrDetails_;
    uint32_t selfUserId_ = 0;
    uint64_t selfPermissions_ = 0;
};

void processStdinCommands(kvp::IVoiceCoreEngine& engine) {
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }
        if (line == "QUIT") {
            break;
        }
        const auto sp = line.find(' ');
        const std::string cmd = (sp == std::string::npos) ? line : line.substr(0, sp);
        const std::string arg = (sp == std::string::npos) ? std::string{} : line.substr(sp + 1);
        if (cmd == "SET_NICK") {
            engine.setNickname(arg);
        } else if (cmd == "PRIORITY_ON") {
            engine.setUserPrioritySpeaker(static_cast<uint32_t>(std::stoul(arg)), true);
        } else if (cmd == "PRIORITY_OFF") {
            engine.setUserPrioritySpeaker(static_cast<uint32_t>(std::stoul(arg)), false);
        } else if (cmd == "JOIN_ROOM") {
            engine.joinRoom(static_cast<uint32_t>(std::stoul(arg)));
        } else if (cmd == "CREATE_PERM_ROOM") {
            engine.createRoom(arg, 0, 10, true);
        } else if (cmd == "CREATE_TEMP_ROOM") {
            engine.createRoom(arg, 0, 10, false);
        } else if (cmd == "DELETE_ROOM") {
            engine.deleteRoom(static_cast<uint32_t>(std::stoul(arg)));
        } else if (cmd == "SEND_CHAT") {
            engine.sendChatMessage(arg);
        } else if (cmd == "SEND_CHAT_ESCAPED") {
            engine.sendChatMessage(unescapeChatInline(arg));
        } else if (cmd == "SLEEP") {
            std::this_thread::sleep_for(std::chrono::milliseconds(std::stoi(arg)));
        } else {
            std::cerr << "Unknown stdin cmd: " << line << "\n";
        }
    }
}

int runProbe(const std::vector<std::string>& rawArgs) {
    ProbeArgs args;
    if (!parseArgs(rawArgs, args)) {
        return 1;
    }

    std::string effectiveConfigDir = args.configDir;
    if (args.utf8CyrillicSubdir) {
        // Mirror QDir().mkpath(configDir) + configDir.toStdString() (UTF-8) from client/src/main.cpp
        const std::filesystem::path utf16Dir =
            std::filesystem::path(args.configDir) / std::filesystem::path(u8"Профиль_Тест");
        std::error_code ec;
        std::filesystem::create_directories(utf16Dir, ec);
        const auto u8 = utf16Dir.u8string();
        effectiveConfigDir.assign(reinterpret_cast<const char*>(u8.data()), u8.size());
    }

    // Step 1: Mirror client/src/main.cpp startup strictly through public facade
    auto engine = kvp::createVoiceCoreEngine();
    if (!engine || !engine->initialize(effectiveConfigDir)) {
        std::cout << "INIT_FAILED config_dir=" << effectiveConfigDir << "\n" << std::flush;
        return 3;
    }

    // Step 2: Mirror IdentityWizardDialog if identity is not yet initialized
    if (!engine->getIdentity().isInitialized) {
        if (!args.recoveryKey.empty()) {
            if (!engine->restoreIdentityFromRecoveryKey(args.recoveryKey, args.nick)) {
                std::cout << "IDENTITY_RESTORE_FAILED\n" << std::flush;
                engine->shutdown();
                return 4;
            }
        } else {
            auto rk = engine->createNewIdentity(args.nick);
            if (!rk) {
                std::cout << "IDENTITY_CREATE_FAILED\n" << std::flush;
                engine->shutdown();
                return 4;
            }
            std::cout << "IDENTITY_CREATED recovery_key=" << *rk << "\n" << std::flush;
        }
    } else if (args.applyNick) {
        engine->setNickname(args.nick);
    }

    if (args.restartAfterWizard) {
        engine->shutdown();
        engine = kvp::createVoiceCoreEngine();
        if (!engine || !engine->initialize(effectiveConfigDir)) {
            std::cout << "REINIT_FAILED config_dir=" << effectiveConfigDir << "\n" << std::flush;
            return 3;
        }
    }

    const auto id = engine->getIdentity();
    std::cout << "IDENTITY initialized=" << (id.isInitialized ? 1 : 0)
              << " nick=" << id.nickname
              << " fp=" << id.pubKeyFingerprintHex << "\n" << std::flush;
    if (!id.isInitialized) {
        engine->shutdown();
        return 4;
    }

    // Step 3: Resolve ConnectParams using public engine->parseInviteLink() or direct bookmark params
    kvp::ConnectParams params;
    params.enableHeaderMasking = args.headerMasking;

    if (!args.inviteFile.empty() || !args.rawUrl.empty()) {
        std::string raw = args.rawUrl;
        if (!args.inviteFile.empty()) {
            std::ifstream in(args.inviteFile, std::ios::binary);
            if (!in) {
                std::cout << "INVITE_FILE_OPEN_FAILED path=" << args.inviteFile << "\n" << std::flush;
                engine->shutdown();
                return 2;
            }
            std::ostringstream ss;
            ss << in.rdbuf();
            raw = ss.str();
        }
        auto parsed = engine->parseInviteLink(raw);
        if (!parsed.has_value()) {
            std::cout << "PARSE_INVITE_FAILED\n" << std::flush;
            engine->shutdown();
            return 2;
        }
        params.host = parsed->host;
        params.port = parsed->port;
        params.serverPubKeyBase64Url = parsed->serverPubKeyBase64Url;
        params.inviteCode = parsed->inviteCode;
    } else if (!args.host.empty()) {
        params.host = args.host;
        params.port = args.port;
        params.serverPubKeyBase64Url = args.pk;
        params.inviteCode = args.inv;
        params.serverPassword = args.password;
    } else {
        std::cerr << "Either --url/--invite-file or --host is required\n";
        engine->shutdown();
        return 1;
    }

    ProbeListener listener(args.dumpRooms, args.dumpChat);
    engine->setListener(&listener);

    std::cout << "CONNECTING host=" << params.host
              << " port=" << params.port
              << " masking=" << (params.enableHeaderMasking ? 1 : 0)
              << "\n" << std::flush;
    listener.markConnectIssued();
    engine->connect(params);

    const int rc = listener.waitResult(args.timeoutMs);
    if (rc == 0) {
        if (args.joinRoomId != 0) {
            std::cout << "ACTION_JOIN_ROOM id=" << args.joinRoomId << "\n" << std::flush;
            engine->joinRoom(args.joinRoomId);
        }
        if (!args.createPermRoom.empty()) {
            std::cout << "ACTION_CREATE_PERM_ROOM name=" << args.createPermRoom << "\n" << std::flush;
            engine->createRoom(args.createPermRoom, 0, 10, true);
        }
        if (!args.createTempRoom.empty()) {
            std::cout << "ACTION_CREATE_TEMP_ROOM name=" << args.createTempRoom << "\n" << std::flush;
            engine->createRoom(args.createTempRoom, 0, 10, false);
        }
        if (args.deleteRoomId != 0) {
            std::cout << "ACTION_DELETE_ROOM id=" << args.deleteRoomId << "\n" << std::flush;
            engine->deleteRoom(args.deleteRoomId);
        }
        if (args.stdinCmds) {
            processStdinCommands(*engine);
        }
        if (args.stayMs > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(args.stayMs));
        }
    }
    engine->disconnect();
    engine->setListener(nullptr);
    engine->shutdown();
    return rc;
}

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t* wargv[]) {
    std::vector<std::string> rawArgs;
    rawArgs.reserve(static_cast<size_t>(argc));
    for (int i = 0; i < argc; ++i) {
        const wchar_t* ws = wargv[i] ? wargv[i] : L"";
        const int needed = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
        std::string u8;
        if (needed > 1) {
            u8.resize(static_cast<size_t>(needed - 1));
            WideCharToMultiByte(CP_UTF8, 0, ws, -1, u8.data(), needed, nullptr, nullptr);
        }
        rawArgs.push_back(std::move(u8));
    }
    return runProbe(rawArgs);
}
#else
int main(int argc, char* argv[]) {
    std::vector<std::string> rawArgs;
    rawArgs.reserve(static_cast<size_t>(argc));
    for (int i = 0; i < argc; ++i) {
        rawArgs.emplace_back(argv[i] ? argv[i] : "");
    }
    return runProbe(rawArgs);
}
#endif
