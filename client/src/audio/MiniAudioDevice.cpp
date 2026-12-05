#include "audio/MiniAudioDevice.h"
#include "core/ByteOrder.h"

#if defined(_MSC_VER)
#pragma warning(push, 0)
#elif defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#define MA_NO_DECODING
#define MA_NO_ENCODING
#define MA_NO_RESOURCE_MANAGER
#define MA_NO_NODE_GRAPH
#define MA_NO_ENGINE
#define MA_NO_GENERATION
#define MINIAUDIO_IMPLEMENTATION
#include "miniaudio.h"

#if defined(_MSC_VER)
#pragma warning(pop)
#elif defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

#if defined(_WIN32)
#include <objbase.h>
#endif

#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <memory>
#include <sstream>
#include <type_traits>

namespace kvp::audio {

namespace {

struct PlaybackUserData {
    AudioSampleRing* ring = nullptr;
    std::atomic<bool>* flushRequested = nullptr;
};

// RT audio capture callback: strictly lock-free, zero allocations, zero mutexes, zero syscalls.
void captureDataCallback(ma_device* pDevice, void* /*pOutput*/, const void* pInput, ma_uint32 frameCount) {
    if (!pDevice || !pDevice->pUserData || !pInput) {
        return;
    }
    auto* ring = static_cast<AudioSampleRing*>(pDevice->pUserData);
    const auto* samples = static_cast<const float*>(pInput);
    ring->write(samples, static_cast<size_t>(frameCount));
}

// RT audio playback callback: strictly lock-free, zero allocations, zero mutexes, zero syscalls.
void playbackDataCallback(ma_device* pDevice, void* pOutput, const void* /*pInput*/, ma_uint32 frameCount) {
    if (!pDevice || !pOutput) {
        return;
    }
    auto* out = static_cast<float*>(pOutput);
    if (!pDevice->pUserData) {
        std::memset(out, 0, static_cast<size_t>(frameCount) * sizeof(float));
        return;
    }
    auto* ud = static_cast<PlaybackUserData*>(pDevice->pUserData);
    if (ud->flushRequested && ud->flushRequested->exchange(false, std::memory_order_acq_rel)) {
        ud->ring->consumeAll();
        std::memset(out, 0, static_cast<size_t>(frameCount) * sizeof(float));
        return;
    }
    const size_t readCount = ud->ring->read(out, static_cast<size_t>(frameCount));
    if (readCount < static_cast<size_t>(frameCount)) {
        std::memset(out + readCount, 0, (static_cast<size_t>(frameCount) - readCount) * sizeof(float));
    }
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
    return std::filesystem::path(utf8Path);
#else
    return std::filesystem::path(utf8Path);
#endif
}

std::string pathToUtf8(const std::filesystem::path& p) {
    const auto u8 = p.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

std::string formatLocalTimestamp() {
    using namespace std::chrono;
    const auto now = system_clock::now();
    const auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    const std::time_t t = system_clock::to_time_t(now);
    std::tm tmBuf{};
#if defined(_WIN32)
    localtime_s(&tmBuf, &t);
#else
    localtime_r(&t, &tmBuf);
#endif
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d.%03d",
                  tmBuf.tm_year + 1900, tmBuf.tm_mon + 1, tmBuf.tm_mday,
                  tmBuf.tm_hour, tmBuf.tm_min, tmBuf.tm_sec,
                  static_cast<int>(ms.count()));
    return std::string(buf);
}

std::string deviceIdToHex(const ma_device_id& id) {
    return util::toHex(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(&id), sizeof(ma_device_id)));
}

bool hexToDeviceId(const std::string& hex, ma_device_id& outId) {
    auto bytes = util::fromHex(hex);
    if (!bytes || bytes->size() != sizeof(ma_device_id)) {
        return false;
    }
    std::memcpy(&outId, bytes->data(), sizeof(ma_device_id));
    return true;
}

bool resolveEnumeratedDeviceId(const std::string& requestedId,
                               const ma_device_info* devices,
                               ma_uint32 count,
                               bool enumeratedOk,
                               ma_device_id& outId,
                               std::string& outNote) {
    if (requestedId.empty()) {
        return false;
    }
    if (!hexToDeviceId(requestedId, outId)) {
        outNote = "invalid device ID hex; falling back to system default";
        return false;
    }
    if (enumeratedOk) {
        bool found = false;
        for (ma_uint32 i = 0; i < count; ++i) {
            if (ma_device_id_equal(&devices[i].id, &outId)) {
                found = true;
                break;
            }
        }
        if (!found) {
            outNote = "requested device ID not found in current OS list; falling back to system default";
            return false;
        }
    }
    return true;
}

std::string trimLogMessage(const char* msg) {
    if (!msg) return {};
    std::string s(msg);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) {
        s.pop_back();
    }
    return s;
}

std::string computeDeviceSignature(const ma_device_info* pPlayback,
                                   ma_uint32 playbackCount,
                                   const ma_device_info* pCapture,
                                   ma_uint32 captureCount) {
    std::string sig = std::to_string(playbackCount) + ":" + std::to_string(captureCount);
    for (ma_uint32 i = 0; i < playbackCount; ++i) {
        sig += "|P:" + std::string(pPlayback[i].name) + (pPlayback[i].isDefault ? "*" : "");
    }
    for (ma_uint32 i = 0; i < captureCount; ++i) {
        sig += "|C:" + std::string(pCapture[i].name) + (pCapture[i].isDefault ? "*" : "");
    }
    return sig;
}

#if defined(_WIN32)
constexpr ma_backend kWinBackends[] = {
    ma_backend_wasapi,
    ma_backend_dsound,
    ma_backend_winmm
};
constexpr int kWinBackendCount = static_cast<int>(sizeof(kWinBackends) / sizeof(kWinBackends[0]));
#endif

} // namespace

struct MiniAudioDevice::Impl {
    ma_log maLog{};
    bool maLogInitialized = false;

    ma_context context{};
    bool contextReady = false;
    ma_backend activeBackend = ma_backend_null;
    int activeBackendIdx = -1;
    bool nullTestMode = false;
    std::atomic<uint32_t> lastCaptureCount{0};
    std::atomic<uint32_t> lastPlaybackCount{0};

    ma_device captureDevice{};
    bool captureInitialized = false;
    std::string activeInputDeviceId;

    ma_device playbackDevice{};
    bool playbackInitialized = false;
    std::string activeOutputDeviceId;

    PlaybackUserData playbackUserData{};

    // Test hooks
    std::atomic<bool> failCaptureForTest{false};
    std::atomic<bool> failPlaybackForTest{false};

    // Diagnostics (protected solely by diagMutex_; leaf lock!)
    mutable std::mutex diagMutex;
    std::filesystem::path diagLogPath;
    std::string diagLogPathUtf8;
    std::ofstream diagStream;
    std::vector<std::string> pendingDiagLines;
    std::string lastStepMaLog;
};

MiniAudioDevice::MiniAudioDevice() : impl_(new Impl()) {
    impl_->playbackUserData.ring = &playbackRing_;
    impl_->playbackUserData.flushRequested = &playbackFlushRequested_;

    controlThread_ = std::thread(&MiniAudioDevice::controlThreadLoop, this);
    std::unique_lock<std::mutex> lock(controlMutex_);
    controlCv_.wait(lock, [this]() { return controlStarted_; });
}

MiniAudioDevice::~MiniAudioDevice() {
    shutdown();
    {
        std::lock_guard<std::mutex> lock(controlMutex_);
        controlStop_ = true;
        controlCv_.notify_all();
    }
    if (controlThread_.joinable()) {
        controlThread_.join();
    }
    {
        std::lock_guard<std::mutex> dlock(impl_->diagMutex);
        if (impl_->diagStream.is_open()) {
            impl_->diagStream.flush();
            impl_->diagStream.close();
        }
    }
    delete impl_;
    impl_ = nullptr;
}

void MiniAudioDevice::controlThreadLoop() {
#if defined(_WIN32)
    const HRESULT hrCo = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool shouldCoUninit = (hrCo == S_OK || hrCo == S_FALSE);
    coInitMtaOk_.store(SUCCEEDED(hrCo), std::memory_order_release);
    {
        std::ostringstream oss;
        oss << "Audio control thread started; CoInitializeEx(COINIT_MULTITHREADED) hr=0x"
            << std::hex << std::uppercase << std::setw(8) << std::setfill('0')
            << static_cast<uint32_t>(hrCo);
        writeDiagLine("INFO", oss.str());
    }
#else
    coInitMtaOk_.store(true, std::memory_order_release);
    writeDiagLine("INFO", "Audio control thread started (POSIX)");
#endif

    {
        std::lock_guard<std::mutex> lock(controlMutex_);
        controlThreadId_ = std::this_thread::get_id();
        controlStarted_ = true;
    }
    controlCv_.notify_all();

    for (;;) {
        std::function<void()> task;
        {
            std::unique_lock<std::mutex> lock(controlMutex_);
            controlCv_.wait(lock, [this]() { return controlStop_ || !controlQueue_.empty(); });
            if (controlStop_ && controlQueue_.empty()) {
                break;
            }
            task = std::move(controlQueue_.front());
            controlQueue_.pop_front();
        }
        if (task) {
            task();
        }
    }

#if defined(_WIN32)
    writeDiagLine("INFO", "Audio control thread shutting down; calling CoUninitialize");
    if (shouldCoUninit) {
        ::CoUninitialize();
    }
#else
    writeDiagLine("INFO", "Audio control thread shutting down");
#endif
}

template <typename Fn>
auto MiniAudioDevice::runOnControlThread(Fn&& fn) const -> decltype(fn()) {
    if (std::this_thread::get_id() == controlThreadId_) {
        return fn();
    }
    using ResultT = decltype(fn());
    struct TaskState {
        std::mutex m;
        std::condition_variable cv;
        bool done = false;
    };
    auto state = std::make_shared<TaskState>();

    if constexpr (std::is_void_v<ResultT>) {
        {
            std::lock_guard<std::mutex> lock(controlMutex_);
            controlQueue_.emplace_back([&fn, state]() {
                fn();
                {
                    std::lock_guard<std::mutex> lk(state->m);
                    state->done = true;
                }
                state->cv.notify_one();
            });
        }
        controlCv_.notify_one();
        std::unique_lock<std::mutex> lk(state->m);
        state->cv.wait(lk, [&state]() { return state->done; });
    } else {
        ResultT result{};
        {
            std::lock_guard<std::mutex> lock(controlMutex_);
            controlQueue_.emplace_back([&fn, state, &result]() {
                result = fn();
                {
                    std::lock_guard<std::mutex> lk(state->m);
                    state->done = true;
                }
                state->cv.notify_one();
            });
        }
        controlCv_.notify_one();
        std::unique_lock<std::mutex> lk(state->m);
        state->cv.wait(lk, [&state]() { return state->done; });
        return result;
    }
}

void MiniAudioDevice::onMaLogCallback(void* pUserData, uint32_t level, const char* pMessage) {
    auto* self = static_cast<MiniAudioDevice*>(pUserData);
    if (!self || !self->impl_ || !pMessage) {
        return;
    }
    const std::string cleaned = trimLogMessage(pMessage);
    if (cleaned.empty()) {
        return;
    }

    const char* lvlStr = "MA_INFO";
    if (level <= MA_LOG_LEVEL_ERROR) {
        lvlStr = "MA_ERROR";
    } else if (level <= MA_LOG_LEVEL_WARNING) {
        lvlStr = "MA_WARN";
    } else if (level >= MA_LOG_LEVEL_DEBUG) {
        lvlStr = "MA_DEBUG";
    }

    if (level <= MA_LOG_LEVEL_WARNING) {
        std::lock_guard<std::mutex> dlock(self->impl_->diagMutex);
        self->impl_->lastStepMaLog = cleaned;
    }
    self->writeDiagLine(lvlStr, cleaned);
}

void MiniAudioDevice::writeDiagLine(const char* level, const std::string& message) const {
    if (!impl_) return;
    const std::string line = "[" + formatLocalTimestamp() + "] [" + (level ? level : "INFO") + "] " + message;

    std::lock_guard<std::mutex> dlock(impl_->diagMutex);
    if (impl_->diagStream.is_open()) {
        impl_->diagStream << line << '\n';
        impl_->diagStream.flush();
    } else if (impl_->pendingDiagLines.size() < 512) {
        impl_->pendingDiagLines.push_back(line);
    }
}

std::string MiniAudioDevice::takeLastStepMaLog() const {
    if (!impl_) return {};
    std::lock_guard<std::mutex> dlock(impl_->diagMutex);
    std::string s = std::move(impl_->lastStepMaLog);
    impl_->lastStepMaLog.clear();
    return s;
}

std::string MiniAudioDevice::formatStepError(const std::string& backend,
                                             const std::string& step,
                                             int maResultCode,
                                             const std::string& extraMaLog) const {
    const ma_result res = static_cast<ma_result>(maResultCode);
    const char* rawDesc = ma_result_description(res);
    std::string desc = (rawDesc ? rawDesc : "error");
    if (res == MA_ERROR || desc == "Unknown error") {
        desc = "driver/COM backend rejection (MA_ERROR)";
    }

    std::ostringstream oss;
    oss << step << " [backend=" << (backend.empty() ? "none" : backend) << "]: "
        << desc << " (code=" << maResultCode << ")";
    if (!extraMaLog.empty()) {
        oss << " | miniaudio: " << extraMaLog;
    }
    std::string logPath;
    {
        std::lock_guard<std::mutex> dlock(impl_->diagMutex);
        logPath = impl_->diagLogPathUtf8;
    }
    if (!logPath.empty()) {
        oss << " | diag log: " << logPath;
    }
    return oss.str();
}

void MiniAudioDevice::setDiagnosticsDir(const std::string& configDirPath) {
    if (configDirPath.empty()) {
        return;
    }
    const std::filesystem::path dir = pathFromUtf8(configDirPath);
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    const std::filesystem::path logFile = dir / "audio_diag.log";
    const std::string logFileUtf8 = pathToUtf8(logFile);

    std::lock_guard<std::mutex> dlock(impl_->diagMutex);
    if (impl_->diagStream.is_open()) {
        impl_->diagStream.flush();
        impl_->diagStream.close();
    }
    impl_->diagLogPath = logFile;
    impl_->diagLogPathUtf8 = logFileUtf8;
    impl_->diagStream.open(logFile, std::ios::out | std::ios::trunc);
    if (impl_->diagStream.is_open()) {
        impl_->diagStream << "[" << formatLocalTimestamp()
                          << "] [INFO] === Kestrel Voice Audio Diagnostics Session Start (miniaudio "
                          << ma_version_string() << ") ===\n";
        for (const auto& line : impl_->pendingDiagLines) {
            impl_->diagStream << line << '\n';
        }
        impl_->pendingDiagLines.clear();
        impl_->diagStream.flush();
    }
}

std::string MiniAudioDevice::diagnosticsLogPath() const {
    std::lock_guard<std::mutex> dlock(impl_->diagMutex);
    return impl_->diagLogPathUtf8;
}

std::string MiniAudioDevice::lastError() const {
    std::lock_guard<std::mutex> lock(errorMutex_);
    return lastError_;
}

std::string MiniAudioDevice::lastCaptureError() const {
    std::lock_guard<std::mutex> lock(errorMutex_);
    return lastCaptureError_;
}

std::string MiniAudioDevice::lastPlaybackError() const {
    std::lock_guard<std::mutex> lock(errorMutex_);
    return lastPlaybackError_;
}

uint32_t MiniAudioDevice::lastEnumeratedCaptureCount() const {
    return impl_->lastCaptureCount.load(std::memory_order_acquire);
}

uint32_t MiniAudioDevice::lastEnumeratedPlaybackCount() const {
    return impl_->lastPlaybackCount.load(std::memory_order_acquire);
}

bool MiniAudioDevice::isContextReady() const {
    return runOnControlThread([this]() { return impl_->contextReady; });
}

std::string MiniAudioDevice::activeBackendName() const {
    return runOnControlThread([this]() -> std::string {
        if (!impl_->contextReady) return "none";
        const char* n = ma_get_backend_name(impl_->activeBackend);
        return n ? std::string(n) : std::string("unknown");
    });
}

void MiniAudioDevice::uninitContextOnControl() {
    stopDevicesOnControl(true, true);
    if (impl_->contextReady) {
        const char* bName = ma_get_backend_name(impl_->activeBackend);
        writeDiagLine("INFO", std::string("Uninitializing audio context (backend=") + (bName ? bName : "unknown") + ")");
        ma_context_uninit(&impl_->context);
        impl_->contextReady = false;
        impl_->activeBackendIdx = -1;
        impl_->activeBackend = ma_backend_null;
        impl_->lastCaptureCount.store(0, std::memory_order_release);
        impl_->lastPlaybackCount.store(0, std::memory_order_release);
        lastDeviceSignature_.clear();
    }
}

bool MiniAudioDevice::initContextFromBackendIndexOnControl(int startBackendIdx) {
    uninitContextOnControl();
    impl_->nullTestMode = false;

    if (!impl_->maLogInitialized) {
        if (ma_log_init(nullptr, &impl_->maLog) == MA_SUCCESS) {
            ma_log_register_callback(&impl_->maLog, ma_log_callback_init(&MiniAudioDevice::onMaLogCallback, this));
            impl_->maLogInitialized = true;
        }
    }

    std::string combinedAttempts;
    auto appendAttempt = [&](const std::string& msg) {
        if (!combinedAttempts.empty()) combinedAttempts += "; ";
        combinedAttempts += msg;
    };

#if defined(_WIN32)
    for (int idx = startBackendIdx; idx < kWinBackendCount; ++idx) {
        const ma_backend backend = kWinBackends[idx];
        const char* bName = ma_get_backend_name(backend);
        const std::string backendStr = bName ? bName : "unknown";

        writeDiagLine("INFO", "[initContext] Trying Windows backend: " + backendStr);

        ma_context_config cfg = ma_context_config_init();
        cfg.pLog = impl_->maLogInitialized ? &impl_->maLog : nullptr;

        (void)takeLastStepMaLog();
        const ma_result initRes = ma_context_init(&backend, 1, &cfg, &impl_->context);
        if (initRes != MA_SUCCESS) {
            const std::string maMsg = takeLastStepMaLog();
            const std::string err = formatStepError(backendStr, "ma_context_init", static_cast<int>(initRes), maMsg);
            writeDiagLine("ERROR", "[initContext] " + err);
            std::fprintf(stderr, "[MiniAudioDevice] %s\n", err.c_str());
            appendAttempt(err);
            continue;
        }

        ma_device_info* pPlayback = nullptr;
        ma_uint32 playbackCount = 0;
        ma_device_info* pCapture = nullptr;
        ma_uint32 captureCount = 0;
        (void)takeLastStepMaLog();
        const ma_result enumRes = ma_context_get_devices(
            &impl_->context, &pPlayback, &playbackCount, &pCapture, &captureCount);

        {
            std::ostringstream oss;
            oss << "[initContext] " << backendStr << ": ma_context_get_devices result="
                << ma_result_description(enumRes) << " (" << static_cast<int>(enumRes) << ")"
                << ", captureCount=" << captureCount
                << ", playbackCount=" << playbackCount;
            writeDiagLine("INFO", oss.str());
        }

        if (enumRes == MA_SUCCESS) {
            for (ma_uint32 i = 0; i < captureCount; ++i) {
                writeDiagLine("INFO", "  [capture #" + std::to_string(i) + "] " +
                                      std::string(pCapture[i].name) +
                                      (pCapture[i].isDefault ? " [DEFAULT]" : ""));
            }
            for (ma_uint32 i = 0; i < playbackCount; ++i) {
                writeDiagLine("INFO", "  [playback #" + std::to_string(i) + "] " +
                                      std::string(pPlayback[i].name) +
                                      (pPlayback[i].isDefault ? " [DEFAULT]" : ""));
            }
        }

        if (enumRes != MA_SUCCESS || (captureCount == 0 && playbackCount == 0)) {
            const std::string maMsg = takeLastStepMaLog();
            std::string err;
            if (enumRes != MA_SUCCESS) {
                err = formatStepError(backendStr, "ma_context_get_devices", static_cast<int>(enumRes), maMsg);
            } else {
                std::string logPath;
                {
                    std::lock_guard<std::mutex> dlock(impl_->diagMutex);
                    logPath = impl_->diagLogPathUtf8;
                }
                err = "ma_context_get_devices [backend=" + backendStr +
                      "]: returned 0 capture and 0 playback devices" +
                      (maMsg.empty() ? "" : (" | miniaudio: " + maMsg)) +
                      (logPath.empty() ? "" : (" | diag log: " + logPath));
            }
            writeDiagLine("WARN", "[initContext] Rejecting backend " + backendStr + ": " + err);
            std::fprintf(stderr, "[MiniAudioDevice] %s\n", err.c_str());
            ma_context_uninit(&impl_->context);
            appendAttempt(err);
            continue;
        }

        impl_->contextReady = true;
        impl_->activeBackend = backend;
        impl_->activeBackendIdx = idx;
        impl_->lastCaptureCount.store(captureCount, std::memory_order_release);
        impl_->lastPlaybackCount.store(playbackCount, std::memory_order_release);
        lastDeviceSignature_ = computeDeviceSignature(pPlayback, playbackCount, pCapture, captureCount);

        writeDiagLine("INFO", "[initContext] Active backend set to " + backendStr +
                              " (capture=" + std::to_string(captureCount) +
                              ", playback=" + std::to_string(playbackCount) + ")");
        return true;
    }
#else
    (void)startBackendIdx;
    writeDiagLine("INFO", "[initContext] Trying platform default backend");
    ma_context_config cfg = ma_context_config_init();
    cfg.pLog = impl_->maLogInitialized ? &impl_->maLog : nullptr;
    (void)takeLastStepMaLog();
    const ma_result initRes = ma_context_init(nullptr, 0, &cfg, &impl_->context);
    if (initRes != MA_SUCCESS) {
        const std::string err = formatStepError("default", "ma_context_init",
                                                static_cast<int>(initRes), takeLastStepMaLog());
        writeDiagLine("ERROR", "[initContext] " + err);
        appendAttempt(err);
    } else {
        ma_device_info* pPlayback = nullptr;
        ma_uint32 playbackCount = 0;
        ma_device_info* pCapture = nullptr;
        ma_uint32 captureCount = 0;
        (void)takeLastStepMaLog();
        const ma_result enumRes = ma_context_get_devices(
            &impl_->context, &pPlayback, &playbackCount, &pCapture, &captureCount);
        if (enumRes != MA_SUCCESS || (captureCount == 0 && playbackCount == 0)) {
            const std::string err = (enumRes != MA_SUCCESS)
                ? formatStepError("default", "ma_context_get_devices", static_cast<int>(enumRes), takeLastStepMaLog())
                : formatStepError("default", "ma_context_get_devices(0 devices)", static_cast<int>(MA_NO_DEVICE), takeLastStepMaLog());
            writeDiagLine("WARN", "[initContext] " + err);
            ma_context_uninit(&impl_->context);
            appendAttempt(err);
        } else {
            impl_->contextReady = true;
            impl_->activeBackend = impl_->context.backend;
            impl_->activeBackendIdx = 0;
            impl_->lastCaptureCount.store(captureCount, std::memory_order_release);
            impl_->lastPlaybackCount.store(playbackCount, std::memory_order_release);
            lastDeviceSignature_ = computeDeviceSignature(pPlayback, playbackCount, pCapture, captureCount);
            return true;
        }
    }
#endif

    impl_->contextReady = false;
    impl_->activeBackendIdx = -1;
    impl_->lastCaptureCount.store(0, std::memory_order_release);
    impl_->lastPlaybackCount.store(0, std::memory_order_release);
    lastDeviceSignature_.clear();
    {
        std::lock_guard<std::mutex> elock(errorMutex_);
        lastError_ = combinedAttempts.empty()
            ? formatStepError("none", "initContext", static_cast<int>(MA_NO_BACKEND), "")
            : combinedAttempts;
    }
    return false;
}

bool MiniAudioDevice::initContext() {
    return runOnControlThread([this]() -> bool {
        if (impl_->contextReady) {
            return true;
        }
        return initContextFromBackendIndexOnControl(0);
    });
}

bool MiniAudioDevice::refreshContext() {
    return runOnControlThread([this]() -> bool {
        writeDiagLine("INFO", "[refreshContext] Full context reinitialization requested");
        {
            std::lock_guard<std::mutex> elock(errorMutex_);
            lastError_.clear();
            lastCaptureError_.clear();
            lastPlaybackError_.clear();
        }
        return initContextFromBackendIndexOnControl(0);
    });
}

bool MiniAudioDevice::initNullContextOnControl() {
    uninitContextOnControl();
    if (!impl_->maLogInitialized) {
        if (ma_log_init(nullptr, &impl_->maLog) == MA_SUCCESS) {
            ma_log_register_callback(&impl_->maLog, ma_log_callback_init(&MiniAudioDevice::onMaLogCallback, this));
            impl_->maLogInitialized = true;
        }
    }

    const ma_backend backends[] = {ma_backend_null};
    ma_context_config cfg = ma_context_config_init();
    cfg.pLog = impl_->maLogInitialized ? &impl_->maLog : nullptr;

    (void)takeLastStepMaLog();
    const ma_result res = ma_context_init(backends, 1, &cfg, &impl_->context);
    if (res != MA_SUCCESS) {
        const std::string msg = formatStepError("null", "ma_context_init", static_cast<int>(res), takeLastStepMaLog());
        writeDiagLine("ERROR", msg);
        std::fprintf(stderr, "[MiniAudioDevice] %s\n", msg.c_str());
        std::lock_guard<std::mutex> elock(errorMutex_);
        lastError_ = msg;
        return false;
    }

    ma_device_info* pPlayback = nullptr;
    ma_uint32 playbackCount = 0;
    ma_device_info* pCapture = nullptr;
    ma_uint32 captureCount = 0;
    if (ma_context_get_devices(&impl_->context, &pPlayback, &playbackCount, &pCapture, &captureCount) == MA_SUCCESS) {
        impl_->lastCaptureCount.store(captureCount, std::memory_order_release);
        impl_->lastPlaybackCount.store(playbackCount, std::memory_order_release);
    } else {
        impl_->lastCaptureCount.store(1, std::memory_order_release);
        impl_->lastPlaybackCount.store(1, std::memory_order_release);
    }

    impl_->contextReady = true;
    impl_->activeBackend = ma_backend_null;
    impl_->activeBackendIdx = 0;
    impl_->nullTestMode = true;
    writeDiagLine("INFO", "[initNullContextForTest] Initialized ma_backend_null");
    return true;
}

bool MiniAudioDevice::initNullContextForTest() {
    return runOnControlThread([this]() { return initNullContextOnControl(); });
}

void MiniAudioDevice::shutdown() {
    runOnControlThread([this]() {
        uninitContextOnControl();
        if (impl_->maLogInitialized) {
            ma_log_uninit(&impl_->maLog);
            impl_->maLogInitialized = false;
        }
        std::lock_guard<std::mutex> dlock(impl_->diagMutex);
        if (impl_->diagStream.is_open()) {
            impl_->diagStream << "[" << formatLocalTimestamp()
                              << "] [INFO] === Kestrel Voice Audio Diagnostics Session End ===\n";
            impl_->diagStream.flush();
            impl_->diagStream.close();
        }
    });
}

std::vector<AudioDeviceInfo> MiniAudioDevice::listDevicesOnControl(bool capture) const {
    std::vector<AudioDeviceInfo> res;
    if (!impl_->contextReady) {
        return res;
    }
    ma_device_info* pPlayback = nullptr;
    ma_uint32 playbackCount = 0;
    ma_device_info* pCapture = nullptr;
    ma_uint32 captureCount = 0;
    const ma_result rc = ma_context_get_devices(
        &impl_->context, &pPlayback, &playbackCount, &pCapture, &captureCount);
    if (rc != MA_SUCCESS) {
        writeDiagLine("WARN", formatStepError(
            ma_get_backend_name(impl_->activeBackend) ? ma_get_backend_name(impl_->activeBackend) : "unknown",
            "ma_context_get_devices(list)", static_cast<int>(rc), takeLastStepMaLog()));
        return res;
    }
    impl_->lastCaptureCount.store(captureCount, std::memory_order_release);
    impl_->lastPlaybackCount.store(playbackCount, std::memory_order_release);

    const ma_device_info* list = capture ? pCapture : pPlayback;
    const ma_uint32 count = capture ? captureCount : playbackCount;
    res.reserve(count);
    for (ma_uint32 i = 0; i < count; ++i) {
        AudioDeviceInfo info;
        info.id = deviceIdToHex(list[i].id);
        info.name = list[i].name;
        info.isDefault = (list[i].isDefault != MA_FALSE);
        res.push_back(std::move(info));
    }
    return res;
}

std::vector<AudioDeviceInfo> MiniAudioDevice::listInputDevices() const {
    return runOnControlThread([this]() { return listDevicesOnControl(true); });
}

std::vector<AudioDeviceInfo> MiniAudioDevice::listOutputDevices() const {
    return runOnControlThread([this]() { return listDevicesOnControl(false); });
}

void MiniAudioDevice::stopDevicesOnControl(bool stopCapture, bool stopPlayback) {
    if (stopCapture) {
        captureRunning_.store(false, std::memory_order_release);
        if (impl_->captureInitialized) {
            ma_device_uninit(&impl_->captureDevice);
            impl_->captureInitialized = false;
        }
        impl_->activeInputDeviceId.clear();
    }
    if (stopPlayback) {
        playbackRunning_.store(false, std::memory_order_release);
        if (impl_->playbackInitialized) {
            ma_device_uninit(&impl_->playbackDevice);
            impl_->playbackInitialized = false;
        }
        impl_->activeOutputDeviceId.clear();
    }
}

void MiniAudioDevice::stopDevices() {
    runOnControlThread([this]() { stopDevicesOnControl(true, true); });
}

bool MiniAudioDevice::openAndStartOnControl(const std::string& inputDeviceId, const std::string& outputDeviceId) {
    if (!impl_->contextReady) {
        if (impl_->nullTestMode) {
            const std::string msg = formatStepError("null", "openAndStart", static_cast<int>(MA_NO_BACKEND),
                                                    "null test audio context is not initialized");
            std::lock_guard<std::mutex> elock(errorMutex_);
            lastError_ = msg;
            return false;
        }
        if (!initContextFromBackendIndexOnControl(0)) {
            return false;
        }
    }

    const bool needCap = !captureRunning_.load(std::memory_order_acquire) ||
                         (inputDeviceId != impl_->activeInputDeviceId);
    const bool needPb = !playbackRunning_.load(std::memory_order_acquire) ||
                        (outputDeviceId != impl_->activeOutputDeviceId);

    if (!needCap && !needPb) {
        return true;
    }

    if (needCap) {
        stopDevicesOnControl(true, false);
        std::lock_guard<std::mutex> rlock(ringMutex_);
        captureRing_.clear();
    }
    if (needPb) {
        stopDevicesOnControl(false, true);
        std::lock_guard<std::mutex> rlock(ringMutex_);
        playbackRing_.clear();
        playbackFlushRequested_.store(false, std::memory_order_release);
    }

    auto tryOpenOneDirection = [&](ma_device_type type,
                                   const std::string& requestedId,
                                   const ma_device_info* devices,
                                   ma_uint32 devCount,
                                   bool enumOk,
                                   ma_device& outDev,
                                   bool& outInitialized,
                                   std::atomic<bool>& outRunning,
                                   std::string& outActiveId,
                                   std::string& outErrMsg) -> bool {
        const char* dirLabel = (type == ma_device_type_capture) ? "capture" : "playback";
        const char* bNameRaw = ma_get_backend_name(impl_->activeBackend);
        const std::string backendStr = bNameRaw ? bNameRaw : "unknown";

        if ((type == ma_device_type_capture && impl_->failCaptureForTest.load(std::memory_order_acquire)) ||
            (type == ma_device_type_playback && impl_->failPlaybackForTest.load(std::memory_order_acquire))) {
            outErrMsg = formatStepError(backendStr,
                                        std::string("ma_device_init(") + dirLabel + ", test-simulated)",
                                        static_cast<int>(MA_ACCESS_DENIED),
                                        "simulated device open failure for test");
            writeDiagLine("ERROR", "[open] " + outErrMsg);
            return false;
        }

        if (enumOk && devCount == 0 && !impl_->nullTestMode) {
            outErrMsg = formatStepError(backendStr,
                                        std::string("enumerate(") + dirLabel + ")",
                                        static_cast<int>(MA_NO_DEVICE),
                                        std::string("0 ") + dirLabel + " devices enumerated on backend " + backendStr);
            writeDiagLine("WARN", "[open] " + outErrMsg);
            return false;
        }

        auto tryConfig = [&](const ma_device_id* devId,
                             ma_bool8 noAutoConvertSrc,
                             ma_uint32 periodFrames,
                             const char* modeLabel) -> bool {
            ma_device_config cfg = ma_device_config_init(type);
            cfg.sampleRate = kSampleRateHz;
            cfg.periodSizeInFrames = periodFrames;
            cfg.wasapi.noAutoConvertSRC = noAutoConvertSrc;

            if (type == ma_device_type_capture) {
                cfg.capture.format = ma_format_f32;
                cfg.capture.channels = kChannels;
                cfg.capture.pDeviceID = devId;
                cfg.dataCallback = captureDataCallback;
                cfg.pUserData = &captureRing_;
            } else {
                cfg.playback.format = ma_format_f32;
                cfg.playback.channels = kChannels;
                cfg.playback.pDeviceID = devId;
                cfg.dataCallback = playbackDataCallback;
                cfg.pUserData = &impl_->playbackUserData;
            }

            {
                std::ostringstream oss;
                oss << "[open] Trying " << dirLabel << " on backend=" << backendStr
                    << " (mode=" << modeLabel
                    << ", custom=" << (devId ? "yes" : "no")
                    << ", sampleRate=" << kSampleRateHz
                    << ", periodSizeInFrames=" << periodFrames
                    << ", noAutoConvertSRC=" << static_cast<int>(noAutoConvertSrc) << ")";
                writeDiagLine("INFO", oss.str());
            }

            (void)takeLastStepMaLog();
            ma_result res = ma_device_init(&impl_->context, &cfg, &outDev);
            if (res != MA_SUCCESS) {
                outErrMsg = formatStepError(
                    backendStr,
                    std::string("ma_device_init(") + dirLabel + ", " + modeLabel + ")",
                    static_cast<int>(res),
                    takeLastStepMaLog());
                writeDiagLine("ERROR", "[open] " + outErrMsg);
                std::fprintf(stderr, "[MiniAudioDevice] %s\n", outErrMsg.c_str());
                return false;
            }
            outInitialized = true;

            (void)takeLastStepMaLog();
            res = ma_device_start(&outDev);
            if (res != MA_SUCCESS) {
                outErrMsg = formatStepError(
                    backendStr,
                    std::string("ma_device_start(") + dirLabel + ", " + modeLabel + ")",
                    static_cast<int>(res),
                    takeLastStepMaLog());
                writeDiagLine("ERROR", "[open] " + outErrMsg);
                std::fprintf(stderr, "[MiniAudioDevice] %s\n", outErrMsg.c_str());
                ma_device_uninit(&outDev);
                outInitialized = false;
                return false;
            }

            const ma_uint32 actualRate = (type == ma_device_type_capture)
                ? outDev.capture.internalSampleRate
                : outDev.playback.internalSampleRate;
            const ma_uint32 actualPeriod = (type == ma_device_type_capture)
                ? outDev.capture.internalPeriodSizeInFrames
                : outDev.playback.internalPeriodSizeInFrames;
            writeDiagLine("INFO", "[open] " + std::string(dirLabel) + " started on backend=" + backendStr +
                                  " (" + modeLabel + ", internalRate=" + std::to_string(actualRate) +
                                  ", internalPeriod=" + std::to_string(actualPeriod) + ")");

            outRunning.store(true, std::memory_order_release);
            outActiveId = requestedId;
            return true;
        };

        ma_device_id customId{};
        std::string resolveNote;
        const bool hasCustom = resolveEnumeratedDeviceId(
            requestedId, devices, devCount, enumOk, customId, resolveNote);
        if (!resolveNote.empty()) {
            writeDiagLine("WARN", std::string("[open] ") + dirLabel + ": " + resolveNote);
        }

        if (hasCustom) {
            // Standard mode first (noAutoConvertSRC = MA_FALSE, periodSizeInFrames = 0), then alternative mode
            if (tryConfig(&customId, MA_FALSE, 0, "standard") ||
                tryConfig(&customId, MA_TRUE, kFrameSamples, "alt-960-noAutoSRC")) {
                return true;
            }
            writeDiagLine("WARN", std::string("[open] Custom ") + dirLabel +
                                  " device failed; falling back to system default");
        }

        if (tryConfig(nullptr, MA_FALSE, 0, "standard") ||
            tryConfig(nullptr, MA_TRUE, kFrameSamples, "alt-960-noAutoSRC")) {
            return true;
        }
        return false;
    };

    auto openPendingOnCurrentBackend = [&](bool wantCap, bool wantPb,
                                           std::string& capErr, std::string& pbErr) {
        ma_device_info* pPlayback = nullptr;
        ma_uint32 playbackCount = 0;
        ma_device_info* pCapture = nullptr;
        ma_uint32 captureCount = 0;
        const bool enumOk = (ma_context_get_devices(
            &impl_->context, &pPlayback, &playbackCount, &pCapture, &captureCount) == MA_SUCCESS);
        if (enumOk) {
            impl_->lastCaptureCount.store(captureCount, std::memory_order_release);
            impl_->lastPlaybackCount.store(playbackCount, std::memory_order_release);
        }

        if (wantCap) {
            (void)tryOpenOneDirection(ma_device_type_capture, inputDeviceId,
                                      pCapture, captureCount, enumOk,
                                      impl_->captureDevice, impl_->captureInitialized,
                                      captureRunning_, impl_->activeInputDeviceId, capErr);
        }
        if (wantPb) {
            (void)tryOpenOneDirection(ma_device_type_playback, outputDeviceId,
                                      pPlayback, playbackCount, enumOk,
                                      impl_->playbackDevice, impl_->playbackInitialized,
                                      playbackRunning_, impl_->activeOutputDeviceId, pbErr);
        }
    };

    std::string capErr;
    std::string pbErr;
    openPendingOnCurrentBackend(needCap, needPb, capErr, pbErr);

    bool capNow = captureRunning_.load(std::memory_order_acquire);
    bool pbNow = playbackRunning_.load(std::memory_order_acquire);

#if defined(_WIN32)
    // If the current backend failed to open ANY requested device (or failed playback even when capture succeeded),
    // reinitialize on the next Windows backend (wasapi -> dsound -> winmm).
    const bool canTryPlaybackFallback = needPb && !pbNow && capNow &&
                                        (impl_->activeBackendIdx >= 0) &&
                                        (impl_->activeBackendIdx + 1 < kWinBackendCount) &&
                                        !impl_->failPlaybackForTest.load(std::memory_order_acquire);
    if (!impl_->nullTestMode && ((!capNow && !pbNow) || canTryPlaybackFallback)) {
        const int savedBackendIdx = impl_->activeBackendIdx;
        const bool hadCapBeforeFallback = capNow;
        const std::string savedCapErr = capErr;
        const std::string savedPbErr = pbErr;

        std::string allFallbackErrs;
        if (!capErr.empty()) allFallbackErrs += capErr;
        if (!pbErr.empty()) {
            if (!allFallbackErrs.empty()) allFallbackErrs += "; ";
            allFallbackErrs += pbErr;
        }

        bool switchedBackend = false;
        int nextIdx = impl_->activeBackendIdx + 1;
        while (nextIdx < kWinBackendCount) {
            writeDiagLine("WARN", "[open] Current backend could not open audio; trying next Windows backend");
            if (!initContextFromBackendIndexOnControl(nextIdx)) {
                std::string ctxErr;
                {
                    std::lock_guard<std::mutex> elock(errorMutex_);
                    ctxErr = lastError_;
                }
                if (!ctxErr.empty()) {
                    if (!allFallbackErrs.empty()) allFallbackErrs += "; ";
                    allFallbackErrs += ctxErr;
                }
                break;
            }
            nextIdx = impl_->activeBackendIdx + 1;
            std::string fbCapErr;
            std::string fbPbErr;
            {
                std::lock_guard<std::mutex> rlock(ringMutex_);
                captureRing_.clear();
                playbackRing_.clear();
            }
            openPendingOnCurrentBackend(true, true, fbCapErr, fbPbErr);
            capNow = captureRunning_.load(std::memory_order_acquire);
            pbNow = playbackRunning_.load(std::memory_order_acquire);

            const bool acceptable = hadCapBeforeFallback ? pbNow : (capNow || pbNow);
            if (acceptable) {
                capErr = capNow ? std::string{} : fbCapErr;
                pbErr = pbNow ? std::string{} : fbPbErr;
                switchedBackend = true;
                break;
            }
            if (!fbCapErr.empty()) {
                if (!allFallbackErrs.empty()) allFallbackErrs += "; ";
                allFallbackErrs += fbCapErr;
            }
            if (!fbPbErr.empty()) {
                if (!allFallbackErrs.empty()) allFallbackErrs += "; ";
                allFallbackErrs += fbPbErr;
            }
        }

        if (!switchedBackend) {
            if (hadCapBeforeFallback && savedBackendIdx >= 0) {
                writeDiagLine("WARN", "[open] Fallback backends did not open playback; restoring previous backend capture");
                if (initContextFromBackendIndexOnControl(savedBackendIdx)) {
                    std::string dummyCapErr;
                    std::string dummyPbErr;
                    openPendingOnCurrentBackend(true, false, dummyCapErr, dummyPbErr);
                    capNow = captureRunning_.load(std::memory_order_acquire);
                    pbNow = playbackRunning_.load(std::memory_order_acquire);
                    capErr = capNow ? std::string{} : (dummyCapErr.empty() ? savedCapErr : dummyCapErr);
                    pbErr = savedPbErr;
                } else {
                    uninitContextOnControl();
                    capNow = false;
                    pbNow = false;
                    capErr = allFallbackErrs;
                    pbErr.clear();
                }
            } else if (!capNow && !pbNow) {
                // Do not cache a broken context whose devices all failed to open
                uninitContextOnControl();
                capErr = allFallbackErrs;
                pbErr.clear();
            }
        }
    }
#endif

    {
        std::lock_guard<std::mutex> elock(errorMutex_);
        lastCaptureError_ = capNow ? std::string{} : capErr;
        lastPlaybackError_ = pbNow ? std::string{} : pbErr;

        std::string combined;
        if (!lastCaptureError_.empty()) {
            combined = lastCaptureError_;
        }
        if (!lastPlaybackError_.empty()) {
            if (!combined.empty()) combined += "; ";
            combined += lastPlaybackError_;
        }
        lastError_ = std::move(combined);
    }

    return capNow && pbNow;
}

bool MiniAudioDevice::openAndStart(const std::string& inputDeviceId, const std::string& outputDeviceId) {
    return runOnControlThread([this, &inputDeviceId, &outputDeviceId]() {
        return openAndStartOnControl(inputDeviceId, outputDeviceId);
    });
}

size_t MiniAudioDevice::readCapture960(float* dst960) {
    std::lock_guard<std::mutex> rlock(ringMutex_);
    return captureRing_.read(dst960, kFrameSamples);
}

size_t MiniAudioDevice::writePlayback960(const float* src960) {
    std::lock_guard<std::mutex> rlock(ringMutex_);
    return playbackRing_.write(src960, kFrameSamples);
}

void MiniAudioDevice::clearRings() {
    if (playbackRunning_.load(std::memory_order_acquire)) {
        playbackFlushRequested_.store(true, std::memory_order_release);
    } else {
        std::lock_guard<std::mutex> rlock(ringMutex_);
        playbackRing_.clear();
    }
}

void MiniAudioDevice::setVirtualDevicesForTest(bool captureRunning, bool playbackRunning) {
    stopDevices();
    {
        std::lock_guard<std::mutex> rlock(ringMutex_);
        captureRing_.clear();
        playbackRing_.clear();
    }
    playbackFlushRequested_.store(false, std::memory_order_release);
    captureRunning_.store(captureRunning, std::memory_order_release);
    playbackRunning_.store(playbackRunning, std::memory_order_release);
}

void MiniAudioDevice::setSimulatedOpenFailureForTest(bool failCapture, bool failPlayback) {
    impl_->failCaptureForTest.store(failCapture, std::memory_order_release);
    impl_->failPlaybackForTest.store(failPlayback, std::memory_order_release);
}

bool MiniAudioDevice::coInitMtaSucceededForTest() const {
    return coInitMtaOk_.load(std::memory_order_acquire);
}

size_t MiniAudioDevice::pushCaptureSamplesForTest(const float* src, size_t count) {
    std::lock_guard<std::mutex> rlock(ringMutex_);
    return captureRing_.write(src, count);
}

size_t MiniAudioDevice::availablePlaybackSamplesForTest() const {
    std::lock_guard<std::mutex> rlock(ringMutex_);
    return playbackRing_.availableRead();
}

size_t MiniAudioDevice::popPlaybackSamplesForTest(float* dst, size_t count) {
    std::lock_guard<std::mutex> rlock(ringMutex_);
    return playbackRing_.read(dst, count);
}

bool MiniAudioDevice::pollDeviceListChangedOnControl() {
    if (!impl_->contextReady) return false;

    ma_device_info* pPlayback = nullptr;
    ma_uint32 playbackCount = 0;
    ma_device_info* pCapture = nullptr;
    ma_uint32 captureCount = 0;
    if (ma_context_get_devices(&impl_->context, &pPlayback, &playbackCount, &pCapture, &captureCount) != MA_SUCCESS) {
        return false;
    }
    impl_->lastCaptureCount.store(captureCount, std::memory_order_release);
    impl_->lastPlaybackCount.store(playbackCount, std::memory_order_release);

    std::string sig = computeDeviceSignature(pPlayback, playbackCount, pCapture, captureCount);
    if (sig != lastDeviceSignature_) {
        lastDeviceSignature_ = std::move(sig);
        return true;
    }
    return false;
}

bool MiniAudioDevice::pollDeviceListChanged() {
    return runOnControlThread([this]() { return pollDeviceListChangedOnControl(); });
}

} // namespace kvp::audio
