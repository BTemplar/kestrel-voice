#pragma once

#include "audio/OpusCodec.h"
#include "audio/RingBuffer.h"
#include "core/VoiceCoreEngine.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace kvp::audio {

// Ring buffer capacity: 16384 floats (~341 ms at 48 kHz mono), power of 2
using AudioSampleRing = RingBuffer<float, 16384>;

class MiniAudioDevice {
public:
    MiniAudioDevice();
    ~MiniAudioDevice();

    MiniAudioDevice(const MiniAudioDevice&) = delete;
    MiniAudioDevice& operator=(const MiniAudioDevice&) = delete;

    // Configures directory where audio_diag.log is written (UTF-8 path)
    void setDiagnosticsDir(const std::string& configDirPath);
    std::string diagnosticsLogPath() const;

    bool initContext();
    bool refreshContext();
    bool initNullContextForTest();
    void shutdown();

    bool isContextReady() const;
    std::string activeBackendName() const;

    std::vector<AudioDeviceInfo> listInputDevices() const;
    std::vector<AudioDeviceInfo> listOutputDevices() const;

    bool openAndStart(const std::string& inputDeviceId, const std::string& outputDeviceId);
    void stopDevices();

    bool isCaptureRunning() const { return captureRunning_.load(std::memory_order_acquire); }
    bool isPlaybackRunning() const { return playbackRunning_.load(std::memory_order_acquire); }

    std::string lastError() const;
    std::string lastCaptureError() const;
    std::string lastPlaybackError() const;
    uint32_t lastEnumeratedCaptureCount() const;
    uint32_t lastEnumeratedPlaybackCount() const;

    // Non-RT thread accessors to SPSC ring buffers
    size_t availableCaptureSamples() const { return captureRing_.availableRead(); }
    size_t readCapture960(float* dst960);

    size_t availablePlaybackWrite() const { return playbackRing_.availableWrite(); }
    size_t writePlayback960(const float* src960);
    void clearRings();

    // Test-only helpers (headless virtual audio loop without hardware dependencies)
    void setVirtualDevicesForTest(bool captureRunning, bool playbackRunning);
    void setSimulatedOpenFailureForTest(bool failCapture, bool failPlayback);
    bool coInitMtaSucceededForTest() const;
    size_t pushCaptureSamplesForTest(const float* src, size_t count);
    size_t availablePlaybackSamplesForTest() const;
    size_t popPlaybackSamplesForTest(float* dst, size_t count);

    // Checks if OS device list changed compared to last check (for hotplug notification)
    bool pollDeviceListChanged();

private:
    struct Impl;
    Impl* impl_ = nullptr;

    void controlThreadLoop();
    template <typename Fn>
    auto runOnControlThread(Fn&& fn) const -> decltype(fn());

    bool initContextFromBackendIndexOnControl(int startBackendIdx);
    bool initNullContextOnControl();
    void uninitContextOnControl();
    bool openAndStartOnControl(const std::string& inputDeviceId, const std::string& outputDeviceId);
    void stopDevicesOnControl(bool stopCapture, bool stopPlayback);
    std::vector<AudioDeviceInfo> listDevicesOnControl(bool capture) const;
    bool pollDeviceListChangedOnControl();

    static void onMaLogCallback(void* pUserData, uint32_t level, const char* pMessage);
    void writeDiagLine(const char* level, const std::string& message) const;
    std::string takeLastStepMaLog() const;
    std::string formatStepError(const std::string& backend,
                                const std::string& step,
                                int maResultCode,
                                const std::string& extraMaLog) const;

    mutable std::mutex controlMutex_;
    mutable std::condition_variable controlCv_;
    mutable std::deque<std::function<void()>> controlQueue_;
    bool controlStop_ = false;
    bool controlStarted_ = false;
    std::thread::id controlThreadId_{};
    std::thread controlThread_;

    mutable std::mutex ringMutex_;
    mutable std::mutex errorMutex_;
    std::string lastError_;
    std::string lastCaptureError_;
    std::string lastPlaybackError_;

    AudioSampleRing captureRing_;
    AudioSampleRing playbackRing_;
    std::atomic<bool> captureRunning_{false};
    std::atomic<bool> playbackRunning_{false};
    std::atomic<bool> playbackFlushRequested_{false};
    std::atomic<bool> coInitMtaOk_{false};
    std::string lastDeviceSignature_;
};

} // namespace kvp::audio
