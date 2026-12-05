#pragma once

#include "audio/OpusCodec.h"
#include "audio/RnnoiseProcessor.h"
#include "core/VoiceCoreEngine.h"

#include <cstdint>
#include <span>

namespace kvp::audio {

struct CaptureFrameResult {
    float rmsDb = -96.0f;
    bool vadTriggered = false;
    bool shouldTransmit = false;
    bool isDtxEndFrame = false; // True on the frame immediately ending a transmission
};

class AudioCaptureDsp {
public:
    bool init();

    // Processes 960 float32 samples in-place (Gain -> RNNoise -> AGC -> RMS/VAD/PTT).
    // Note: Radio effect is NEVER applied here (always encoded clean!).
    CaptureFrameResult processFrame(std::span<float> pcm960,
                                    const AudioSettings& settings,
                                    bool pttKeyPressed,
                                    bool selfMuted);

    void reset();

private:
    RnnoiseProcessor rnnoise_;
    bool rnnoiseReady_ = false;
    float agcGain_ = 1.0f;
    uint32_t vadHoldRemainingMs_ = 0;
    uint32_t pttReleaseRemainingMs_ = 0;
    bool prevTransmitting_ = false;
};

} // namespace kvp::audio
