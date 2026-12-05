#include "audio/AudioCaptureDsp.h"

#include <algorithm>
#include <cmath>

namespace kvp::audio {

namespace {

constexpr uint32_t kFrameMs = 20;

float dbToLinear(float db) {
    return std::pow(10.0f, db / 20.0f);
}

float computeRmsDb(std::span<const float> pcm) {
    double sumSq = 0.0;
    for (float s : pcm) {
        sumSq += static_cast<double>(s) * static_cast<double>(s);
    }
    const double rms = std::sqrt(sumSq / static_cast<double>(pcm.size()));
    if (rms <= 1e-6) {
        return -96.0f;
    }
    const float db = static_cast<float>(20.0 * std::log10(rms));
    return std::clamp(db, -96.0f, 0.0f);
}

} // namespace

bool AudioCaptureDsp::init() {
    rnnoiseReady_ = rnnoise_.init();
    reset();
    return true;
}

void AudioCaptureDsp::reset() {
    agcGain_ = 1.0f;
    vadHoldRemainingMs_ = 0;
    pttReleaseRemainingMs_ = 0;
    prevTransmitting_ = false;
}

CaptureFrameResult AudioCaptureDsp::processFrame(std::span<float> pcm960,
                                                 const AudioSettings& settings,
                                                 bool pttKeyPressed,
                                                 bool selfMuted) {
    CaptureFrameResult res;
    if (pcm960.size() != static_cast<size_t>(kFrameSamples)) {
        return res;
    }

    // 1. Input Gain (-12..+24 dB)
    const float inputGain = dbToLinear(std::clamp(settings.inputGainDb, -12.0f, 24.0f));
    for (float& s : pcm960) {
        s = std::clamp(s * inputGain, -1.0f, 1.0f);
    }

    // 2. RNNoise (two 480-sample passes; guaranteed bypassed when rnnoiseEnabled == false)
    if (settings.rnnoiseEnabled && rnnoiseReady_) {
        rnnoise_.processFrame960(pcm960, settings.rnnoiseStrength);
    }

    // 3. AGC (Auto Gain Control, targeting ~-18 dBFS, gated above -55 dBFS)
    const float preAgcDb = computeRmsDb(pcm960);
    if (settings.agcEnabled && preAgcDb > -55.0f) {
        constexpr float kTargetLinear = 0.1259f; // -18 dBFS
        const float currentRms = dbToLinear(preAgcDb);
        const float desiredGain = std::clamp(kTargetLinear / std::max(currentRms, 1e-4f), 0.25f, 6.0f);
        const float coeff = (desiredGain < agcGain_) ? 0.25f : 0.03f; // fast attack, slow release
        agcGain_ += coeff * (desiredGain - agcGain_);
        for (float& s : pcm960) {
            s = std::tanh(s * agcGain_);
        }
    } else if (!settings.agcEnabled) {
        agcGain_ = 1.0f;
    }

    // 4. Compute level meter & VAD / PTT state
    res.rmsDb = computeRmsDb(pcm960);
    const uint32_t clampedVadHold = std::clamp<uint32_t>(settings.vadHoldMs, 100, 600);
    const bool aboveThreshold = (res.rmsDb >= settings.vadThresholdDb);
    if (aboveThreshold) {
        vadHoldRemainingMs_ = clampedVadHold;
    } else {
        vadHoldRemainingMs_ = std::min(vadHoldRemainingMs_, clampedVadHold);
        if (vadHoldRemainingMs_ >= kFrameMs) {
            vadHoldRemainingMs_ -= kFrameMs;
        } else {
            vadHoldRemainingMs_ = 0;
        }
    }
    res.vadTriggered = aboveThreshold || (vadHoldRemainingMs_ > 0);

    const uint32_t clampedPttRelease = std::clamp<uint32_t>(settings.pttReleaseDelayMs, 0, 500);
    if (pttKeyPressed) {
        pttReleaseRemainingMs_ = clampedPttRelease;
    } else {
        pttReleaseRemainingMs_ = std::min(pttReleaseRemainingMs_, clampedPttRelease);
        if (pttReleaseRemainingMs_ >= kFrameMs) {
            pttReleaseRemainingMs_ -= kFrameMs;
        } else {
            pttReleaseRemainingMs_ = 0;
        }
    }
    const bool pttActive = pttKeyPressed || (pttReleaseRemainingMs_ > 0);

    bool active = false;
    if (!selfMuted) {
        if (settings.activationMode == ActivationMode::VoiceActivity) {
            active = res.vadTriggered;
        } else {
            active = pttActive;
        }
    }

    if (active) {
        res.shouldTransmit = true;
        res.isDtxEndFrame = false;
    } else if (prevTransmitting_) {
        // Emit one DTX=1 frame on voice tail so receivers trigger Roger Beep.
        // Keep pcm960 intact (post-DSP live mic) so local loopback stays uninterrupted.
        res.shouldTransmit = true;
        res.isDtxEndFrame = true;
    } else {
        res.shouldTransmit = false;
        res.isDtxEndFrame = false;
    }

    prevTransmitting_ = active;
    return res;
}

} // namespace kvp::audio
