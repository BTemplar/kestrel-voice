#include "audio/RadioDspEffect.h"
#include "audio/OpusCodec.h"

#include <algorithm>
#include <cmath>

namespace kvp::audio {

namespace {
constexpr float kPi = 3.14159265358979323846f;
} // namespace

float RadioDspEffect::Biquad::process(float x) {
    const float y = b0 * x + z1;
    z1 = b1 * x - a1 * y + z2;
    z2 = b2 * x - a2 * y;
    // Prevent denormals
    if (std::abs(z1) < 1e-18f) z1 = 0.0f;
    if (std::abs(z2) < 1e-18f) z2 = 0.0f;
    return y;
}

RadioDspEffect::Biquad RadioDspEffect::Biquad::makeHighPass(float sampleRate, float freqHz, float q) {
    Biquad bq;
    const float w0 = 2.0f * kPi * freqHz / sampleRate;
    const float cosW0 = std::cos(w0);
    const float sinW0 = std::sin(w0);
    const float alpha = sinW0 / (2.0f * q);
    const float a0 = 1.0f + alpha;

    bq.b0 = ((1.0f + cosW0) * 0.5f) / a0;
    bq.b1 = (-(1.0f + cosW0)) / a0;
    bq.b2 = ((1.0f + cosW0) * 0.5f) / a0;
    bq.a1 = (-2.0f * cosW0) / a0;
    bq.a2 = (1.0f - alpha) / a0;
    return bq;
}

RadioDspEffect::Biquad RadioDspEffect::Biquad::makeLowPass(float sampleRate, float freqHz, float q) {
    Biquad bq;
    const float w0 = 2.0f * kPi * freqHz / sampleRate;
    const float cosW0 = std::cos(w0);
    const float sinW0 = std::sin(w0);
    const float alpha = sinW0 / (2.0f * q);
    const float a0 = 1.0f + alpha;

    bq.b0 = ((1.0f - cosW0) * 0.5f) / a0;
    bq.b1 = (1.0f - cosW0) / a0;
    bq.b2 = ((1.0f - cosW0) * 0.5f) / a0;
    bq.a1 = (-2.0f * cosW0) / a0;
    bq.a2 = (1.0f - alpha) / a0;
    return bq;
}

RadioDspEffect::Biquad RadioDspEffect::Biquad::makePeaking(float sampleRate, float freqHz, float q, float gainDb) {
    Biquad bq;
    const float A = std::pow(10.0f, gainDb / 40.0f);
    const float w0 = 2.0f * kPi * freqHz / sampleRate;
    const float cosW0 = std::cos(w0);
    const float sinW0 = std::sin(w0);
    const float alpha = sinW0 / (2.0f * q);
    const float a0 = 1.0f + alpha / A;

    bq.b0 = (1.0f + alpha * A) / a0;
    bq.b1 = (-2.0f * cosW0) / a0;
    bq.b2 = (1.0f - alpha * A) / a0;
    bq.a1 = (-2.0f * cosW0) / a0;
    bq.a2 = (1.0f - alpha / A) / a0;
    return bq;
}

RadioDspEffect::RadioDspEffect() {
    reset();
}

void RadioDspEffect::reset() {
    configuredPreset_ = RadioPreset::Clean;
    hpf_.reset();
    lpf_.reset();
    midPeak_.reset();
    compEnv_ = 0.0f;
    prevVoiceActive_ = false;
    squelchOpenSamplesLeft_ = 0;
    rogerBeepSampleIndex_ = 0;
    rogerBeepTotalSamples_ = 0;
    rogerBeepPhase_ = 0.0f;
    intercomHumPhase_ = 0.0f;
}

RadioPreset RadioDspEffect::resolveEffectivePreset(RadioPreset senderPreset,
                                                   RadioReceiveMode receiveMode,
                                                   RadioPreset forcedPreset,
                                                   const std::optional<RadioPreset>& localOverride) {
    if (localOverride.has_value()) {
        return *localOverride;
    }
    switch (receiveMode) {
        case RadioReceiveMode::FollowSender:
            return senderPreset;
        case RadioReceiveMode::ForceAlwaysOn:
            return forcedPreset;
        case RadioReceiveMode::ForceAlwaysOff:
            return RadioPreset::Clean;
    }
    return senderPreset;
}

void RadioDspEffect::configureFilters(RadioPreset preset) {
    if (configuredPreset_ == preset) return;
    configuredPreset_ = preset;
    const float sr = static_cast<float>(kSampleRateHz);
    switch (preset) {
        case RadioPreset::Clean:
            useMidPeak_ = false;
            break;
        case RadioPreset::TacticalVHF:
            hpf_ = Biquad::makeHighPass(sr, 350.0f);
            lpf_ = Biquad::makeLowPass(sr, 3200.0f);
            midPeak_ = Biquad::makePeaking(sr, 1450.0f, 1.1f, 3.5f);
            useMidPeak_ = true;
            break;
        case RadioPreset::CivilianCB:
            hpf_ = Biquad::makeHighPass(sr, 250.0f);
            lpf_ = Biquad::makeLowPass(sr, 3800.0f);
            useMidPeak_ = false;
            break;
        case RadioPreset::Intercom:
            hpf_ = Biquad::makeHighPass(sr, 300.0f);
            lpf_ = Biquad::makeLowPass(sr, 3500.0f);
            midPeak_ = Biquad::makePeaking(sr, 1100.0f, 0.9f, 2.0f);
            useMidPeak_ = true;
            break;
    }
    hpf_.reset();
    lpf_.reset();
    midPeak_.reset();
}

float RadioDspEffect::nextNoiseSample() {
    // xorshift32 -> [-1.0, 1.0]
    uint32_t x = rngState_;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rngState_ = x;
    return (static_cast<float>(x & 0xFFFFu) / 32768.0f) - 1.0f;
}

bool RadioDspEffect::processFrame(std::span<float> pcm960,
                                  RadioPreset preset,
                                  bool isVoiceActive,
                                  bool dtxEnd,
                                  float noiseIntensity,
                                  float packetLossPercent,
                                  bool rogerBeepEnabled) {
    if (pcm960.size() != static_cast<size_t>(kFrameSamples)) {
        return false;
    }

    // Bypass cleanly for Clean preset
    if (preset == RadioPreset::Clean) {
        prevVoiceActive_ = isVoiceActive;
        squelchOpenSamplesLeft_ = 0;
        rogerBeepSampleIndex_ = 0;
        rogerBeepTotalSamples_ = 0;
        if (!isVoiceActive) {
            std::fill(pcm960.begin(), pcm960.end(), 0.0f);
            return false;
        }
        return true;
    }

    configureFilters(preset);

    // Trigger squelch click on transmission start
    if (isVoiceActive && !prevVoiceActive_) {
        squelchOpenSamplesLeft_ = 720; // 15 ms initial squelch burst
    }

    // Trigger Roger Beep on DTX=1 end-of-utterance
    if (dtxEnd && rogerBeepEnabled) {
        rogerBeepSampleIndex_ = 0;
        rogerBeepTotalSamples_ = 2880; // 60 ms dual-tone chirp
        rogerBeepPhase_ = 0.0f;
    }

    prevVoiceActive_ = isVoiceActive;

    const bool hasTail = isTailActive();
    if (!isVoiceActive && !hasTail) {
        std::fill(pcm960.begin(), pcm960.end(), 0.0f);
        return false;
    }

    // Preset-specific dynamics & saturation parameters
    float compThreshold = 0.14f;
    float compRatio = 6.0f;
    float drive = 2.4f;
    float makeup = 1.35f;
    float noiseScale = 1.0f;

    if (preset == RadioPreset::CivilianCB) {
        compThreshold = 0.18f;
        compRatio = 3.2f;
        drive = 1.6f;
        makeup = 1.15f;
        noiseScale = 0.85f;
    } else if (preset == RadioPreset::Intercom) {
        compThreshold = 0.10f;
        compRatio = 8.0f;
        drive = 1.9f;
        makeup = 1.45f;
        noiseScale = 0.45f;
    }

    const float clampedNoise = std::clamp(noiseIntensity, 0.0f, 1.0f);
    const float lossFactor = 1.0f + std::clamp(packetLossPercent, 0.0f, 100.0f) * 0.06f;
    const float squelchNoiseAmp = clampedNoise * 0.040f * noiseScale * lossFactor;
    const float tanhNorm = 1.0f / std::tanh(drive);

    for (size_t i = 0; i < pcm960.size(); ++i) {
        float x = isVoiceActive ? pcm960[i] : 0.0f;

        if (isVoiceActive) {
            // 1. Dynamic squelch background hiss mixed pre-bandpass
            x += nextNoiseSample() * squelchNoiseAmp;

            // 2. Subtle intercom low hum texture
            if (preset == RadioPreset::Intercom) {
                intercomHumPhase_ += 2.0f * kPi * 380.0f / static_cast<float>(kSampleRateHz);
                if (intercomHumPhase_ > 2.0f * kPi) intercomHumPhase_ -= 2.0f * kPi;
                x += 0.008f * std::sin(intercomHumPhase_);
            }
        }

        // 3. Initial squelch-open transient burst
        if (squelchOpenSamplesLeft_ > 0) {
            const float env = static_cast<float>(squelchOpenSamplesLeft_) / 720.0f;
            x += nextNoiseSample() * 0.18f * env;
            --squelchOpenSamplesLeft_;
        }

        // 4. Bandpass IIR Biquad
        x = hpf_.process(x);
        x = lpf_.process(x);
        if (useMidPeak_) {
            x = midPeak_.process(x);
        }

        // 5. Compressor + tanh saturator
        const float absX = std::abs(x);
        const float coeff = (absX > compEnv_) ? 0.04f : 0.0015f;
        compEnv_ += coeff * (absX - compEnv_);

        float gain = 1.0f;
        if (compEnv_ > compThreshold) {
            const float over = compEnv_ / compThreshold;
            const float target = std::pow(over, (1.0f / compRatio) - 1.0f);
            gain = target;
        }
        x = std::tanh(drive * x * gain * makeup) * tanhNorm;

        // 6. Roger Beep (dual-tone 1320 Hz -> 988 Hz over 60 ms)
        if (rogerBeepSampleIndex_ < rogerBeepTotalSamples_) {
            const float freq = (rogerBeepSampleIndex_ < 1200) ? 1320.0f : 988.0f;
            rogerBeepPhase_ += 2.0f * kPi * freq / static_cast<float>(kSampleRateHz);
            if (rogerBeepPhase_ > 2.0f * kPi) rogerBeepPhase_ -= 2.0f * kPi;

            float env = 1.0f;
            if (rogerBeepSampleIndex_ < 144) {
                env = static_cast<float>(rogerBeepSampleIndex_) / 144.0f;
            } else if (rogerBeepSampleIndex_ > rogerBeepTotalSamples_ - 240) {
                env = static_cast<float>(rogerBeepTotalSamples_ - rogerBeepSampleIndex_) / 240.0f;
            }
            x += 0.20f * env * std::sin(rogerBeepPhase_);
            ++rogerBeepSampleIndex_;
        }

        pcm960[i] = std::clamp(x, -1.0f, 1.0f);
    }

    return true;
}

} // namespace kvp::audio
