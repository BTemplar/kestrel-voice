#pragma once

#include "core/VoiceCoreEngine.h"

#include <cstdint>
#include <optional>
#include <span>

namespace kvp::audio {

class RadioDspEffect {
public:
    RadioDspEffect();

    void reset();

    static RadioPreset resolveEffectivePreset(RadioPreset senderPreset,
                                              RadioReceiveMode receiveMode,
                                              RadioPreset forcedPreset,
                                              const std::optional<RadioPreset>& localOverride);

    // Applies receiver-side radio effect in-place on 960 samples (48 kHz mono float32).
    // Returns true if the output frame has active audio (voice or Roger Beep / squelch tail).
    bool processFrame(std::span<float> pcm960,
                      RadioPreset preset,
                      bool isVoiceActive,
                      bool dtxEnd,
                      float noiseIntensity,
                      float packetLossPercent,
                      bool rogerBeepEnabled);

    bool isTailActive() const {
        return squelchOpenSamplesLeft_ > 0 || rogerBeepSampleIndex_ < rogerBeepTotalSamples_;
    }

private:
    struct Biquad {
        float b0 = 1.0f, b1 = 0.0f, b2 = 0.0f;
        float a1 = 0.0f, a2 = 0.0f;
        float z1 = 0.0f, z2 = 0.0f;

        void reset() { z1 = 0.0f; z2 = 0.0f; }
        float process(float x);
        static Biquad makeHighPass(float sampleRate, float freqHz, float q = 0.70710678f);
        static Biquad makeLowPass(float sampleRate, float freqHz, float q = 0.70710678f);
        static Biquad makePeaking(float sampleRate, float freqHz, float q, float gainDb);
    };

    void configureFilters(RadioPreset preset);
    float nextNoiseSample();

    RadioPreset configuredPreset_ = RadioPreset::Clean;
    Biquad hpf_;
    Biquad lpf_;
    Biquad midPeak_;
    bool useMidPeak_ = false;

    float compEnv_ = 0.0f;
    bool prevVoiceActive_ = false;
    int squelchOpenSamplesLeft_ = 0;

    int rogerBeepSampleIndex_ = 0;
    int rogerBeepTotalSamples_ = 0;
    float rogerBeepPhase_ = 0.0f;
    float intercomHumPhase_ = 0.0f;

    uint32_t rngState_ = 0x13579BDFu;
};

} // namespace kvp::audio
