#pragma once

#include <cstdint>
#include <span>

namespace kvp::audio {

struct MixerInputTrack {
    std::span<const float> pcm960;
    uint16_t localVolumePercent = 100; // 0..200%
    bool localMuted = false;
    bool isPrioritySpeaker = false;
    bool isVoiceActive = true;
};

class Mixer {
public:
    static constexpr float kDuckTargetGain = 0.10f; // -20 dB
    static constexpr int kDuckHoldMs = 250;
    static constexpr int kDuckHoldSamples = 12000;  // 250 ms @ 48 kHz

    Mixer() = default;

    void reset();

    // Stateful 20 ms mixing tick with smooth Priority Speaker ducking.
    // Zero heap allocations on the hot path.
    void mixFrame(std::span<const MixerInputTrack> tracks,
                  uint16_t masterVolumePercent,
                  std::span<float> outPcm960);

    // Advances the hold/release ducking envelope by one 20 ms tick (960 samples)
    // when there are no active audio tracks.
    void advanceSilentTick();

    float currentDuckGain() const { return static_cast<float>(nonPriorityGain_); }
    int holdSamplesRemaining() const { return holdSamplesRemaining_; }

    // Stateless helper preserved for callers/tests without ducking history.
    static void mix(std::span<const MixerInputTrack> tracks,
                    uint16_t masterVolumePercent,
                    std::span<float> outPcm960);

private:
    void stepDuckCurve(bool prioritySpeakingNow, std::span<float> outCurve960);

    double nonPriorityGain_ = 1.0;
    int holdSamplesRemaining_ = 0;
};

} // namespace kvp::audio
