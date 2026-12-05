#include "audio/Mixer.h"
#include "audio/OpusCodec.h"

#include <algorithm>
#include <array>
#include <cmath>

namespace kvp::audio {

namespace {

constexpr double kAttackTauSec = 0.005;  // ~20 ms to settle within <2% of 0.10
constexpr double kReleaseTauSec = 0.080; // ~250 ms smooth return to 1.0 after hold window

bool hasActivePrioritySpeaker(std::span<const MixerInputTrack> tracks) {
    for (const auto& track : tracks) {
        if (!track.localMuted &&
            track.localVolumePercent > 0 &&
            track.pcm960.size() == static_cast<size_t>(kFrameSamples) &&
            track.isPrioritySpeaker &&
            track.isVoiceActive) {
            return true;
        }
    }
    return false;
}

} // namespace

void Mixer::reset() {
    nonPriorityGain_ = 1.0;
    holdSamplesRemaining_ = 0;
}

void Mixer::stepDuckCurve(bool prioritySpeakingNow, std::span<float> outCurve960) {
    const double attackCoeff = 1.0 - std::exp(-1.0 / (kAttackTauSec * static_cast<double>(kSampleRateHz)));
    const double releaseCoeff = 1.0 - std::exp(-1.0 / (kReleaseTauSec * static_cast<double>(kSampleRateHz)));

    for (size_t i = 0; i < static_cast<size_t>(kFrameSamples); ++i) {
        bool duckActive = prioritySpeakingNow;
        if (prioritySpeakingNow) {
            holdSamplesRemaining_ = kDuckHoldSamples;
        } else if (holdSamplesRemaining_ > 0) {
            --holdSamplesRemaining_;
            duckActive = true;
        }

        const double target = duckActive ? static_cast<double>(kDuckTargetGain) : 1.0;
        const double coeff = (target < nonPriorityGain_) ? attackCoeff : releaseCoeff;
        nonPriorityGain_ += coeff * (target - nonPriorityGain_);
        if (std::abs(target - nonPriorityGain_) < 1e-6) {
            nonPriorityGain_ = target;
        }
        if (!outCurve960.empty()) {
            outCurve960[i] = static_cast<float>(nonPriorityGain_);
        }
    }
}

void Mixer::advanceSilentTick() {
    stepDuckCurve(false, {});
}

void Mixer::mixFrame(std::span<const MixerInputTrack> tracks,
                     uint16_t masterVolumePercent,
                     std::span<float> outPcm960) {
    if (outPcm960.size() != static_cast<size_t>(kFrameSamples)) {
        return;
    }
    std::fill(outPcm960.begin(), outPcm960.end(), 0.0f);

    const bool prioritySpeakingNow = hasActivePrioritySpeaker(tracks);
    std::array<float, kFrameSamples> duckCurve{};
    stepDuckCurve(prioritySpeakingNow, duckCurve);

    for (const auto& track : tracks) {
        if (track.localMuted || track.localVolumePercent == 0 ||
            track.pcm960.size() != static_cast<size_t>(kFrameSamples)) {
            continue;
        }
        const float userGain = static_cast<float>(std::clamp<uint16_t>(track.localVolumePercent, 0, 200)) / 100.0f;
        if (track.isPrioritySpeaker) {
            for (size_t i = 0; i < static_cast<size_t>(kFrameSamples); ++i) {
                outPcm960[i] += track.pcm960[i] * userGain;
            }
        } else {
            for (size_t i = 0; i < static_cast<size_t>(kFrameSamples); ++i) {
                outPcm960[i] += track.pcm960[i] * userGain * duckCurve[i];
            }
        }
    }

    const float masterGain = static_cast<float>(std::clamp<uint16_t>(masterVolumePercent, 0, 200)) / 100.0f;
    for (float& s : outPcm960) {
        s = std::tanh(s * masterGain);
    }
}

void Mixer::mix(std::span<const MixerInputTrack> tracks,
                uint16_t masterVolumePercent,
                std::span<float> outPcm960) {
    if (outPcm960.size() != static_cast<size_t>(kFrameSamples)) {
        return;
    }
    std::fill(outPcm960.begin(), outPcm960.end(), 0.0f);

    const bool priorityActive = hasActivePrioritySpeaker(tracks);

    for (const auto& track : tracks) {
        if (track.localMuted || track.localVolumePercent == 0 ||
            track.pcm960.size() != static_cast<size_t>(kFrameSamples)) {
            continue;
        }
        const float userGain = static_cast<float>(std::clamp<uint16_t>(track.localVolumePercent, 0, 200)) / 100.0f;
        const float duckGain = (!track.isPrioritySpeaker && priorityActive) ? kDuckTargetGain : 1.0f;
        const float gain = userGain * duckGain;
        for (size_t i = 0; i < static_cast<size_t>(kFrameSamples); ++i) {
            outPcm960[i] += track.pcm960[i] * gain;
        }
    }

    const float masterGain = static_cast<float>(std::clamp<uint16_t>(masterVolumePercent, 0, 200)) / 100.0f;
    for (float& s : outPcm960) {
        s = std::tanh(s * masterGain);
    }
}

} // namespace kvp::audio
