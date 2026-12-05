#include "audio/RnnoiseProcessor.h"

#if __has_include(<rnnoise.h>)
#include <rnnoise.h>
#elif __has_include(<rnnoise/rnnoise.h>)
#include <rnnoise/rnnoise.h>
#endif

#include <algorithm>
#include <array>

namespace kvp::audio {

RnnoiseProcessor::RnnoiseProcessor() = default;

RnnoiseProcessor::~RnnoiseProcessor() {
    if (state_) {
        rnnoise_destroy(state_);
        state_ = nullptr;
    }
}

bool RnnoiseProcessor::init() {
    if (state_) {
        rnnoise_destroy(state_);
        state_ = nullptr;
    }
    state_ = rnnoise_create(nullptr);
    return state_ != nullptr;
}

void RnnoiseProcessor::processFrame960(std::span<float> pcm960, float strength) {
    if (!state_ || pcm960.size() != 960) {
        return;
    }
    const float wet = std::clamp(strength, 0.0f, 1.0f);
    if (wet <= 0.0f) {
        return;
    }

    std::array<float, kRnnoiseSubframeSamples> inBuf{};
    std::array<float, kRnnoiseSubframeSamples> outBuf{};

    for (int pass = 0; pass < 2; ++pass) {
        const size_t offset = static_cast<size_t>(pass) * kRnnoiseSubframeSamples;
        for (size_t i = 0; i < kRnnoiseSubframeSamples; ++i) {
            inBuf[i] = pcm960[offset + i] * 32768.0f;
        }
        rnnoise_process_frame(state_, outBuf.data(), inBuf.data());
        for (size_t i = 0; i < kRnnoiseSubframeSamples; ++i) {
            const float denoised = outBuf[i] / 32768.0f;
            const float dry = pcm960[offset + i];
            pcm960[offset + i] = std::clamp(dry * (1.0f - wet) + denoised * wet, -1.0f, 1.0f);
        }
    }
}

} // namespace kvp::audio
