#pragma once

#include <span>

struct DenoiseState;

namespace kvp::audio {

constexpr int kRnnoiseSubframeSamples = 480; // 10 ms at 48 kHz

class RnnoiseProcessor {
public:
    RnnoiseProcessor();
    ~RnnoiseProcessor();

    RnnoiseProcessor(const RnnoiseProcessor&) = delete;
    RnnoiseProcessor& operator=(const RnnoiseProcessor&) = delete;

    bool init();

    // Processes 960 float32 samples in [-1.0, 1.0] in-place using two 480-sample passes.
    // strength in [0.0, 1.0] mixes denoised output with dry input.
    void processFrame960(std::span<float> pcm960, float strength);

private:
    DenoiseState* state_ = nullptr;
};

} // namespace kvp::audio
