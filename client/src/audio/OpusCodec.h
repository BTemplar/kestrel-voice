#pragma once

#include <cstdint>
#include <span>
#include <vector>

struct OpusEncoder;
struct OpusDecoder;

namespace kvp::audio {

constexpr int kSampleRateHz = 48000;
constexpr int kChannels = 1;
constexpr int kFrameSamples = 960; // 20 ms at 48 kHz

class OpusEncoderWrapper {
public:
    OpusEncoderWrapper();
    ~OpusEncoderWrapper();

    OpusEncoderWrapper(const OpusEncoderWrapper&) = delete;
    OpusEncoderWrapper& operator=(const OpusEncoderWrapper&) = delete;

    bool init(uint32_t bitrateBps = 32000, bool dtxEnabled = true);
    void setBitrate(uint32_t bitrateBps);
    void setInBandFec(bool enabled, int expectedPacketLossPercent);
    void setDtx(bool enabled);

    // Encodes exactly kFrameSamples (960) float32 mono samples. Returns encoded bytes (empty on failure).
    std::vector<uint8_t> encode(std::span<const float> pcm960);

private:
    OpusEncoder* enc_ = nullptr;
};

class OpusDecoderWrapper {
public:
    OpusDecoderWrapper();
    ~OpusDecoderWrapper();

    OpusDecoderWrapper(const OpusDecoderWrapper&) = delete;
    OpusDecoderWrapper& operator=(const OpusDecoderWrapper&) = delete;

    bool init();

    // Decodes an Opus packet into outPcm960 (size kFrameSamples).
    // If packet is empty -> runs PLC (Packet Loss Concealment).
    // If decodeFec is true -> recovers previous lost frame from this packet's In-Band FEC data.
    bool decode(std::span<const uint8_t> packet, std::span<float> outPcm960, bool decodeFec = false);

private:
    OpusDecoder* dec_ = nullptr;
};

} // namespace kvp::audio
