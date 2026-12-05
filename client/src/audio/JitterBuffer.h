#pragma once

#include "audio/OpusCodec.h"
#include "core/VoiceCoreEngine.h"

#include <cstdint>
#include <deque>
#include <map>
#include <span>
#include <vector>

namespace kvp::audio {

struct JitterPopResult {
    bool hasAudio = false;      // True if speaker is actively outputting (real, FEC, or PLC)
    bool dtxEnd = false;        // True if this frame had Flags.DTX == 1
    RadioPreset radioPreset = RadioPreset::Clean;
};

class JitterBuffer {
public:
    explicit JitterBuffer(uint16_t targetDelayMs = 40);

    void setTargetDelayMs(uint16_t targetDelayMs);
    void reset();

    void pushPacket(uint32_t voiceSeq,
                    RadioPreset preset,
                    bool dtx,
                    std::span<const uint8_t> currentOpus,
                    std::span<const uint8_t> prevOpus = {});

    JitterPopResult popFrame(std::span<float> outPcm960);

    float packetLossPercent() const;
    bool isSpeaking() const { return activeSpeaking_; }
    RadioPreset lastPreset() const { return lastPreset_; }

private:
    struct FrameSlot {
        std::vector<uint8_t> opusData;
        RadioPreset preset = RadioPreset::Clean;
        bool dtx = false;
    };

    void recordLossSample(bool lost);

    OpusDecoderWrapper decoder_;
    bool decoderReady_ = false;
    size_t targetFrames_ = 2; // 40 ms default (2 * 20 ms)

    std::map<uint32_t, FrameSlot> buffer_;
    bool initialized_ = false;
    uint32_t nextPlaySeq_ = 1;
    uint32_t maxSeenSeq_ = 0;
    int consecutiveMisses_ = 0;
    bool activeSpeaking_ = false;
    RadioPreset lastPreset_ = RadioPreset::Clean;

    // Sliding window of last 50 frame outcomes (1 sec)
    std::deque<uint8_t> lossHistory_;
    size_t lostCount_ = 0;
};

} // namespace kvp::audio
