#include "audio/JitterBuffer.h"

#include <algorithm>
#include <cmath>

namespace kvp::audio {

namespace {

bool seqBefore(uint32_t a, uint32_t b) {
    return static_cast<int32_t>(a - b) < 0;
}

} // namespace

JitterBuffer::JitterBuffer(uint16_t targetDelayMs) {
    decoderReady_ = decoder_.init();
    setTargetDelayMs(targetDelayMs);
}

void JitterBuffer::setTargetDelayMs(uint16_t targetDelayMs) {
    const uint16_t clamped = std::clamp<uint16_t>(targetDelayMs, 20, 120);
    targetFrames_ = std::clamp<size_t>((clamped + 10) / 20, 1, 6);
}

void JitterBuffer::reset() {
    buffer_.clear();
    initialized_ = false;
    nextPlaySeq_ = 1;
    maxSeenSeq_ = 0;
    consecutiveMisses_ = 0;
    activeSpeaking_ = false;
    lossHistory_.clear();
    lostCount_ = 0;
}

void JitterBuffer::recordLossSample(bool lost) {
    constexpr size_t kWindow = 50;
    lossHistory_.push_back(lost ? 1 : 0);
    if (lost) ++lostCount_;
    if (lossHistory_.size() > kWindow) {
        lostCount_ -= lossHistory_.front();
        lossHistory_.pop_front();
    }
}

float JitterBuffer::packetLossPercent() const {
    if (lossHistory_.empty()) return 0.0f;
    return (100.0f * static_cast<float>(lostCount_)) / static_cast<float>(lossHistory_.size());
}

void JitterBuffer::pushPacket(uint32_t voiceSeq,
                              RadioPreset preset,
                              bool dtx,
                              std::span<const uint8_t> currentOpus,
                              std::span<const uint8_t> prevOpus) {
    if (voiceSeq == 0) return;

    if (!initialized_) {
        initialized_ = true;
        nextPlaySeq_ = voiceSeq;
        maxSeenSeq_ = voiceSeq;
    } else if (seqBefore(maxSeenSeq_, voiceSeq)) {
        // Detect burst reset / new talkspurt after silence (> 25 frames gap)
        if (voiceSeq - maxSeenSeq_ > 25 && buffer_.empty()) {
            nextPlaySeq_ = voiceSeq;
        }
        maxSeenSeq_ = voiceSeq;
    }

    lastPreset_ = preset;

    auto insertIfNeeded = [&](uint32_t seq, RadioPreset p, bool isDtx, std::span<const uint8_t> data) {
        if (seq == 0 || data.empty()) return;
        if (seqBefore(seq, nextPlaySeq_)) return; // Already played or too late
        if (buffer_.find(seq) == buffer_.end()) {
            FrameSlot slot;
            slot.opusData.assign(data.begin(), data.end());
            slot.preset = p;
            slot.dtx = isDtx;
            buffer_.emplace(seq, std::move(slot));
        }
    };

    if (!prevOpus.empty() && voiceSeq > 1) {
        insertIfNeeded(voiceSeq - 1, preset, false, prevOpus);
    }
    insertIfNeeded(voiceSeq, preset, dtx, currentOpus);

    // Cap maximum buffered frames to avoid unbounded latency growth
    while (buffer_.size() > targetFrames_ + 8) {
        auto first = buffer_.begin();
        nextPlaySeq_ = first->first + 1;
        buffer_.erase(first);
    }
}

JitterPopResult JitterBuffer::popFrame(std::span<float> outPcm960) {
    JitterPopResult res;
    if (outPcm960.size() != static_cast<size_t>(kFrameSamples)) {
        return res;
    }
    std::fill(outPcm960.begin(), outPcm960.end(), 0.0f);

    if (!initialized_ || !decoderReady_) {
        activeSpeaking_ = false;
        return res;
    }

    // Pre-buffer until targetFrames_ are accumulated when starting from idle
    if (!activeSpeaking_) {
        if (buffer_.empty()) {
            return res;
        }
        // Align nextPlaySeq_ to earliest buffered packet if we were idle
        if (seqBefore(nextPlaySeq_, buffer_.begin()->first)) {
            nextPlaySeq_ = buffer_.begin()->first;
        }
        const uint32_t spanBuffered = (maxSeenSeq_ >= nextPlaySeq_) ? (maxSeenSeq_ - nextPlaySeq_ + 1) : 0;
        if (spanBuffered < targetFrames_ && !buffer_.rbegin()->second.dtx) {
            return res;
        }
        activeSpeaking_ = true;
        consecutiveMisses_ = 0;
    }

    // If buffer overflowed beyond target + 3 frames, catch up smoothly
    if (buffer_.size() > targetFrames_ + 3) {
        auto it = buffer_.begin();
        nextPlaySeq_ = it->first;
    }

    auto it = buffer_.find(nextPlaySeq_);
    if (it != buffer_.end()) {
        const FrameSlot slot = std::move(it->second);
        buffer_.erase(it);
        ++nextPlaySeq_;
        consecutiveMisses_ = 0;

        decoder_.decode(slot.opusData, outPcm960, false);
        recordLossSample(false);

        res.hasAudio = !slot.dtx;
        res.dtxEnd = slot.dtx;
        res.radioPreset = slot.preset;
        lastPreset_ = slot.preset;
        if (slot.dtx) {
            activeSpeaking_ = false;
        }
        return res;
    }

    // Frame nextPlaySeq_ is missing! Check if nextPlaySeq_ + 1 is present for Opus In-Band FEC
    auto nextIt = buffer_.find(nextPlaySeq_ + 1);
    if (nextIt != buffer_.end()) {
        ++nextPlaySeq_;
        consecutiveMisses_ = 0;
        decoder_.decode(nextIt->second.opusData, outPcm960, true);
        recordLossSample(true);
        res.hasAudio = true;
        res.radioPreset = lastPreset_;
        return res;
    }

    // Still missing: run Opus PLC for up to 4 frames (80 ms), then drop back to idle
    ++consecutiveMisses_;
    if (consecutiveMisses_ <= 4) {
        ++nextPlaySeq_;
        decoder_.decode({}, outPcm960, false);
        recordLossSample(true);
        res.hasAudio = true;
        res.radioPreset = lastPreset_;
        return res;
    }

    // Silence / end of talkspurt without explicit DTX
    activeSpeaking_ = false;
    buffer_.clear();
    return res;
}

} // namespace kvp::audio
