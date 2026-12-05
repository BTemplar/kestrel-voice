#include "audio/OpusCodec.h"

#if __has_include(<opus/opus.h>)
#include <opus/opus.h>
#else
#include <opus.h>
#endif

#include <algorithm>

namespace kvp::audio {

OpusEncoderWrapper::OpusEncoderWrapper() = default;

OpusEncoderWrapper::~OpusEncoderWrapper() {
    if (enc_) {
        opus_encoder_destroy(enc_);
        enc_ = nullptr;
    }
}

bool OpusEncoderWrapper::init(uint32_t bitrateBps, bool dtxEnabled) {
    if (enc_) {
        opus_encoder_destroy(enc_);
        enc_ = nullptr;
    }
    int err = OPUS_OK;
    enc_ = opus_encoder_create(kSampleRateHz, kChannels, OPUS_APPLICATION_VOIP, &err);
    if (!enc_ || err != OPUS_OK) {
        enc_ = nullptr;
        return false;
    }
    setBitrate(bitrateBps);
    setDtx(dtxEnabled);
    opus_encoder_ctl(enc_, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE));
    opus_encoder_ctl(enc_, OPUS_SET_COMPLEXITY(5));
    return true;
}

void OpusEncoderWrapper::setBitrate(uint32_t bitrateBps) {
    if (!enc_) return;
    const opus_int32 clamped = static_cast<opus_int32>(std::clamp<uint32_t>(bitrateBps, 16000, 64000));
    opus_encoder_ctl(enc_, OPUS_SET_BITRATE(clamped));
}

void OpusEncoderWrapper::setInBandFec(bool enabled, int expectedPacketLossPercent) {
    if (!enc_) return;
    opus_encoder_ctl(enc_, OPUS_SET_INBAND_FEC(enabled ? 1 : 0));
    const int loss = std::clamp(expectedPacketLossPercent, 0, 100);
    opus_encoder_ctl(enc_, OPUS_SET_PACKET_LOSS_PERC(loss));
}

void OpusEncoderWrapper::setDtx(bool enabled) {
    if (!enc_) return;
    opus_encoder_ctl(enc_, OPUS_SET_DTX(enabled ? 1 : 0));
}

std::vector<uint8_t> OpusEncoderWrapper::encode(std::span<const float> pcm960) {
    if (!enc_ || pcm960.size() != static_cast<size_t>(kFrameSamples)) {
        return {};
    }
    std::vector<uint8_t> out(512);
    const opus_int32 len = opus_encode_float(
        enc_, pcm960.data(), kFrameSamples,
        out.data(), static_cast<opus_int32>(out.size()));
    if (len < 0) {
        return {};
    }
    out.resize(static_cast<size_t>(len));
    return out;
}

OpusDecoderWrapper::OpusDecoderWrapper() = default;

OpusDecoderWrapper::~OpusDecoderWrapper() {
    if (dec_) {
        opus_decoder_destroy(dec_);
        dec_ = nullptr;
    }
}

bool OpusDecoderWrapper::init() {
    if (dec_) {
        opus_decoder_destroy(dec_);
        dec_ = nullptr;
    }
    int err = OPUS_OK;
    dec_ = opus_decoder_create(kSampleRateHz, kChannels, &err);
    if (!dec_ || err != OPUS_OK) {
        dec_ = nullptr;
        return false;
    }
    return true;
}

bool OpusDecoderWrapper::decode(std::span<const uint8_t> packet, std::span<float> outPcm960, bool decodeFec) {
    if (!dec_ || outPcm960.size() != static_cast<size_t>(kFrameSamples)) {
        return false;
    }
    const unsigned char* data = packet.empty() ? nullptr : packet.data();
    const opus_int32 len = static_cast<opus_int32>(packet.size());
    const int samples = opus_decode_float(
        dec_, data, len,
        outPcm960.data(), kFrameSamples,
        decodeFec ? 1 : 0);
    return samples == kFrameSamples;
}

} // namespace kvp::audio
