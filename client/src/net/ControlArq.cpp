#include "net/ControlArq.h"

#include <algorithm>

namespace kvp::net {

void ControlArq::reset() {
    nextTxSeq_ = 1;
    pending_.clear();
    inflight_.clear();
    rxAckSeq_ = 0;
    rxBitmap_ = 0;
    rxReorder_.clear();
    needsAck_ = false;
}

void ControlArq::enqueue(CmdType cmdType, std::vector<uint8_t> payload) {
    pending_.push_back(PendingMsg{cmdType, std::move(payload)});
}

std::vector<ControlArq::ReceivedCommand> ControlArq::onReceive(const ControlPacketData& pkt, uint64_t /*nowMs*/) {
    // 1. Retire acknowledged outgoing inflight messages
    for (auto it = inflight_.begin(); it != inflight_.end();) {
        const uint32_t seq = it->first;
        bool acked = false;
        if (seq <= pkt.ackReliableSeq) {
            acked = true;
        } else {
            const uint32_t diff = seq - pkt.ackReliableSeq;
            if (diff >= 1 && diff <= 32) {
                const uint32_t bit = 1u << (diff - 1);
                if ((pkt.ackBitmap & bit) != 0) {
                    acked = true;
                }
            }
        }
        if (acked) {
            it = inflight_.erase(it);
        } else {
            ++it;
        }
    }

    // 2. Process incoming reliable command if HasMessage is set
    std::vector<ReceivedCommand> delivered;
    const bool hasMsg = (pkt.flags & ControlFlags::HasMessage) != 0 && pkt.reliableSeq > 0;
    if (!hasMsg) {
        return delivered;
    }

    needsAck_ = true;

    if (pkt.reliableSeq <= rxAckSeq_) {
        // Duplicate of already-delivered packet
        return delivered;
    }

    const uint32_t diff = pkt.reliableSeq - rxAckSeq_;
    if (diff > kWindowSize) {
        // Outside receive window
        return delivered;
    }

    if (diff == 1) {
        delivered.push_back(ReceivedCommand{pkt.cmdType, pkt.cmdPayload});
        ++rxAckSeq_;
        rxBitmap_ >>= 1;

        while ((rxBitmap_ & 1u) != 0) {
            ++rxAckSeq_;
            rxBitmap_ >>= 1;
            auto it = rxReorder_.find(rxAckSeq_);
            if (it != rxReorder_.end()) {
                delivered.push_back(ReceivedCommand{it->second.cmdType, std::move(it->second.payload)});
                rxReorder_.erase(it);
            }
        }
    } else {
        const uint32_t bit = 1u << (diff - 1);
        if ((rxBitmap_ & bit) == 0) {
            rxBitmap_ |= bit;
            rxReorder_.emplace(pkt.reliableSeq, PendingMsg{pkt.cmdType, pkt.cmdPayload});
        }
    }

    return delivered;
}

std::vector<ControlPacketData> ControlArq::pollTransmit(uint64_t nowMs,
                                                        uint32_t rttMs,
                                                        uint32_t sessionId,
                                                        uint64_t& nextWireSeq,
                                                        bool& outTimedOut) {
    outTimedOut = false;
    std::vector<ControlPacketData> out;

    const uint64_t baseRto = std::clamp<uint64_t>(
        std::max<uint64_t>(kMinRtoMs, static_cast<uint64_t>(rttMs) * 2ULL),
        kMinRtoMs, kMaxRtoMs);

    // 1. Promote pending messages into inflight window (max 32)
    while (!pending_.empty() && inflight_.size() < kWindowSize) {
        PendingMsg msg = std::move(pending_.front());
        pending_.pop_front();

        const uint32_t seq = nextTxSeq_++;
        InflightMsg inf;
        inf.reliableSeq = seq;
        inf.cmdType = msg.cmdType;
        inf.payload = std::move(msg.payload);
        inf.firstSentMs = nowMs;
        inf.currentRtoMs = baseRto;
        inf.nextRetryMs = nowMs + baseRto;

        ControlPacketData pkt;
        pkt.flags = ControlFlags::HasMessage;
        pkt.sessionId = sessionId;
        pkt.wireSeq = nextWireSeq++;
        pkt.ackReliableSeq = rxAckSeq_;
        pkt.ackBitmap = rxBitmap_;
        pkt.reliableSeq = seq;
        pkt.cmdType = inf.cmdType;
        pkt.cmdPayload = inf.payload;

        out.push_back(std::move(pkt));
        inflight_.emplace(seq, std::move(inf));
        needsAck_ = false;
    }

    // 2. Check existing inflight messages for RTO retransmission or 15s timeout
    for (auto& [seq, inf] : inflight_) {
        if (nowMs - inf.firstSentMs >= kMaxAckWaitMs) {
            outTimedOut = true;
            return out;
        }
        if (nowMs >= inf.nextRetryMs && inf.firstSentMs != nowMs) {
            ControlPacketData pkt;
            pkt.flags = ControlFlags::HasMessage;
            pkt.sessionId = sessionId;
            pkt.wireSeq = nextWireSeq++;
            pkt.ackReliableSeq = rxAckSeq_;
            pkt.ackBitmap = rxBitmap_;
            pkt.reliableSeq = seq;
            pkt.cmdType = inf.cmdType;
            pkt.cmdPayload = inf.payload;
            out.push_back(std::move(pkt));

            inf.currentRtoMs = std::min<uint64_t>(kMaxRtoMs, inf.currentRtoMs * 2ULL);
            inf.nextRetryMs = nowMs + inf.currentRtoMs;
            needsAck_ = false;
        }
    }

    // 3. Send pure AckOnly packet if we received reliable data and didn't piggyback ACK
    if (needsAck_) {
        ControlPacketData ackPkt;
        ackPkt.flags = ControlFlags::AckOnly;
        ackPkt.sessionId = sessionId;
        ackPkt.wireSeq = nextWireSeq++;
        ackPkt.ackReliableSeq = rxAckSeq_;
        ackPkt.ackBitmap = rxBitmap_;
        ackPkt.reliableSeq = 0;
        ackPkt.cmdType = CmdType::Nop;
        out.push_back(std::move(ackPkt));
        needsAck_ = false;
    }

    return out;
}

} // namespace kvp::net
