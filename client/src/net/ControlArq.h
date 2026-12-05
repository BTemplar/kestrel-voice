#pragma once

#include "net/KvpCrypto.h"

#include <cstdint>
#include <deque>
#include <map>
#include <vector>

namespace kvp::net {

class ControlArq {
public:
    static constexpr size_t kWindowSize = 32;
    static constexpr uint64_t kMaxAckWaitMs = 15000;
    static constexpr uint64_t kMinRtoMs = 200;
    static constexpr uint64_t kMaxRtoMs = 2000;

    struct ReceivedCommand {
        CmdType cmdType = CmdType::Nop;
        std::vector<uint8_t> payload;
    };

    void reset();

    // Queue an outgoing reliable command
    void enqueue(CmdType cmdType, std::vector<uint8_t> payload);

    // Process an incoming decrypted Control packet; returns in-order newly delivered commands
    std::vector<ReceivedCommand> onReceive(const ControlPacketData& pkt, uint64_t nowMs);

    // Collect Control packets that need to be sent/retransmitted right now.
    // Sets outTimedOut = true if any inflight command exceeded 15s without ACK.
    std::vector<ControlPacketData> pollTransmit(uint64_t nowMs,
                                                uint32_t rttMs,
                                                uint32_t sessionId,
                                                uint64_t& nextWireSeq,
                                                bool& outTimedOut);

    uint32_t ackReliableSeq() const { return rxAckSeq_; }
    uint32_t ackBitmap() const { return rxBitmap_; }
    size_t inflightCount() const { return inflight_.size(); }
    size_t pendingCount() const { return pending_.size(); }

private:
    struct PendingMsg {
        CmdType cmdType = CmdType::Nop;
        std::vector<uint8_t> payload;
    };

    struct InflightMsg {
        uint32_t reliableSeq = 0;
        CmdType cmdType = CmdType::Nop;
        std::vector<uint8_t> payload;
        uint64_t firstSentMs = 0;
        uint64_t nextRetryMs = 0;
        uint64_t currentRtoMs = kMinRtoMs;
    };

    uint32_t nextTxSeq_ = 1;
    std::deque<PendingMsg> pending_;
    std::map<uint32_t, InflightMsg> inflight_;

    uint32_t rxAckSeq_ = 0;
    uint32_t rxBitmap_ = 0;
    std::map<uint32_t, PendingMsg> rxReorder_;
    bool needsAck_ = false;
};

} // namespace kvp::net
