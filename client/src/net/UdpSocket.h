#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace kvp::net {

class UdpSocket {
public:
    UdpSocket();
    ~UdpSocket();

    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    // Resolves host:port (storing all address candidates), binds an ephemeral local UDP socket,
    // connects to the first viable candidate, and sets DSCP 0xB8
    bool open(const std::string& host, uint16_t port);
    // Switches to the next resolved address candidate (e.g. IPv6 ::1 -> IPv4 127.0.0.1)
    bool switchToNextCandidate();
    bool hasNextCandidate() const;
    size_t candidateCount() const;
    size_t currentCandidateIndex() const;
    std::string currentPeerEndpoint() const;

    // Rebinds local ephemeral socket (for network interface change / roaming) keeping the same peer address
    bool rebind();
    void close();

    bool isOpen() const;

    bool send(std::span<const uint8_t> datagram);
    // Non-blocking receive; returns >0 bytes read, 0 if would block, -1 on error (including WSAECONNRESET/ECONNREFUSED)
    int receive(std::span<uint8_t> buffer);
    // Waits up to timeoutMs for socket readability (returns true if readable)
    bool waitReadable(int timeoutMs) const;

    // Returns current local endpoint string (used to detect interface/IP changes)
    std::string localEndpointKey() const;

    // Last socket error diagnostics (WSAGetLastError / errno / getaddrinfo)
    int lastError() const;
    bool isConnectionResetError() const;
    std::string lastErrorMessage() const;

private:
    bool openCandidate(size_t startIdx);
    bool applyDscpTos();

    struct Impl;
    Impl* impl_ = nullptr;
};

} // namespace kvp::net
