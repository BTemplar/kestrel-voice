#include "net/UdpSocket.h"

#include <cstring>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace kvp::net {

namespace {
constexpr int kDscpEfTos = 0xB8; // DSCP EF (46 << 2)

struct PeerCandidate {
    sockaddr_storage addr{};
    socklen_t addrLen = 0;
    int family = AF_UNSPEC;
    std::string endpoint;
};

std::string formatEndpoint(const sockaddr* sa, socklen_t len, int family) {
    char host[NI_MAXHOST] = {};
    char serv[NI_MAXSERV] = {};
    if (getnameinfo(sa, len, host, sizeof(host), serv, sizeof(serv),
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        return {};
    }
    if (family == AF_INET6) {
        return "[" + std::string(host) + "]:" + std::string(serv);
    }
    return std::string(host) + ":" + std::string(serv);
}

std::string formatSysError(const char* op, int err) {
#if defined(_WIN32)
    std::string msg = std::string(op) + " (WSA error=" + std::to_string(err);
    if (err == WSAECONNRESET) {
        msg += ": WSAECONNRESET / remote port unreachable";
    } else if (err == WSAEHOSTUNREACH) {
        msg += ": WSAEHOSTUNREACH / host unreachable";
    } else if (err == WSAENETUNREACH) {
        msg += ": WSAENETUNREACH / network unreachable";
    }
    msg += ")";
    return msg;
#else
    std::string msg = std::string(op) + " (errno=" + std::to_string(err);
    if (err == ECONNREFUSED) {
        msg += ": ECONNREFUSED / ";
    } else if (err == EHOSTUNREACH) {
        msg += ": EHOSTUNREACH / ";
    } else if (err == ENETUNREACH) {
        msg += ": ENETUNREACH / ";
    } else {
        msg += ": ";
    }
    msg += std::strerror(err);
    msg += ")";
    return msg;
#endif
}

} // namespace

struct UdpSocket::Impl {
#if defined(_WIN32)
    SOCKET sock = INVALID_SOCKET;
    bool wsaInitialized = false;
#else
    int sock = -1;
#endif
    sockaddr_storage peerAddr{};
    socklen_t peerLen = 0;
    int family = AF_UNSPEC;
    std::string peerEndpoint;

    std::vector<PeerCandidate> candidates;
    size_t candidateIndex = 0;

    int lastError = 0;
    bool lastConnReset = false;
    std::string lastErrorMsg;
};

UdpSocket::UdpSocket() : impl_(new Impl()) {
#if defined(_WIN32)
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        impl_->wsaInitialized = true;
    }
#endif
}

UdpSocket::~UdpSocket() {
    close();
#if defined(_WIN32)
    if (impl_->wsaInitialized) {
        WSACleanup();
    }
#endif
    delete impl_;
}

bool UdpSocket::isOpen() const {
#if defined(_WIN32)
    return impl_->sock != INVALID_SOCKET;
#else
    return impl_->sock >= 0;
#endif
}

void UdpSocket::close() {
#if defined(_WIN32)
    if (impl_->sock != INVALID_SOCKET) {
        closesocket(impl_->sock);
        impl_->sock = INVALID_SOCKET;
    }
#else
    if (impl_->sock >= 0) {
        ::close(impl_->sock);
        impl_->sock = -1;
    }
#endif
}

bool UdpSocket::applyDscpTos() {
    if (!isOpen()) return false;
    const int tos = kDscpEfTos;
    if (impl_->family == AF_INET) {
        setsockopt(impl_->sock, IPPROTO_IP, IP_TOS,
                   reinterpret_cast<const char*>(&tos), sizeof(tos));
    } else if (impl_->family == AF_INET6) {
#ifdef IPV6_TCLASS
        setsockopt(impl_->sock, IPPROTO_IPV6, IPV6_TCLASS,
                   reinterpret_cast<const char*>(&tos), sizeof(tos));
#endif
    }
    return true;
}

bool UdpSocket::openCandidate(size_t startIdx) {
    for (size_t i = startIdx; i < impl_->candidates.size(); ++i) {
        const auto& cand = impl_->candidates[i];
        close();

        auto s = socket(cand.family, SOCK_DGRAM, IPPROTO_UDP);
#if defined(_WIN32)
        if (s == INVALID_SOCKET) {
            const int err = WSAGetLastError();
            impl_->lastError = err;
            impl_->lastConnReset = false;
            impl_->lastErrorMsg = formatSysError("socket creation failed", err);
            continue;
        }
#else
        if (s < 0) {
            const int err = errno;
            impl_->lastError = err;
            impl_->lastConnReset = false;
            impl_->lastErrorMsg = formatSysError("socket creation failed", err);
            continue;
        }
#endif

        impl_->sock = s;
        impl_->family = cand.family;
        impl_->peerAddr = cand.addr;
        impl_->peerLen = cand.addrLen;
        impl_->peerEndpoint = cand.endpoint;

        if (connect(impl_->sock, reinterpret_cast<const sockaddr*>(&cand.addr),
                    static_cast<int>(cand.addrLen)) != 0) {
#if defined(_WIN32)
            const int err = WSAGetLastError();
#else
            const int err = errno;
#endif
            impl_->lastError = err;
            impl_->lastConnReset = false;
            impl_->lastErrorMsg = formatSysError("UDP connect failed", err);
            close();
            continue;
        }

#if defined(_WIN32)
        u_long nonBlocking = 1;
        ioctlsocket(impl_->sock, FIONBIO, &nonBlocking);
#else
        const int flags = fcntl(impl_->sock, F_GETFL, 0);
        if (flags >= 0) {
            fcntl(impl_->sock, F_SETFL, flags | O_NONBLOCK);
        }
#endif
        applyDscpTos();
        impl_->candidateIndex = i;
        impl_->lastError = 0;
        impl_->lastConnReset = false;
        impl_->lastErrorMsg.clear();
        return true;
    }

    return false;
}

bool UdpSocket::open(const std::string& host, uint16_t port) {
    close();
    impl_->candidates.clear();
    impl_->candidateIndex = 0;
    impl_->peerLen = 0;
    impl_->family = AF_UNSPEC;
    impl_->peerEndpoint.clear();
    impl_->lastError = 0;
    impl_->lastConnReset = false;
    impl_->lastErrorMsg.clear();

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    const std::string portStr = std::to_string(port);
    struct addrinfo* res = nullptr;
    const int gaiRc = getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res);
    if (gaiRc != 0 || !res) {
#if defined(_WIN32)
        const int wsaErr = (gaiRc != 0) ? gaiRc : WSAGetLastError();
        impl_->lastError = wsaErr;
        impl_->lastErrorMsg = "getaddrinfo failed for '" + host + ":" + portStr +
            "' (WSA/EAI error=" + std::to_string(wsaErr) + ")";
#else
        impl_->lastError = gaiRc;
        impl_->lastErrorMsg = "getaddrinfo failed for '" + host + ":" + portStr +
            "': " + gai_strerror(gaiRc);
#endif
        if (res) freeaddrinfo(res);
        return false;
    }

    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        if ((p->ai_family != AF_INET && p->ai_family != AF_INET6) ||
            p->ai_addr == nullptr ||
            p->ai_addrlen > sizeof(sockaddr_storage)) {
            continue;
        }
        PeerCandidate cand;
        std::memcpy(&cand.addr, p->ai_addr, p->ai_addrlen);
        cand.addrLen = static_cast<socklen_t>(p->ai_addrlen);
        cand.family = p->ai_family;
        cand.endpoint = formatEndpoint(p->ai_addr, cand.addrLen, cand.family);
        impl_->candidates.push_back(std::move(cand));
    }

    freeaddrinfo(res);

    if (impl_->candidates.empty()) {
        impl_->lastErrorMsg = "No usable IPv4/IPv6 UDP addresses resolved for '" + host + ":" + portStr + "'";
        return false;
    }

    return openCandidate(0);
}

bool UdpSocket::switchToNextCandidate() {
    if (impl_->candidateIndex + 1 >= impl_->candidates.size()) {
        return false;
    }
    return openCandidate(impl_->candidateIndex + 1);
}

bool UdpSocket::hasNextCandidate() const {
    return impl_->candidateIndex + 1 < impl_->candidates.size();
}

size_t UdpSocket::candidateCount() const {
    return impl_->candidates.size();
}

size_t UdpSocket::currentCandidateIndex() const {
    return impl_->candidateIndex;
}

std::string UdpSocket::currentPeerEndpoint() const {
    return impl_->peerEndpoint;
}

bool UdpSocket::rebind() {
    if (impl_->peerLen == 0 || impl_->family == AF_UNSPEC) {
        impl_->lastErrorMsg = "rebind failed: no active peer address";
        return false;
    }
    close();
    auto s = socket(impl_->family, SOCK_DGRAM, IPPROTO_UDP);
#if defined(_WIN32)
    if (s == INVALID_SOCKET) {
        const int err = WSAGetLastError();
        impl_->lastError = err;
        impl_->lastConnReset = false;
        impl_->lastErrorMsg = formatSysError("rebind socket creation failed", err);
        return false;
    }
#else
    if (s < 0) {
        const int err = errno;
        impl_->lastError = err;
        impl_->lastConnReset = false;
        impl_->lastErrorMsg = formatSysError("rebind socket creation failed", err);
        return false;
    }
#endif
    impl_->sock = s;
    if (connect(impl_->sock, reinterpret_cast<const sockaddr*>(&impl_->peerAddr),
                static_cast<int>(impl_->peerLen)) != 0) {
#if defined(_WIN32)
        const int err = WSAGetLastError();
#else
        const int err = errno;
#endif
        impl_->lastError = err;
        impl_->lastConnReset = false;
        impl_->lastErrorMsg = formatSysError("rebind UDP connect failed", err);
        close();
        return false;
    }
#if defined(_WIN32)
    u_long nonBlocking = 1;
    ioctlsocket(impl_->sock, FIONBIO, &nonBlocking);
#else
    const int flags = fcntl(impl_->sock, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(impl_->sock, F_SETFL, flags | O_NONBLOCK);
    }
#endif
    applyDscpTos();
    impl_->lastError = 0;
    impl_->lastConnReset = false;
    impl_->lastErrorMsg.clear();
    return true;
}

bool UdpSocket::send(std::span<const uint8_t> datagram) {
    impl_->lastConnReset = false;
    if (!isOpen()) {
        impl_->lastError = 0;
        impl_->lastErrorMsg = "socket send failed: socket is not open";
        return false;
    }
    if (datagram.empty()) {
        impl_->lastError = 0;
        impl_->lastErrorMsg = "socket send failed: empty datagram";
        return false;
    }
    const int sent = ::send(impl_->sock,
                            reinterpret_cast<const char*>(datagram.data()),
                            static_cast<int>(datagram.size()),
                            0);
    if (sent == static_cast<int>(datagram.size())) {
        impl_->lastError = 0;
        impl_->lastErrorMsg.clear();
        return true;
    }
#if defined(_WIN32)
    const int err = (sent < 0) ? WSAGetLastError() : 0;
    impl_->lastError = err;
    impl_->lastConnReset = (err == WSAECONNRESET);
    if (sent < 0) {
        impl_->lastErrorMsg = formatSysError("socket send failed", err);
    } else {
        impl_->lastErrorMsg = "socket send failed: partial send (" + std::to_string(sent) +
            " of " + std::to_string(datagram.size()) + " bytes)";
    }
#else
    const int err = (sent < 0) ? errno : 0;
    impl_->lastError = err;
    impl_->lastConnReset = (err == ECONNREFUSED);
    if (sent < 0) {
        impl_->lastErrorMsg = formatSysError("socket send failed", err);
    } else {
        impl_->lastErrorMsg = "socket send failed: partial send (" + std::to_string(sent) +
            " of " + std::to_string(datagram.size()) + " bytes)";
    }
#endif
    return false;
}

int UdpSocket::receive(std::span<uint8_t> buffer) {
    if (!isOpen() || buffer.empty()) {
        impl_->lastError = 0;
        impl_->lastConnReset = false;
        impl_->lastErrorMsg = !isOpen() ? "socket receive failed: socket is not open"
                                        : "socket receive failed: empty buffer";
        return -1;
    }
    const int n = ::recv(impl_->sock,
                         reinterpret_cast<char*>(buffer.data()),
                         static_cast<int>(buffer.size()),
                         0);
    if (n > 0) {
        impl_->lastError = 0;
        impl_->lastConnReset = false;
        impl_->lastErrorMsg.clear();
        return n;
    }
    if (n == 0) {
        return 0;
    }
#if defined(_WIN32)
    const int err = WSAGetLastError();
    if (err == WSAEWOULDBLOCK) {
        return 0;
    }
    impl_->lastError = err;
    impl_->lastConnReset = (err == WSAECONNRESET);
    impl_->lastErrorMsg = formatSysError("socket receive failed", err);
#else
    const int err = errno;
    if (err == EAGAIN || err == EWOULDBLOCK) {
        return 0;
    }
    impl_->lastError = err;
    impl_->lastConnReset = (err == ECONNREFUSED);
    impl_->lastErrorMsg = formatSysError("socket receive failed", err);
#endif
    return -1;
}

bool UdpSocket::waitReadable(int timeoutMs) const {
    if (!isOpen()) return false;
#if defined(_WIN32)
    fd_set readSet;
    FD_ZERO(&readSet);
    FD_SET(impl_->sock, &readSet);
    TIMEVAL tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    const int rc = select(0, &readSet, nullptr, nullptr, &tv);
    return rc > 0 && FD_ISSET(impl_->sock, &readSet);
#else
    struct pollfd pfd{};
    pfd.fd = impl_->sock;
    pfd.events = POLLIN;
    const int rc = ::poll(&pfd, 1, timeoutMs);
    return rc > 0 && (pfd.revents & POLLIN) != 0;
#endif
}

std::string UdpSocket::localEndpointKey() const {
    if (!isOpen()) return {};
    sockaddr_storage local{};
    socklen_t len = sizeof(local);
    if (getsockname(impl_->sock, reinterpret_cast<sockaddr*>(&local), &len) != 0) {
        return {};
    }
    char host[NI_MAXHOST] = {};
    char serv[NI_MAXSERV] = {};
    if (getnameinfo(reinterpret_cast<sockaddr*>(&local), len,
                    host, sizeof(host), serv, sizeof(serv),
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        return {};
    }
    return std::string(host) + ":" + std::string(serv);
}

int UdpSocket::lastError() const {
    return impl_->lastError;
}

bool UdpSocket::isConnectionResetError() const {
    return impl_->lastConnReset;
}

std::string UdpSocket::lastErrorMessage() const {
    return impl_->lastErrorMsg;
}

} // namespace kvp::net
