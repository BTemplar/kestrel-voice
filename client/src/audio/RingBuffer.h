#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <type_traits>

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4324) // structure padded due to alignas(64)
#endif

namespace kvp::audio {

// Lock-free Single-Producer Single-Consumer ring buffer for real-time audio callbacks.
// Capacity must be a power of 2. No allocations, mutexes, or syscalls occur in push/pop.
template <typename T, size_t Capacity>
class RingBuffer {
    static_assert((Capacity & (Capacity - 1)) == 0 && Capacity >= 2,
                  "RingBuffer Capacity must be a power of 2 >= 2");
    static_assert(std::is_trivially_copyable_v<T>,
                  "RingBuffer element type must be trivially copyable");

public:
    static constexpr size_t kMask = Capacity - 1;

    RingBuffer() = default;

    // Must only be called when both producer and consumer threads are stopped.
    void clear() noexcept {
        head_.store(0, std::memory_order_relaxed);
        tail_.store(0, std::memory_order_release);
    }

    // Consumer-side lock-free flush (safe while producer is running).
    void consumeAll() noexcept {
        tail_.store(head_.load(std::memory_order_acquire), std::memory_order_release);
    }

    size_t capacity() const noexcept { return Capacity - 1; }

    size_t availableRead() const noexcept {
        const size_t h = head_.load(std::memory_order_acquire);
        const size_t t = tail_.load(std::memory_order_relaxed);
        return (h - t) & kMask;
    }

    size_t availableWrite() const noexcept {
        return (Capacity - 1) - availableRead();
    }

    size_t write(const T* src, size_t count) noexcept {
        const size_t h = head_.load(std::memory_order_relaxed);
        const size_t t = tail_.load(std::memory_order_acquire);
        const size_t freeSpace = (t - h - 1) & kMask;
        const size_t toWrite = std::min(count, freeSpace);
        if (toWrite == 0) {
            return 0;
        }
        const size_t firstPart = std::min(toWrite, Capacity - h);
        std::memcpy(&buffer_[h], src, firstPart * sizeof(T));
        const size_t secondPart = toWrite - firstPart;
        if (secondPart > 0) {
            std::memcpy(&buffer_[0], src + firstPart, secondPart * sizeof(T));
        }
        head_.store((h + toWrite) & kMask, std::memory_order_release);
        return toWrite;
    }

    size_t read(T* dst, size_t count) noexcept {
        const size_t t = tail_.load(std::memory_order_relaxed);
        const size_t h = head_.load(std::memory_order_acquire);
        const size_t avail = (h - t) & kMask;
        const size_t toRead = std::min(count, avail);
        if (toRead == 0) {
            return 0;
        }
        const size_t firstPart = std::min(toRead, Capacity - t);
        std::memcpy(dst, &buffer_[t], firstPart * sizeof(T));
        const size_t secondPart = toRead - firstPart;
        if (secondPart > 0) {
            std::memcpy(dst + firstPart, &buffer_[0], secondPart * sizeof(T));
        }
        tail_.store((t + toRead) & kMask, std::memory_order_release);
        return toRead;
    }

    bool push(const T& item) noexcept {
        return write(&item, 1) == 1;
    }

    bool pop(T& item) noexcept {
        return read(&item, 1) == 1;
    }

private:
    alignas(64) std::atomic<size_t> head_{0};
    alignas(64) std::atomic<size_t> tail_{0};
    alignas(64) T buffer_[Capacity]{};
};

} // namespace kvp::audio

#if defined(_MSC_VER)
#pragma warning(pop)
#endif
