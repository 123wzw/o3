#ifndef LOCKFREE_QUEUE_H
#define LOCKFREE_QUEUE_H

#include <atomic>
#include <vector>
#include <memory>
#include <cstring>
#include <cassert>
#include "events.h"

#define MAX_EVENT_SIZE sizeof(union event_data)

struct EventSlot {
    uint8_t data[MAX_EVENT_SIZE];
    size_t size;

    EventSlot() : size(0) { std::memset(data, 0, MAX_EVENT_SIZE); }

    EventSlot(const void* raw_data, size_t raw_size)
        : size(raw_size) {
        size_t copy_len = raw_size < MAX_EVENT_SIZE ? raw_size : MAX_EVENT_SIZE;
        std::memcpy(data, raw_data, copy_len);
        if (copy_len < MAX_EVENT_SIZE) {
            std::memset(data + copy_len, 0, MAX_EVENT_SIZE - copy_len);
        }
    }

    EventSlot(const EventSlot&) = default;
    EventSlot& operator=(const EventSlot&) = default;

    const event_base* base() const {
        return reinterpret_cast<const event_base*>(data);
    }

    const execve_event* execve() const {
        return reinterpret_cast<const execve_event*>(data);
    }

    const connect_event* connect() const {
        return reinterpret_cast<const connect_event*>(data);
    }

    const stats_event* stats() const {
        return reinterpret_cast<const stats_event*>(data);
    }
};

static_assert(sizeof(EventSlot) == MAX_EVENT_SIZE + sizeof(size_t),
              "EventSlot size mismatch");

template<typename T>
class MPSCQueue {
public:
    explicit MPSCQueue(size_t capacity = 65536)
        : capacity_(capacity),
          head_(0),
          tail_(0),
          mask_(capacity - 1) {
        static_assert((capacity & (capacity - 1)) == 0,
                      "Capacity must be power of two");
        buffer_ = new(std::nothrow) T[capacity_];
        assert(buffer_ != nullptr);
        for (size_t i = 0; i < capacity_; i++) {
            std::memset(&buffer_[i], 0, sizeof(T));
        }
    }

    ~MPSCQueue() {
        delete[] buffer_;
    }

    bool push(const T& value) {
        size_t tail = tail_.load(std::memory_order_relaxed);

        for (;;) {
            size_t next_tail = (tail + 1) & mask_;
            if (next_tail == head_.load(std::memory_order_acquire)) {
                return false;
            }

            if (tail_.compare_exchange_weak(tail, next_tail,
                    std::memory_order_acq_rel, std::memory_order_relaxed)) {
                buffer_[tail] = value;
                std::atomic_thread_fence(std::memory_order_release);
                return true;
            }
        }
    }

    size_t pop_bulk(std::vector<T>& output, size_t max_count) {
        size_t head = head_.load(std::memory_order_relaxed);
        size_t tail = tail_.load(std::memory_order_acquire);

        if (head == tail) {
            return 0;
        }

        size_t available = (tail - head) & mask_;
        size_t to_read = std::min(available, max_count);

        output.clear();
        output.reserve(to_read);

        for (size_t i = 0; i < to_read; i++) {
            output.push_back(buffer_[(head + i) & mask_]);
        }

        head_.store((head + to_read) & mask_, std::memory_order_release);
        return to_read;
    }

    size_t size() const {
        size_t head = head_.load(std::memory_order_acquire);
        size_t tail = tail_.load(std::memory_order_acquire);
        return (tail - head) & mask_;
    }

    bool empty() const {
        return head_.load(std::memory_order_acquire) ==
               tail_.load(std::memory_order_acquire);
    }

    float load_factor() const {
        return static_cast<float>(size()) / capacity_;
    }

private:
    T* buffer_;
    size_t capacity_;
    std::atomic<size_t> head_;
    std::atomic<size_t> tail_;
    size_t mask_;
};

#endif
