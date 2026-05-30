#ifndef BPF_WRAPPER_H
#define BPF_WRAPPER_H

#include <string>
#include <functional>
#include <cstdint>
#include <bpf/libbpf.h>
#include "events.h"

using EventCallback = std::function<void(const void*, size_t)>;

class BPFWrapper {
public:
    BPFWrapper();
    ~BPFWrapper();

    bool load();
    bool attach();
    void detach();
    void poll_events(int timeout_ms);
    void set_event_callback(EventCallback callback);
    bool send_block_signal(uint32_t pid);
    bool update_filter_config(const filter_config& config);
    void wakeup_ringbuffer();

private:
    static int ringbuffer_callback(void* ctx, void* data, size_t size);

    struct security_probe_bpf* skel_ = nullptr;
    struct ring_buffer* ringbuf_ = nullptr;
    EventCallback event_callback_;
};

#endif
