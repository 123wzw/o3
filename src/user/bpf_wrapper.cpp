#include "bpf_wrapper.h"
#include <iostream>
#include <cstring>
#include <unistd.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>

#include "security_probe.skel.h"

BPFWrapper::BPFWrapper() {
}

BPFWrapper::~BPFWrapper() {
    detach();
    if (ringbuf_) {
        ring_buffer__free(ringbuf_);
        ringbuf_ = nullptr;
    }
    if (skel_) {
        security_probe_bpf__destroy(skel_);
        skel_ = nullptr;
    }
}

bool BPFWrapper::load() {
    skel_ = security_probe_bpf__open();
    if (!skel_) {
        std::cerr << "Failed to open BPF skeleton" << std::endl;
        return false;
    }

    int err = security_probe_bpf__load(skel_);
    if (err) {
        std::cerr << "Failed to load BPF skeleton: " << err << std::endl;
        return false;
    }

    return true;
}

int BPFWrapper::ringbuffer_callback(void* ctx, void* data, size_t size) {
    BPFWrapper* wrapper = static_cast<BPFWrapper*>(ctx);
    if (wrapper->event_callback_) {
        wrapper->event_callback_(data, size);
    }
    return 0;
}

bool BPFWrapper::attach() {
    if (!skel_) {
        return false;
    }

    int err = security_probe_bpf__attach(skel_);
    if (err) {
        std::cerr << "Failed to attach BPF programs: " << err << std::endl;
        return false;
    }

    int fd = bpf_map__fd(skel_->maps.events);
    ringbuf_ = ring_buffer__new(fd, ringbuffer_callback, this, nullptr);
    if (!ringbuf_) {
        std::cerr << "Failed to create ring buffer" << std::endl;
        return false;
    }

    return true;
}

void BPFWrapper::detach() {
    if (skel_) {
        security_probe_bpf__detach(skel_);
    }
}

void BPFWrapper::poll_events(int timeout_ms) {
    if (ringbuf_) {
        ring_buffer__poll(ringbuf_, timeout_ms);
    }
}

void BPFWrapper::set_event_callback(EventCallback callback) {
    event_callback_ = callback;
}

bool BPFWrapper::send_block_signal(uint32_t pid) {
    if (!skel_) {
        return false;
    }

    int map_fd = bpf_map__fd(skel_->maps.block_signal);
    if (map_fd < 0) {
        std::cerr << "Failed to get block_signal map fd" << std::endl;
        return false;
    }

    uint32_t key = 0;
    uint32_t value = pid;
    int err = bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
    if (err) {
        std::cerr << "Failed to update block_signal map: " << err << std::endl;
        return false;
    }

    struct bpf_test_run_attr attr = {};
    memset(&attr, 0, sizeof(attr));
    attr.prog_fd = bpf_program__fd(skel_->progs.block_process);
    attr.ctx_in = nullptr;
    attr.ctx_size_in = 0;
    attr.data_out = nullptr;
    attr.data_size_out = 0;
    attr.repeat = 1;

    err = bpf_prog_test_run_xattr(&attr);
    if (err < 0) {
        std::cerr << "Failed to run block program: " << err << std::endl;
        return false;
    }

    return true;
}

bool BPFWrapper::update_filter_config(const filter_config& config) {
    if (!skel_) {
        return false;
    }

    int map_fd = bpf_map__fd(skel_->maps.filter_config);
    if (map_fd < 0) {
        std::cerr << "Failed to get filter_config map fd" << std::endl;
        return false;
    }

    uint32_t key = 0;
    int err = bpf_map_update_elem(map_fd, &key, &config, BPF_ANY);
    if (err) {
        std::cerr << "Failed to update filter_config map: " << err << std::endl;
        return false;
    }

    return true;
}

void BPFWrapper::wakeup_ringbuffer() {
    if (ringbuf_) {
        ring_buffer__wakeup(ringbuf_);
    }
}
