#include "xdp_manager.h"
#include <iostream>
#include <cstring>
#include <unistd.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <bpf/bpf.h>

#include "xdp_filter.skel.h"

XDPManager::XDPManager() {
}

XDPManager::~XDPManager() {
    detach();
    if (skel_) {
        xdp_filter_bpf__destroy(skel_);
        skel_ = nullptr;
    }
}

bool XDPManager::init(const std::string& interface) {
    interface_ = interface;
    ifindex_ = if_nametoindex(interface.c_str());
    if (ifindex_ == 0) {
        std::cerr << "Failed to get interface index for: " << interface << std::endl;
        return false;
    }

    skel_ = xdp_filter_bpf__open();
    if (!skel_) {
        std::cerr << "Failed to open XDP skeleton" << std::endl;
        return false;
    }

    int err = xdp_filter_bpf__load(skel_);
    if (err) {
        std::cerr << "Failed to load XDP skeleton: " << err << std::endl;
        return false;
    }

    return true;
}

bool XDPManager::attach() {
    if (!skel_ || ifindex_ <= 0) {
        return false;
    }

    int fd = bpf_program__fd(skel_->progs.xdp_filter);
    if (fd < 0) {
        std::cerr << "Failed to get XDP program fd" << std::endl;
        return false;
    }

    int err = bpf_xdp_attach(ifindex_, fd, XDP_FLAGS_SKB_MODE, nullptr);
    if (err) {
        std::cerr << "Failed to attach XDP program: " << err << std::endl;
        std::cerr << "Trying driver mode..." << std::endl;
        err = bpf_xdp_attach(ifindex_, fd, XDP_FLAGS_DRV_MODE, nullptr);
        if (err) {
            std::cerr << "Failed to attach XDP in driver mode: " << err << std::endl;
            return false;
        }
    }

    attached_ = true;
    return enable();
}

void XDPManager::detach() {
    if (attached_ && ifindex_ > 0) {
        disable();
        int err = bpf_xdp_detach(ifindex_, 0, nullptr);
        if (err) {
            std::cerr << "Failed to detach XDP: " << err << std::endl;
        }
        attached_ = false;
    }
}

int XDPManager::get_drop_list_fd() const {
    if (!skel_) return -1;
    return bpf_map__fd(skel_->maps.xdp_drop_list);
}

bool XDPManager::add_drop_entry(uint32_t ip, uint16_t port, uint8_t protocol) {
    if (!skel_) return false;

    struct network_tuple key = {};
    key.ip = ip;
    key.port = port;
    key.protocol = protocol;

    int fd = bpf_map__fd(skel_->maps.xdp_drop_list);
    if (fd < 0) return false;

    struct xdp_drop_entry entry = {};
    entry.active = 1;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    entry.add_timestamp = (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
    entry.hit_count = 0;

    int err = bpf_map_update_elem(fd, &key, &entry, BPF_ANY);
    if (err) {
        std::cerr << "Failed to add XDP drop entry: " << err << std::endl;
        return false;
    }
    return true;
}

bool XDPManager::remove_drop_entry(uint32_t ip, uint16_t port, uint8_t protocol) {
    if (!skel_) return false;

    struct network_tuple key = {};
    key.ip = ip;
    key.port = port;
    key.protocol = protocol;

    int fd = bpf_map__fd(skel_->maps.xdp_drop_list);
    if (fd < 0) return false;

    int err = bpf_map_delete_elem(fd, &key);
    if (err && err != -ENOENT) {
        std::cerr << "Failed to remove XDP drop entry: " << err << std::endl;
        return false;
    }
    return true;
}

bool XDPManager::clear_drop_list() {
    if (!skel_) return false;

    int fd = bpf_map__fd(skel_->maps.xdp_drop_list);
    if (fd < 0) return false;

    struct network_tuple key = {};
    struct network_tuple prev_key = {};
    int err = bpf_map_get_next_key(fd, nullptr, &key);
    while (!err) {
        prev_key = key;
        err = bpf_map_get_next_key(fd, &prev_key, &key);
        bpf_map_delete_elem(fd, &prev_key);
    }

    return true;
}

bool XDPManager::enable() {
    if (!skel_) return false;

    int fd = bpf_map__fd(skel_->maps.xdp_enabled);
    if (fd < 0) return false;

    uint32_t key = 0;
    uint32_t value = 1;
    int err = bpf_map_update_elem(fd, &key, &value, BPF_ANY);
    if (err) {
        std::cerr << "Failed to enable XDP filter: " << err << std::endl;
        return false;
    }

    enabled_ = true;
    return true;
}

bool XDPManager::disable() {
    if (!skel_) return false;

    int fd = bpf_map__fd(skel_->maps.xdp_enabled);
    if (fd < 0) return false;

    uint32_t key = 0;
    uint32_t value = 0;
    int err = bpf_map_update_elem(fd, &key, &value, BPF_ANY);
    if (err) {
        std::cerr << "Failed to disable XDP filter: " << err << std::endl;
        return false;
    }

    enabled_ = false;
    return true;
}

bool XDPManager::get_stats(xdp_stats& stats) {
    if (!skel_) return false;

    std::memset(&stats, 0, sizeof(stats));
    int fd = bpf_map__fd(skel_->maps.xdp_stats);
    if (fd < 0) return false;

    int num_cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (num_cpus < 1) num_cpus = 1;

    uint32_t key = 0;
    for (int i = 0; i < num_cpus; i++) {
        struct xdp_stats_event cpu_stats = {};
        int err = bpf_map_lookup_elem_percpu(fd, &key, &cpu_stats, i);
        if (!err) {
            stats.rx_count += cpu_stats.xdp_rx_count;
            stats.drop_count += cpu_stats.xdp_drop_count;
            stats.pass_count += cpu_stats.xdp_pass_count;
            stats.tx_count += cpu_stats.xdp_tx_count;
            stats.redirect_count += cpu_stats.xdp_redirect_count;
        }
    }

    return true;
}
