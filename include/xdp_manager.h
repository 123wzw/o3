#ifndef XDP_MANAGER_H
#define XDP_MANAGER_H

#include <string>
#include <cstdint>
#include <bpf/libbpf.h>
#include "events.h"

struct xdp_stats {
    uint64_t rx_count;
    uint64_t drop_count;
    uint64_t pass_count;
    uint64_t tx_count;
    uint64_t redirect_count;
};

class XDPManager {
public:
    XDPManager();
    ~XDPManager();

    bool init(const std::string& interface);
    bool attach();
    void detach();
    bool add_drop_entry(uint32_t ip, uint16_t port, uint8_t protocol);
    bool remove_drop_entry(uint32_t ip, uint16_t port, uint8_t protocol);
    bool clear_drop_list();
    bool get_stats(xdp_stats& stats);
    bool enable();
    bool disable();
    bool is_enabled() const { return enabled_; }
    int get_drop_list_fd() const;

private:
    struct xdp_filter_bpf* skel_ = nullptr;
    std::string interface_;
    int ifindex_ = -1;
    bool attached_ = false;
    bool enabled_ = false;
};

#endif
