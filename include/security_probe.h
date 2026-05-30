#ifndef SECURITY_PROBE_H
#define SECURITY_PROBE_H

#include <string>
#include <memory>
#include <functional>
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include "events.h"
#include "lockfree_queue.h"

class Logger;
class YaraEngine;
class BPFWrapper;
class XDPManager;

struct alignas(64) PerformanceStats {
    std::atomic<uint64_t> events_received{0};
    std::atomic<uint64_t> events_processed{0};
    std::atomic<uint64_t> events_dropped{0};
    std::atomic<uint64_t> yara_scans{0};
    std::atomic<uint64_t> yara_matches{0};
    std::atomic<uint64_t> blocks_issued{0};
    std::atomic<uint64_t> kernel_execve_count{0};
    std::atomic<uint64_t> kernel_connect_count{0};
    std::atomic<uint64_t> kernel_dropped{0};
    std::atomic<uint64_t> kernel_ringbuf_dropped{0};
    std::atomic<uint64_t> last_stats_time{0};
};

struct ScanTask {
    char data[384];
    uint32_t pid;
    uint32_t event_type;
    char description[256];
};

class SecurityProbe {
public:
    SecurityProbe();
    ~SecurityProbe();

    struct Config {
        std::string rules_path = "./rules";
        std::string log_file = "";
        std::string xdp_interface = "";
        size_t worker_threads = 0;
        size_t queue_capacity = 131072;
        size_t batch_size = 256;
        bool enable_sampling = false;
        uint32_t execve_sample_rate = 1;
        uint32_t connect_sample_rate = 1;
        bool filter_loopback = true;
        bool filter_private_ip = false;
        uint32_t backoff_threshold = 80;
        bool auto_xdp_block = true;
    };

    bool init(const Config& config);
    void run();
    void stop();

private:
    static int handle_event(void* ctx, void* data, size_t size);
    void event_receiver_thread();
    void process_batch(const std::vector<EventSlot>& batch);
    void process_execve_event(const execve_event* event);
    void process_connect_event(const connect_event* event);
    void process_stats_event(const stats_event* event);
    void block_process(uint32_t pid);
    void monitor_thread();
    void add_xdp_drop(uint32_t ip, uint16_t port, uint8_t protocol);
    void remove_xdp_drop(uint32_t ip, uint16_t port, uint8_t protocol);
    void clear_xdp_drop_list();

    Config config_;
    std::unique_ptr<Logger> logger_;
    std::vector<std::unique_ptr<YaraEngine>> yara_engines_;
    std::unique_ptr<BPFWrapper> bpf_wrapper_;
    std::unique_ptr<XDPManager> xdp_manager_;
    std::unique_ptr<MPSCQueue<EventSlot>> event_queue_;

    std::atomic<bool> running_{false};
    std::atomic<bool> backpressure_active_{false};

    std::thread receiver_thread_;
    std::thread monitor_thread_;

    PerformanceStats stats_;

    std::atomic<uint32_t> yara_enqueue_idx_{0};
    struct YaraWorker {
        std::unique_ptr<YaraEngine> engine;
        MPSCQueue<ScanTask>* task_queue;
        std::thread thread;
        std::atomic<bool> running{true};
        SecurityProbe* probe;
    };
    std::vector<std::unique_ptr<YaraWorker>> yara_workers_;
    std::vector<std::unique_ptr<MPSCQueue<ScanTask>>> yara_queues_;

    std::mutex block_mutex_;
};

#endif
