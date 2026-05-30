#include "security_probe.h"
#include "bpf_wrapper.h"
#include "yara_engine.h"
#include "logger.h"
#include "events.h"
#include <arpa/inet.h>
#include <sstream>
#include <signal.h>
#include <iostream>
#include <iomanip>
#include <cstring>
#include <algorithm>

static SecurityProbe* g_probe = nullptr;

static void signal_handler(int sig) {
    if (g_probe) {
        g_probe->stop();
    }
}

SecurityProbe::SecurityProbe()
    : logger_(std::make_unique<Logger>()),
      bpf_wrapper_(std::make_unique<BPFWrapper>()) {
}

SecurityProbe::~SecurityProbe() {
    stop();
}

bool SecurityProbe::init(const Config& config) {
    config_ = config;
    logger_->info("Initializing optimized security probe v3...");

    if (!config_.log_file.empty()) {
        logger_->set_log_file(config_.log_file);
    }

    size_t num_threads = config_.worker_threads;
    if (num_threads == 0) {
        num_threads = std::thread::hardware_concurrency();
    }
    if (num_threads < 2) num_threads = 2;

    event_queue_ = std::make_unique<MPSCQueue<EventSlot>>(config_.queue_capacity);
    logger_->info("MPSC queue created, capacity: " + std::to_string(config_.queue_capacity));

    if (!bpf_wrapper_->load()) {
        logger_->error("Failed to load BPF programs");
        return false;
    }
    logger_->info("BPF programs loaded");

    filter_config cfg = {};
    cfg.enable_sampling = config_.enable_sampling ? 1 : 0;
    cfg.execve_sample_rate = config_.execve_sample_rate;
    cfg.connect_sample_rate = config_.connect_sample_rate;
    cfg.filter_loopback = config_.filter_loopback ? 1 : 0;
    cfg.filter_private_ip = config_.filter_private_ip ? 1 : 0;
    bpf_wrapper_->update_filter_config(cfg);

    bpf_wrapper_->set_event_callback([this](const void* data, size_t size) {
        handle_event(this, const_cast<void*>(data), size);
    });

    if (!bpf_wrapper_->attach()) {
        logger_->error("Failed to attach BPF programs");
        return false;
    }
    logger_->info("BPF programs attached");

    size_t yara_count = std::max(size_t(2), num_threads / 2);
    logger_->info("Creating " + std::to_string(yara_count) + " YARA workers");

    for (size_t i = 0; i < yara_count; i++) {
        auto engine = std::make_unique<YaraEngine>();
        if (!engine->init() || !engine->load_rules(config_.rules_path)) {
            logger_->error("Failed to init YARA engine " + std::to_string(i));
            return false;
        }

        auto queue = std::make_unique<MPSCQueue<ScanTask>>(16384);
        MPSCQueue<ScanTask>* q_ptr = queue.get();
        yara_queues_.push_back(std::move(queue));

        auto worker = std::make_unique<YaraWorker>();
        worker->engine = std::move(engine);
        worker->task_queue = q_ptr;
        worker->probe = this;

        YaraWorker* w_ptr = worker.get();
        yara_workers_.push_back(std::move(worker));

        w_ptr->thread = std::thread([w_ptr]() {
            std::vector<ScanTask> batch;
            batch.reserve(64);
            YaraEngine* engine = w_ptr->engine.get();
            MPSCQueue<ScanTask>* q = w_ptr->task_queue;

            while (w_ptr->running.load(std::memory_order_relaxed)) {
                size_t count = q->pop_bulk(batch, 64);
                if (count > 0) {
                    for (const auto& task : batch) {
                        std::vector<YaraMatch> matches;
                        w_ptr->probe->stats_.yara_scans++;
                        if (engine->scan_string(std::string(task.data), matches) && !matches.empty()) {
                            w_ptr->probe->stats_.yara_matches++;
                            for (const auto& match : matches) {
                                std::string alert = std::string("MALICIOUS ") +
                                    (task.event_type == EVENT_TYPE_EXECVE ? "EXECVE" : "CONNECT") +
                                    " DETECTED: rule='" + match.rule_name +
                                    "' pid=" + std::to_string(task.pid) +
                                    " " + std::string(task.description);
                                w_ptr->probe->logger_->alert(alert);
                            }
                            w_ptr->probe->block_process(task.pid);
                        }
                    }
                } else {
                    std::this_thread::sleep_for(std::chrono::microseconds(500));
                }
            }

            size_t remaining = q->pop_bulk(batch, 64);
            while (remaining > 0) {
                for (const auto& task : batch) {
                    std::vector<YaraMatch> matches;
                    if (engine->scan_string(std::string(task.data), matches) && !matches.empty()) {
                        w_ptr->probe->block_process(task.pid);
                    }
                }
                remaining = q->pop_bulk(batch, 64);
            }
        });
    }

    return true;
}

int SecurityProbe::handle_event(void* ctx, void* data, size_t size) {
    SecurityProbe* probe = static_cast<SecurityProbe*>(ctx);
    if (!probe || !data) return 0;

    probe->stats_.events_received++;

    if (probe->backpressure_active_.load(std::memory_order_relaxed)) {
        probe->stats_.events_dropped++;
        return 0;
    }

    EventSlot slot(data, size);
    if (!probe->event_queue_->push(slot)) {
        probe->stats_.events_dropped++;
    }
    return 0;
}

void SecurityProbe::event_receiver_thread() {
    logger_->info("Event receiver thread started");

    std::vector<EventSlot> batch;
    batch.reserve(config_.batch_size);

    useconds_t sleep_us = 10;
    const useconds_t min_sleep = 1;
    const useconds_t max_sleep = 1000;

    while (running_) {
        size_t count = event_queue_->pop_bulk(batch, config_.batch_size);

        if (count > 0) {
            process_batch(batch);
            stats_.events_processed += count;

            if (sleep_us > min_sleep) {
                sleep_us = std::max(min_sleep, sleep_us / 2);
            }
        } else {
            std::this_thread::sleep_for(std::chrono::microseconds(sleep_us));
            if (sleep_us < max_sleep) {
                sleep_us = std::min(max_sleep, sleep_us + 10);
            }
        }

        float load = event_queue_->load_factor();
        float threshold = static_cast<float>(config_.backoff_threshold) / 100.0f;

        if (load > threshold && !backpressure_active_.load(std::memory_order_relaxed)) {
            backpressure_active_.store(true, std::memory_order_relaxed);
            logger_->warn("Backpressure ON, queue: " +
                          std::to_string(static_cast<int>(load * 100)) + "%");
        } else if (load < threshold * 0.5f && backpressure_active_.load(std::memory_order_relaxed)) {
            backpressure_active_.store(false, std::memory_order_relaxed);
            logger_->info("Backpressure OFF, queue: " +
                          std::to_string(static_cast<int>(load * 100)) + "%");
        }
    }

    size_t remaining = event_queue_->pop_bulk(batch, config_.batch_size);
    while (remaining > 0) {
        process_batch(batch);
        stats_.events_processed += remaining;
        remaining = event_queue_->pop_bulk(batch, config_.batch_size);
    }

    logger_->info("Event receiver thread stopped");
}

void SecurityProbe::process_batch(const std::vector<EventSlot>& batch) {
    for (const auto& slot : batch) {
        if (slot.size < sizeof(event_base))
            continue;

        switch (slot.base()->type) {
            case EVENT_TYPE_EXECVE:
                if (slot.size >= sizeof(execve_event))
                    process_execve_event(slot.execve());
                break;
            case EVENT_TYPE_CONNECT:
                if (slot.size >= sizeof(connect_event))
                    process_connect_event(slot.connect());
                break;
            case EVENT_TYPE_STATS:
                if (slot.size >= sizeof(stats_event))
                    process_stats_event(slot.stats());
                break;
        }
    }
}

void SecurityProbe::process_execve_event(const execve_event* event) {
    ScanTask task;
    std::memset(&task, 0, sizeof(task));

    std::snprintf(task.data, sizeof(task.data), "%s %s",
                  event->filename, event->argv);
    task.pid = event->base.pid;
    task.event_type = EVENT_TYPE_EXECVE;
    std::snprintf(task.description, sizeof(task.description),
                  "filename=%s", event->filename);

    uint32_t idx = yara_enqueue_idx_.fetch_add(1, std::memory_order_relaxed);
    size_t queue_idx = idx % yara_queues_.size();
    if (!yara_queues_[queue_idx]->push(task)) {
        stats_.events_dropped++;
    }
}

void SecurityProbe::process_connect_event(const connect_event* event) {
    ScanTask task;
    std::memset(&task, 0, sizeof(task));

    char dst_str[64];
    struct in_addr daddr;
    daddr.s_addr = htonl(event->daddr);
    inet_ntop(AF_INET, &daddr, dst_str, sizeof(dst_str));

    std::snprintf(task.data, sizeof(task.data), "%s:%u", dst_str, event->dport);
    task.pid = event->base.pid;
    task.event_type = EVENT_TYPE_CONNECT;
    std::snprintf(task.description, sizeof(task.description),
                  "dst=%s:%u proto=%s", dst_str, event->dport,
                  event->protocol == 6 ? "TCP" : "UDP");

    uint32_t idx = yara_enqueue_idx_.fetch_add(1, std::memory_order_relaxed);
    size_t queue_idx = idx % yara_queues_.size();
    if (!yara_queues_[queue_idx]->push(task)) {
        stats_.events_dropped++;
    }
}

void SecurityProbe::process_stats_event(const stats_event* event) {
    stats_.kernel_execve_count.store(event->execve_count, std::memory_order_relaxed);
    stats_.kernel_connect_count.store(event->connect_count, std::memory_order_relaxed);
    stats_.kernel_dropped.store(event->execve_dropped + event->connect_dropped,
                                std::memory_order_relaxed);
    stats_.kernel_ringbuf_dropped.store(event->ringbuf_dropped, std::memory_order_relaxed);
}

void SecurityProbe::block_process(uint32_t pid) {
    std::lock_guard<std::mutex> lock(block_mutex_);
    stats_.blocks_issued++;
    logger_->warn("Blocking PID: " + std::to_string(pid));

    if (!bpf_wrapper_->send_block_signal(pid)) {
        logger_->error("Failed to block PID: " + std::to_string(pid));
    }
}

void SecurityProbe::monitor_thread() {
    logger_->info("Monitor thread started");

    uint64_t last_processed = 0;
    uint64_t last_received = 0;
    auto last_time = std::chrono::steady_clock::now();

    while (running_) {
        std::this_thread::sleep_for(std::chrono::seconds(10));

        auto now = std::chrono::steady_clock::now();
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - last_time).count();
        if (elapsed < 1) elapsed = 1;

        uint64_t cur_proc = stats_.events_processed.load(std::memory_order_relaxed);
        uint64_t cur_recv = stats_.events_received.load(std::memory_order_relaxed);
        uint64_t cur_drop = stats_.events_dropped.load(std::memory_order_relaxed);

        double proc_rate = static_cast<double>(cur_proc - last_processed) / elapsed;
        double recv_rate = static_cast<double>(cur_recv - last_received) / elapsed;

        std::stringstream ss;
        ss << "PERF: queue=" << std::fixed << std::setprecision(0)
           << (event_queue_->load_factor() * 100) << "% "
           << "recv=" << std::setprecision(0) << recv_rate << "/s "
           << "proc=" << proc_rate << "/s "
           << "drop=" << cur_drop << " "
           << "yara=" << stats_.yara_scans.load(std::memory_order_relaxed) << " "
           << "match=" << stats_.yara_matches.load(std::memory_order_relaxed) << " "
           << "block=" << stats_.blocks_issued.load(std::memory_order_relaxed) << " "
           << "kern_exec=" << stats_.kernel_execve_count.load(std::memory_order_relaxed) << " "
           << "kern_conn=" << stats_.kernel_connect_count.load(std::memory_order_relaxed) << " "
           << "kern_drop=" << stats_.kernel_dropped.load(std::memory_order_relaxed) << " "
           << "rb_drop=" << stats_.kernel_ringbuf_dropped.load(std::memory_order_relaxed);
        logger_->info(ss.str());

        last_processed = cur_proc;
        last_received = cur_recv;
        last_time = now;
    }

    logger_->info("Monitor thread stopped");
}

void SecurityProbe::run() {
    running_ = true;

    receiver_thread_ = std::thread(&SecurityProbe::event_receiver_thread, this);
    monitor_thread_ = std::thread(&SecurityProbe::monitor_thread, this);

    logger_->info("Security probe running (v3 optimized)...");

    while (running_) {
        bpf_wrapper_->poll_events(50);
    }

    receiver_thread_.join();
    monitor_thread_.join();

    for (auto& worker : yara_workers_) {
        worker->running.store(false, std::memory_order_relaxed);
    }
    for (auto& worker : yara_workers_) {
        if (worker->thread.joinable())
            worker->thread.join();
    }
    yara_workers_.clear();
    yara_queues_.clear();
}

void SecurityProbe::stop() {
    if (!running_.exchange(false)) {
        return;
    }
    logger_->info("Stopping security probe...");
}

int main(int argc, char** argv) {
    SecurityProbe::Config config;

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg == "--rules" && i + 1 < argc) {
            config.rules_path = argv[++i];
        } else if (arg == "--log" && i + 1 < argc) {
            config.log_file = argv[++i];
        } else if (arg == "--threads" && i + 1 < argc) {
            config.worker_threads = std::stoul(argv[++i]);
        } else if (arg == "--batch" && i + 1 < argc) {
            config.batch_size = std::stoul(argv[++i]);
        } else if (arg == "--queue" && i + 1 < argc) {
            config.queue_capacity = std::stoul(argv[++i]);
        } else if (arg == "--sample-exec" && i + 1 < argc) {
            config.enable_sampling = true;
            config.execve_sample_rate = std::stoul(argv[++i]);
        } else if (arg == "--sample-conn" && i + 1 < argc) {
            config.enable_sampling = true;
            config.connect_sample_rate = std::stoul(argv[++i]);
        } else if (arg == "--no-filter-loopback") {
            config.filter_loopback = false;
        } else if (arg == "--filter-private") {
            config.filter_private_ip = true;
        } else if (arg == "--backoff" && i + 1 < argc) {
            config.backoff_threshold = std::stoul(argv[++i]);
        } else if (arg == "--help") {
            std::cout << "Usage: " << argv[0] << " [options]\n"
                      << "Options:\n"
                      << "  --rules <path>        YARA rules path\n"
                      << "  --log <file>          Log file path\n"
                      << "  --threads <num>       Worker threads (auto)\n"
                      << "  --batch <size>        Batch size (256)\n"
                      << "  --queue <size>        Queue capacity (131072)\n"
                      << "  --sample-exec <rate>  Execve sample rate\n"
                      << "  --sample-conn <rate>  Connect sample rate\n"
                      << "  --no-filter-loopback  Don't filter loopback\n"
                      << "  --filter-private      Filter private IPs\n"
                      << "  --backoff <pct>       Backpressure threshold\n"
                      << "  --help                Show help\n";
            return 0;
        }
    }

    SecurityProbe probe;
    g_probe = &probe;

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    if (!probe.init(config)) {
        std::cerr << "Failed to initialize security probe" << std::endl;
        return 1;
    }

    probe.run();

    std::cout << "Security probe stopped" << std::endl;
    return 0;
}
