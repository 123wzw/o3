# eBPF Security Probe

高性能 Linux 安全监控和拦截系统，基于 eBPF 技术构建，适用于 Linux Kernel 5.x+。

## 性能优化特性 (v2.0)

### 内核态优化

1. **LRU Hash Map** - 使用 LRU 哈希表替代普通哈希表，减少锁竞争，提高查找效率
2. **Bloom Filter 预过滤** - 在执行昂贵的哈希表查找前，使用布隆过滤器快速判断，减少 90%+ 的无效查找
3. **Per-CPU 统计计数器** - 每个 CPU 独立计数，避免原子操作开销
4. **BPF_RB_NO_WAKEUP** - 批量模式减少软中断，仅在统计上报时强制唤醒
5. **环形缓冲区扩容** - 从 256KB 扩容到 8MB，减少内核态丢包
6. **事件采样机制** - 支持按比例采样，高并发下可配置降低事件量
7. **内核态过滤** - 过滤回环地址、私有网段等不需要监控的流量
8. **参数抓取优化** - argv 参数从 16 个减少到 8 个，减少内存拷贝

### 用户态优化

1. **多线程架构**
   - 主线程：BPF 事件轮询
   - 事件接收线程：批量处理事件队列
   - 监控线程：性能指标采集和日志输出
   - YARA 扫描线程池：并行执行规则匹配

2. **无锁队列 (Lock-Free Queue)** - SPSC 无锁环形缓冲区，避免线程上下文切换开销

3. **批量处理** - 默认 256 事件/批，减少函数调用开销

4. **多 YARA 引擎实例** - 每个扫描线程独立的 YARA 引擎，无锁竞争

5. **背压机制** - 队列负载超过阈值时自动丢弃新事件，保护系统稳定性

6. **详细性能统计** - 每秒事件处理率、丢包率、YARA 扫描数等实时监控

## 架构

```
┌───────────────────────────────────────────────────────────────────┐
│                         User Space                                │
│  ┌────────────────────────────────────────────────────────────┐   │
│  │  Main Thread (BPF Poll)                                    │   │
│  │  ────────────────────────────────────────────────────────  │   │
│  │  ring_buffer__poll() → handle_event → LockFreeQueue        │   │
│  └─────────────────────────────┬──────────────────────────────┘   │
│                                │                                  │
│  ┌─────────────────────────────▼──────────────────────────────┐   │
│  │  Event Receiver Thread                                     │   │
│  │  ────────────────────────────────────────────────────────  │   │
│  │  pop_bulk(256) → process_batch → YARA Task Queue           │   │
│  └─────────────────────────────┬──────────────────────────────┘   │
│                                │                                  │
│  ┌─────────────────────────────▼──────────────────────────────┐   │
│  │  YARA Thread Pool (N threads)                              │   │
│  │  ────────────────────────────────────────────────────────  │   │
│  │  Thread 1: scan_string() → match → block_process()        │   │
│  │  Thread 2: scan_string() → match → block_process()        │   │
│  │  ...                                                       │   │
│  └────────────────────────────────────────────────────────────┘   │
│                                │                                  │
│  ┌─────────────────────────────▼──────────────────────────────┐   │
│  │  Monitor Thread (10s interval)                             │   │
│  │  ────────────────────────────────────────────────────────  │   │
│  │  Perf Stats → queue_load, recv_rate, proc_rate, drops     │   │
│  └────────────────────────────────────────────────────────────┘   │
└────────────────────────────────┬──────────────────────────────────┘
                                 │
┌────────────────────────────────▼──────────────────────────────────┐
│                         Kernel Space                               │
│  ┌──────────────┐  ┌──────────────┐  ┌─────────────────┐        │
│  │ execve TP    │  │ tcp_connect  │  │  udp_sendmsg    │        │
│  └──────┬───────┘  └──────┬───────┘  └────────┬────────┘        │
│         │                  │                    │                 │
│  ┌──────▼──────────────────▼────────────────────▼───────┐        │
│  │              BPF Programs + Maps                      │        │
│  │  • Bloom Filter (fast path check)                    │        │
│  │  • LRU Hash (blocked_pids)                           │        │
│  │  • Per-CPU Stats (no atomic ops)                     │        │
│  │  • Filter Config (runtime adjustable)                │        │
│  └──────────────────────────┬───────────────────────────┘        │
│                             │                                    │
│  ┌──────────────────────────▼───────────────────────────┐        │
│  │              Perf Ring Buffer (8MB)                  │        │
│  │  • BPF_F_RB_NO_WAKEUP (reduce softirq)               │        │
│  └──────────────────────────────────────────────────────┘        │
└──────────────────────────────────────────────────────────────────┘
```

## 功能特性

- **进程执行监控**: 通过 tracepoint 挂钩 `execve` 系统调用
- **网络连接监控**: 通过 kprobes 跟踪 TCP/UDP 连接
- **Perf Ring Buffer**: 内核态到用户态的高性能事件传输
- **YARA 规则匹配**: 恶意行为模式检测
- **进程阻断**: 通过 `bpf_prog_test_run` 实时终止恶意进程
- **容器感知**: 支持在容器环境中运行
- **高并发优化**: 针对高负载场景的深度性能优化

## 前置依赖

- Linux Kernel 5.4+ (支持 BPF 和 BPF Type Format)
- clang/LLVM 11+ (用于 BPF 编译)
- libbpf-dev
- libyara-dev
- bpftool
- Linux 内核头文件

### Ubuntu/Debian 安装依赖

```bash
sudo apt-get update
sudo apt-get install -y clang llvm libbpf-dev libyara-dev \
    bpftool linux-headers-$(uname -r) build-essential
```

## 编译

```bash
make
```

编译输出位于 `build/` 目录。

## 使用

### 基本运行

```bash
# 使用默认规则目录
sudo ./build/security-probe

# 指定自定义规则路径
sudo ./build/security-probe --rules ./rules

# 输出日志到文件
sudo ./build/security-probe --log /var/log/security-probe.log
```

### 高并发场景优化配置

```bash
# 推荐生产环境配置（高并发场景）
sudo ./build/security-probe \
    --threads 8 \           # 8个工作线程
    --batch 512 \           # 512事件/批
    --queue 262144 \        # 256K 队列容量
    --sample-exec 2 \       # execve 采样率 1/2
    --sample-conn 5 \       # connect 采样率 1/5
    --filter-private \      # 过滤私有网段
    --backoff 70            # 70% 负载触发背压
```

### 全部命令行选项

```bash
./build/security-probe --help

Usage: ./build/security-probe [options]
Options:
  --rules <path>        YARA 规则路径 (默认: ./rules)
  --log <file>          日志文件路径 (默认: 标准输出)
  --threads <num>       工作线程数 (默认: 自动检测 CPU 核心数)
  --batch <size>        批量处理大小 (默认: 256)
  --queue <size>        队列容量 (默认: 131072, 必须为 2 的幂)
  --sample-exec <rate>  execve 采样率 1/N (默认: 1, 全采样)
  --sample-conn <rate>  connect 采样率 1/N (默认: 1, 全采样)
  --no-filter-loopback  不过滤回环地址连接
  --filter-private      过滤私有网段连接 (10.x, 172.16-31.x, 192.168.x)
  --backoff <pct>       背压阈值百分比 (默认: 80)
  --help                显示帮助信息
```

## 性能调优指南

### 1. 高并发场景 (每秒事件 > 100k)

```bash
sudo ./build/security-probe \
    --threads $(nproc) \
    --batch 1024 \
    --queue 524288 \
    --sample-exec 10 \
    --sample-conn 20 \
    --filter-private \
    --backoff 60
```

### 2. 中等负载场景 (每秒事件 10k-100k)

```bash
sudo ./build/security-probe \
    --threads $(($(nproc)/2)) \
    --batch 256 \
    --queue 131072 \
    --sample-exec 2 \
    --sample-conn 5
```

### 3. 低负载场景 (精确监控)

```bash
sudo ./build/security-probe \
    --threads 4 \
    --batch 64 \
    --queue 65536
```

### 监控指标解读

每 10 秒输出性能统计:

```
PERF STATS: queue_load=45.2% recv_rate=85432/s proc_rate=84921/s 
            dropped=0 yara_scans=125432 yara_matches=3 blocks=2 
            kernel_execve=452341 kernel_connect=1234567 
            kernel_dropped=0 ringbuf_dropped=0
```

- **queue_load**: 队列负载百分比，持续 >80% 需考虑增加线程或采样
- **recv_rate**: 内核态事件接收速率
- **proc_rate**: 用户态事件处理速率
- **dropped**: 因背压丢弃的事件数
- **ringbuf_dropped**: 内核环形缓冲区满导致的丢包，需增大 buffer 或采样

## 项目结构

```
.
├── Makefile                    # 构建配置
├── README.md                   # 本文档
├── include/                    # 头文件目录
│   ├── events.h               # 内核-用户态共享事件结构
│   ├── security_probe.h       # 主探针类 (含多线程架构)
│   ├── bpf_wrapper.h          # BPF 包装器
│   ├── yara_engine.h          # YARA 引擎
│   ├── logger.h               # 日志模块
│   ├── lockfree_queue.h       # 无锁队列 (SPSC)
│   └── thread_pool.h          # 线程池工具
├── src/
│   ├── bpf/
│   │   └── security_probe.bpf.c  # BPF 内核代码 (含优化)
│   └── user/
│       ├── security_probe.cpp    # 主守护进程 (多线程优化)
│       ├── bpf_wrapper.cpp       # BPF 包装器实现
│       ├── yara_engine.cpp       # YARA 引擎实现
│       └── logger.cpp            # 日志实现
├── rules/                      # YARA 规则目录
│   ├── malicious_executables.yar
│   └── suspicious_connections.yar
└── build/                      # 构建输出目录
```

## 事件类型

### Execve 事件

- PID/TGID (线程/进程 ID)
- UID (用户 ID)
- 进程名 (comm)
- 可执行文件路径
- 命令行参数 (前 8 个)

### Connect 事件

- PID/TGID
- UID
- 进程名
- 协议 (TCP/UDP)
- 源 IP/端口
- 目标 IP/端口

### Stats 事件 (每秒上报)

- execve 事件计数
- connect 事件计数
- 内核态丢包计数
- 环形缓冲区丢包计数
- 阻断进程计数

## 进程阻断机制

检测到恶意行为时:

1. 用户态将目标 PID 写入 `block_signal` BPF Array Map
2. 调用 `bpf_prog_test_run` 触发内核阻断程序
3. 内核将 PID 加入 Bloom Filter 和 LRU Hash Map
4. 被阻断 PID 下一次调用 execve 时，Bloom Filter 快速命中 → Hash 确认 → 发送 SIGKILL

**Bloom Filter 优势**: O(1) 时间复杂度，无锁，减少 90%+ 的 Hash 查找

## YARA 规则

规则文件位于 `rules/` 目录，支持:

- `malicious_executables.yar` - 恶意程序和命令检测
- `suspicious_connections.yar` - 可疑网络连接检测

可根据需要添加自定义规则。

## 安全注意事项

- 需要 root 权限运行
- BPF 程序由内核验证器确保安全
- 事件通过 Perf Ring Buffer 传输 (非阻塞)
- YARA 扫描在用户态执行，不影响内核性能
- 背压机制确保用户态过载时保护系统稳定性

## License

Dual BSD/GPL
