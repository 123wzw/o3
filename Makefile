CC := clang
CXX := g++
BPFTOOL := bpftool
ARCH := x86

KERNEL_HEADERS ?= /usr/src/linux-headers-$(shell uname -r)
LIBBPF_HEADERS ?= /usr/include/bpf

INCLUDES := -I./include -I$(KERNEL_HEADERS)/include -I$(LIBBPF_HEADERS)
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES)
USER_CXXFLAGS := -O2 -g -std=c++17 $(INCLUDES)
USER_LDFLAGS := -lbpf -lyara -lelf -lz

PROBE_BPF_SRC := src/bpf/security_probe.bpf.c
PROBE_BPF_OBJ := build/security_probe.bpf.o
PROBE_BPF_SKEL := build/security_probe.skel.h

XDP_BPF_SRC := src/bpf/xdp_filter.bpf.c
XDP_BPF_OBJ := build/xdp_filter.bpf.o
XDP_BPF_SKEL := build/xdp_filter.skel.h

USER_SRCS := $(wildcard src/user/*.cpp)
USER_OBJS := $(patsubst src/user/%.cpp,build/%.o,$(USER_SRCS))
USER_TARGET := build/security-probe

.PHONY: all clean bpf user xdp

all: bpf xdp user

bpf: $(PROBE_BPF_OBJ) $(PROBE_BPF_SKEL)

xdp: $(XDP_BPF_OBJ) $(XDP_BPF_SKEL)

$(PROBE_BPF_OBJ): $(PROBE_BPF_SRC) include/events.h
	$(CC) $(BPF_CFLAGS) -c $< -o $@

$(PROBE_BPF_SKEL): $(PROBE_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@

$(XDP_BPF_OBJ): $(XDP_BPF_SRC) include/events.h
	$(CC) $(BPF_CFLAGS) -c $< -o $@

$(XDP_BPF_SKEL): $(XDP_BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@

user: $(USER_TARGET)

$(USER_TARGET): $(USER_OBJS)
	$(CXX) $^ -o $@ $(USER_LDFLAGS)

build/%.o: src/user/%.cpp $(PROBE_BPF_SKEL) $(XDP_BPF_SKEL) include/events.h include/xdp_manager.h
	$(CXX) $(USER_CXXFLAGS) -c $< -o $@

clean:
	rm -rf build/*
