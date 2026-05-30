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

BPF_SRC := src/bpf/security_probe.bpf.c
BPF_OBJ := build/security_probe.bpf.o
BPF_SKEL := build/security_probe.skel.h

USER_SRCS := $(wildcard src/user/*.cpp)
USER_OBJS := $(patsubst src/user/%.cpp,build/%.o,$(USER_SRCS))
USER_TARGET := build/security-probe

.PHONY: all clean bpf user

all: bpf user

bpf: $(BPF_OBJ) $(BPF_SKEL)

$(BPF_OBJ): $(BPF_SRC) include/events.h
	$(CC) $(BPF_CFLAGS) -c $< -o $@

$(BPF_SKEL): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $< > $@

user: $(USER_TARGET)

$(USER_TARGET): $(USER_OBJS)
	$(CXX) $^ -o $@ $(USER_LDFLAGS)

build/%.o: src/user/%.cpp $(BPF_SKEL) include/events.h
	$(CXX) $(USER_CXXFLAGS) -c $< -o $@

clean:
	rm -rf build/*
