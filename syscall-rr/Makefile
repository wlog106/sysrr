BPFTOOL   ?= /usr/sbin/bpftool
CLANG     ?= clang
ARCH      := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
MULTIARCH := $(shell $(CC) -print-multiarch)
BPF_CFLAGS := -g -O2 -target bpf -mcpu=v3 -D__TARGET_ARCH_$(ARCH) -I/usr/include/$(MULTIARCH) -Wno-gnu-variable-sized-type-not-at-end
CFLAGS    ?= -g -O2 -Wall
LIBBPF    := $(shell pkg-config --libs libbpf)

APPS  := sysrr sysrr_dump sysrr_replay
BENCH := bench/raw_sysrr

TARGETS := $(addprefix tests/targets/, ckpt_target sigckpt_target mpmt_target sigext_target net_target file_target \
	   reexec_target sigsync_target pool_target race_target mt_target fd_target sc_target fork_target thread_target \
	   signal_target exit_target rand_target crash_target queue_race_target)

all: $(APPS) $(BENCH) $(TARGETS)

../vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

%.bpf.o: %.bpf.c ../vmlinux.h sysrr.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

%.skel.h: %.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

syscall_names.h: /usr/include/$(MULTIARCH)/asm/unistd_64.h
	awk '/^#define __NR_/ { sub("__NR_", "", $$2); printf "[%s] = \"%s\",\n", $$3, $$2 }' $< > $@

sysrr: sysrr.c sysrr.skel.h sysrr.h podman_pid.h
	$(CC) $(CFLAGS) $< -o $@ $(LIBBPF)

sysrr_dump: sysrr_dump.c sysrr.h syscall_names.h
	$(CC) $(CFLAGS) $< -o $@

sysrr_replay: sysrr_replay.c sysrr.h syscall_names.h podman_pid.h
	$(CC) $(CFLAGS) $< -o $@

bench/raw_sysrr: bench/raw_sysrr.c bench/raw_sysrr.skel.h
	$(CC) $(CFLAGS) $< -o $@ $(LIBBPF)

$(TARGETS): %: %.c
	$(CC) $(CFLAGS) -pthread $< -o $@ -lrt

clean:
	rm -f *.bpf.o *.skel.h bench/*.bpf.o bench/*.skel.h syscall_names.h $(APPS) $(BENCH) $(TARGETS)

.PHONY: all clean
.SECONDARY:
