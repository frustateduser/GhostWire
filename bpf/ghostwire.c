// File: bpf/ghostwire.c (UPDATED)
//go:build ignore

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char __license[] SEC("license") = "Dual MIT/GPL";

// Maximum length for the command name
#define TASK_COMM_LEN 16 

// Data structure to send from kernel to user space
struct event {
    u32 pid;
    char comm[TASK_COMM_LEN];
};

// Map to send data to User Space
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} events SEC(".maps");

// Hook into execve (command execution)
SEC("kprobe/sys_execve")
int kprobe_execve(struct pt_regs *ctx) {
    struct event data = {};
    
    // 1. Get PID
    data.pid = bpf_get_current_pid_tgid() >> 32;

    // 2. Get command name (like 'bash', 'ls', 'sudo')
    bpf_get_current_comm(&data.comm, sizeof(data.comm));

    // 3. Send the full struct to the User Space program
    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &data, sizeof(data));

    return 0;
}