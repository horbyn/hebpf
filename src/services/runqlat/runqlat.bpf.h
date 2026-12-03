#pragma once

// clang-format off
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
// clang-format on

#define MAX_TASK_ENTRIES 10240

// 存储任务被唤醒的时间戳 (pid -> timestamp)
// 使用 LRU：任务频繁创建销毁时，普通 HASH 会被历史 PID 占满，
// 新任务的唤醒时间无法记录，延迟数据会被静默丢弃
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_TASK_ENTRIES);
  __type(key, __u32);   // PID
  __type(value, __u64); // 累计 CPU 纳秒数
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} hebpf_rq_cputime SEC(".maps");

// 存储被抢占进程的信息 (pid -> prev_pid)
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, MAX_TASK_ENTRIES);
  __type(key, __u32);
  __type(value, __u32);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} hebpf_rq_preempt SEC(".maps");

// 配置
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} hebpf_rq_config SEC(".maps");
