#pragma once

// clang-format off
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "ebpf_ringbuf.h"
// clang-format on

#ifdef __cplusplus
extern "C" {
#endif

// MPSC 队列，内核态生产，用户态消费
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, RINGBUF_SIZE);
  __uint(pinning, LIBBPF_PIN_BY_NAME); // 声明为 pinning
} hebpf_ringbuf SEC(".maps");

#ifdef __cplusplus
}
#endif
