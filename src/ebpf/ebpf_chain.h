#pragma once

// clang-format off
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "ebpf_common.h"
// clang-format on

#ifndef THIS_ID
#error "THIS_ID must be defined"
#endif

// 内核态程序数组，用于尾调用
// 每个 HookType 一个 prog array，由 X-Macro 实现
#define HEBPF_X_DEFINE_PROG_ARRAY(hook, short_name)                                                \
  struct {                                                                                         \
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);                                                         \
    __uint(max_entries, MAX_CHAIN_PROGS);                                                          \
    __type(key, __u32);                                                                            \
    __type(value, __u32);                                                                          \
    __uint(pinning, LIBBPF_PIN_BY_NAME);                                                           \
  } HEBPF_PP_CAT2(hebpf_pa_, short_name) SEC(".maps");

HEBPF_PROG_ARRAY_HOOKS(HEBPF_X_DEFINE_PROG_ARRAY)

#undef HEBPF_X_DEFINE_PROG_ARRAY

// 内核态哈希表，运行时标识映射程序数组下标
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, MAX_CHAIN_PROGS);
  __type(key, __u64);
  __type(value, __u32);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} hebpf_idhash SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, MAX_CONFIG_ENTRIES);
  __type(key, __u32);
  __type(value, __u64);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} hebpf_config SEC(".maps");

#define CHAIN_NEXT(ctx, hook, other_id)                                                            \
  do {                                                                                             \
    __u64 key = CHAIN_KEY(hook, other_id, THIS_ID);                                                \
    __u32 *idx = bpf_map_lookup_elem(&hebpf_idhash, &key);                                         \
    if (idx) {                                                                                     \
      __u32 next = *idx + 1;                                                                       \
      if (next < MAX_CHAIN_PROGS) {                                                                \
        bpf_tail_call(ctx, &HEBPF_PROG_ARRAY(hook), next);                                         \
      }                                                                                            \
    }                                                                                              \
  } while (0)
