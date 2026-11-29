#pragma once

// clang-format off
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "src/ebpf/ebpf_chain.h"
#include "src/ebpf/ebpf_ringbuf.bpf.h"
#include "klog.bpf.h"
// clang-format on

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 辅助函数：封装内核态日志结构体，发送日志结构体到 ring buffer
 *
 * @param level 日志等级
 * @param file 文件名
 * @param line 行号
 * @param msg 格式化参数
 * @param args 格式化参数
 */
static __always_inline void bpf_log_event_internal(uint16_t level, const char *file, uint32_t line,
                                                   const char *msg, uint64_t args[MAX_ARGS_CNT]) {
  uint16_t msg_len = 0;
#pragma unroll
  for (int i = 0; i < MAX_LOG_MSG - 1 && msg[i]; ++i) {
    ++msg_len;
  }

  struct log_event *loge = bpf_ringbuf_reserve(&hebpf_ringbuf, sizeof(struct log_event), 0);
  if (loge == NULL) {
    return;
  }

  loge->hdr.type = RINGBUFF_KLOG;
  loge->level = level;
  loge->line = line;

  uint16_t file_len = 0;
#pragma unroll
  for (int i = 0; i < MAX_LOG_FILE - 1 && file[i]; ++i) {
    ++file_len;
  }
  loge->file_len = file_len;

#pragma unroll
  for (int i = 0; i < MAX_LOG_FILE - 1; ++i) {
    if (i < file_len) {
      loge->file[i] = file[i];
    }
  }
  loge->file[file_len] = '\0';

  loge->msg_len = msg_len;

#pragma unroll
  for (int i = 0; i < msg_len; ++i) {
    loge->msg[i] = msg[i];
  }
  loge->msg[msg_len] = '\0';

#pragma unroll
  for (int i = 0; i < MAX_ARGS_CNT; ++i) {
    loge->args[i] = args[i];
  }

  bpf_ringbuf_submit(loge, 0);
}

#ifdef __cplusplus
}
#endif

/**
 * @brief 内核态日志宏
 *
 * @param level 日志等级（KLOG_LEVEL_*）
 * @param fmt 格式化字符串
 * @param ... 格式化参数
 */
#define KLOG(level, fmt, ...)                                                                      \
  do {                                                                                             \
    __u32 key = CONFIG_IDX_KLOG;                                                                   \
    __u64 *cfg = bpf_map_lookup_elem(&hebpf_config, &key);                                         \
    if (cfg != NULL && (level >= (__u32)(*cfg)) && (level < KLOG_LEVEL_OFF)) {                     \
      uint64_t _args[MAX_ARGS_CNT] = {__VA_OPT__(__VA_ARGS__, ) 0};                                \
      bpf_log_event_internal(level, __FILE__, __LINE__, fmt, _args);                               \
    }                                                                                              \
  } while (0)
