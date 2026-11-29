#pragma once

/*
 * 这个文件内核态和用户态都要引用，所以不能包含
 * （1）C/C++ 标准库，因为这种头文件只有用户态能用
 * （2）bpf 头文件，因为这种头文件只有内核态能用
 *
 * 最终这里只能使用基础数据类型
 */

// clang-format off
#include "src/ebpf/ebpf_common.h"
#include "src/ebpf/ebpf_ringbuf.h"
// clang-format on

#define MAX_ARGS_CNT 10

// 这个值表示单条内核态日志宏 KLOG() 中第二个参数 "格式化字符串" 的长度
// 因为内核态解析日志时会用到 #pragma unroll 来迭代处理格式化字符串，128 对 BPF verifier 比较友好
// 另外也考虑到下面 log_event 的长度（不带 msg 数组约 96B），这个结构需要丢到 ringbuf 中，
// 目前 ringbuf（参考 hebpf_ringbuf）固定 256KB，msg 数组选取 128 约 224B，
// 表示 ringbuf 这个 MPSC 对象可以放置约 1100 个内核日志
#define MAX_LOG_MSG 128
#define MAX_LOG_FILE 32

#ifdef __cplusplus
extern "C" {
#endif

struct log_event {
  ringbuf_comm_hdr_t hdr;      // 公共 ringbuf 首部
  uint16_t level;              // 日志等级
  uint64_t args[MAX_ARGS_CNT]; // 日志参数
  uint16_t msg_len;            // 格式化字符串长度
  char msg[MAX_LOG_MSG];       // 格式化字符串
  uint32_t line;               // 内核日志调用点行号
  char file[MAX_LOG_FILE];     // 内核态文件名
  uint16_t file_len;           // 内核态文件名长度
};

#ifdef __cplusplus
}
#endif

// TODO: 对应日志对象的等级不应该手动设置，应该跟根据日志等级自动设置

#define KLOG_LEVEL_TRACE 0
#define KLOG_LEVEL_DEBUG 1
#define KLOG_LEVEL_INFO 2
#define KLOG_LEVEL_WARN 3
#define KLOG_LEVEL_ERROR 4
#define KLOG_LEVEL_CRITICAL 5
#define KLOG_LEVEL_OFF 6
