#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#define RINGBUF_SIZE (256 * 1024) // 256 KB
#define RINGBUF_NAME "hebpf_ringbuf"

/**
 * @brief 内核态 / 用户态共享的事件定义，ringbuf 根据事件类型将数据分发到不同 eBPF 程序
 *
 */
enum : unsigned char { RINGBUFF_NONE = 0, RINGBUFF_KLOG, RINGBUFF_RUNQLAT, RINGBUFF_IOTRACE };

/**
 * @brief 内核态推送 ringbuf 的数据首部
 *
 */
typedef struct ringbuf_comm_hdr {
  unsigned int type; // 事件类型
} ringbuf_comm_hdr_t;

#ifdef __cplusplus
}
#endif
