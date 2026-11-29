#pragma once

// clang-format off
#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "src/ebpf/ebpf_chain.h"
// clang-format on

#define HEBPF_TC_PKT_MAGIC 0x4845425046544331ULL

#define HEBPF_ETH_P_IP 0x0800
#define HEBPF_ETH_P_VLAN 0x8100
#define HEBPF_ETH_P_SVLAN 0x88a8

#define HEBPF_IPPROTO_TCP 6
#define HEBPF_IPPROTO_UDP 17
#define HEBPF_IPPROTO_IPIP 4
#define HEBPF_IPPROTO_IPV6 41
#define HEBPF_IPPROTO_GRE 47
#define HEBPF_IPPROTO_ESP 50
#define HEBPF_IPPROTO_AH 51

#define HEBPF_TCP_FLAG_SYN 0x02
#define HEBPF_TCP_FLAG_ACK 0x10
#define HEBPF_MAX_VLAN_TAGS 2

#define INDEX_TC_PARSE 0

#define HEBPF_IS_TUNNEL_PROTO(proto)                                                               \
  ((proto) == HEBPF_IPPROTO_IPIP || (proto) == HEBPF_IPPROTO_IPV6 ||                               \
   (proto) == HEBPF_IPPROTO_GRE || (proto) == HEBPF_IPPROTO_ESP || (proto) == HEBPF_IPPROTO_AH)

typedef struct tc_packet_meta {
  __u64 magic;   // 非零表示当前 CPU 上的解析结果对本包有效
  __u64 byte_rx; // 含 L2 首部、还原 GRO 后的接收字节数
  __u32 ifindex;
  __u32 segs;
  __u32 saddr; // 网络字节序
  __u32 daddr; // 网络字节序
  __u16 sport; // 网络字节序
  __u16 dport; // 网络字节序
  __u16 l2_len;
  __u16 l3_len;
  __u16 l4_len;
  __u8 l4_proto;
  __u8 tcp_flags;
  __u8 l4_valid;
} tc_packet_meta_t;

// 所有 TC ingress 程序共享同一份 pinned per-CPU map，仅作单包解析暂存
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, tc_packet_meta_t);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} hebpf_tc_meta SEC(".maps");

/**
 * @brief 读取当前包由 scheduler 解析好的元数据
 *
 * @return 元数据指针；解析失败或未被 scheduler 初始化时返回 NULL
 */
static __always_inline tc_packet_meta_t *hebpf_tc_packet_meta(void) {
  __u32 key = INDEX_TC_PARSE;
  tc_packet_meta_t *meta = bpf_map_lookup_elem(&hebpf_tc_meta, &key);
  if (meta == NULL || meta->magic != HEBPF_TC_PKT_MAGIC) {
    return NULL;
  }
  return meta;
}

/**
 * @brief 在 TC ingress 每包只调用一次的解析函数
 *
 * @note TC ingress 的 skb->len 已包含 L2 首部（linear + paged data）
 * @note GRO 后 skb->len 只保留一份 L2/L3/L4 首部，因此补回 (segs - 1) 份首部长度
 * @note
 * @note
 * @note 当前支持范围：
 * @note   - Ethernet / VLAN（含被硬件剥离到 skb 元数据里的 VLAN tag）
 * @note   - IPv4，且非隧道协议
 * @note   - TCP / UDP 有完整的 L4 长度；其他非隧道协议在无 GRO 时按 l4_len = 0 计数
 * @note   - IPv6、隧道封装、IP 分片非首片且存在 GRO 的情况均判为不支持
 *
 * @param skb TC ingress 上下文
 * @return 写入 per-CPU map 后的元数据指针
 */
static __always_inline tc_packet_meta_t *hebpf_tc_packet_parse(struct __sk_buff *skb) {
  __u32 key = INDEX_TC_PARSE;
  tc_packet_meta_t *meta = bpf_map_lookup_elem(&hebpf_tc_meta, &key);
  if (meta == NULL) {
    return NULL;
  }

  // 只重置当前 CPU 上的单包暂存，防止上一包字段残留到本包；不是累计指标
  // 累计指标由后续尾调用负责，如果不存在后续程序则作废
  __builtin_memset(meta, 0, sizeof(*meta));
  meta->ifindex = skb->ifindex;
  meta->segs = skb->gso_segs ? skb->gso_segs : 1;
  meta->byte_rx = skb->len;

  void *data = (void *)(__u64)skb->data;
  void *data_end = (void *)(__u64)skb->data_end;

  struct ethhdr *eth = (struct ethhdr *)data;
  if ((void *)(eth + 1) > data_end) {
    goto fail;
  }

  __u16 proto = bpf_ntohs(eth->h_proto);
  __u32 off = sizeof(*eth);

#pragma unroll
  for (int i = 0; i < HEBPF_MAX_VLAN_TAGS; ++i) {
    if (proto == HEBPF_ETH_P_VLAN || proto == HEBPF_ETH_P_SVLAN) {
      __u16 *tag = (__u16 *)((void *)data + off);
      if ((void *)(tag + 2) > data_end) {
        goto fail;
      }
      proto = bpf_ntohs(tag[1]);
      off += 4;
    }
  }

  // 被硬件剥离的 VLAN tag 不在 data 中，但属于接收链路上的 L2 首部，需要补回
  __u16 l2_len = (__u16)off + (skb->vlan_present ? 4 : 0);
  if (proto != HEBPF_ETH_P_IP) {
    goto fail;
  }

  struct iphdr *ip = (struct iphdr *)((void *)data + off);
  if ((void *)(ip + 1) > data_end) {
    goto fail;
  }
  __u8 ihl = ip->ihl;
  if (ihl < 5) {
    goto fail;
  }
  __u32 l3_len = (__u32)ihl * 4;
  if ((void *)ip + l3_len > data_end) {
    goto fail;
  }

  meta->l2_len = l2_len;
  meta->l3_len = (__u16)l3_len;
  meta->l4_proto = ip->protocol;
  meta->saddr = ip->saddr;
  meta->daddr = ip->daddr;

  if (HEBPF_IS_TUNNEL_PROTO(ip->protocol)) {
    goto fail;
  }

  // 非首片 IP 分片没有 L4 首部，无法还原 GRO 场景下被去掉的 L4 首部
  __u8 non_first_frag = (bpf_ntohs(ip->frag_off) & 0x1fff) != 0;

  if (ip->protocol == HEBPF_IPPROTO_TCP && !non_first_frag) {
    struct tcphdr *tcp = (struct tcphdr *)((void *)ip + l3_len);
    if ((void *)(tcp + 1) > data_end) {
      goto fail;
    }
    __u32 l4_len = (__u32)tcp->doff * 4;
    if (l4_len < sizeof(*tcp) || (void *)tcp + l4_len > data_end) {
      goto fail;
    }
    meta->l4_len = (__u16)l4_len;
    meta->tcp_flags = *((__u8 *)tcp + 13); // tcphdr 的 flags 字节偏移为 13
    meta->sport = tcp->source;
    meta->dport = tcp->dest;
    meta->l4_valid = 1;
  } else if (ip->protocol == HEBPF_IPPROTO_UDP && !non_first_frag) {
    struct udphdr *udp = (struct udphdr *)((void *)ip + l3_len);
    if ((void *)(udp + 1) > data_end) {
      goto fail;
    }
    meta->l4_len = (__u16)sizeof(*udp);
    meta->sport = udp->source;
    meta->dport = udp->dest;
    meta->l4_valid = 1;
  } else {
    // 其他非隧道协议：无 GRO 时仍计入 byte_rx / segs，但无法补回 L4 首部
    meta->l4_len = 0;
    meta->l4_valid = 0;
  }

  if (meta->segs > 1 && !meta->l4_valid) {
    goto fail;
  }
  if (meta->segs > 1) {
    meta->byte_rx =
        skb->len + ((__u64)(meta->segs - 1)) * ((__u64)meta->l2_len + meta->l3_len + meta->l4_len);
  }

  meta->magic = HEBPF_TC_PKT_MAGIC;
  return meta;

fail:
  meta->magic = 0;
  return meta;
}
