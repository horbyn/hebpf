// clang-format off
#include "src/ebpf/tc_packet.bpf.h"
#include "src/services/klog/klog_helpers.bpf.h"
#include "traffic_comm.h"
// clang-format on

#define TC_ACT_OK 0

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
  __uint(max_entries, 64); // 最多支持的网卡数量
  __type(key, __u32);      // 以网卡索引为 key
  __type(value, traffic_counts_t);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} hebpf_traffic SEC(".maps");

SEC("tc")
int hebpf_traffic_tc_ingress(struct __sk_buff *skb) {
  tc_packet_meta_t *meta = hebpf_tc_packet_meta();
  if (meta != NULL) {
    __u32 ifindex = meta->ifindex;
    traffic_counts_t *counts = bpf_map_lookup_elem(&hebpf_traffic, &ifindex);

    if (counts == NULL) {
      traffic_counts_t zero = {};
      bpf_map_update_elem(&hebpf_traffic, &ifindex, &zero, BPF_NOEXIST);
      counts = bpf_map_lookup_elem(&hebpf_traffic, &ifindex);
    }

    if (counts != NULL) {
      __sync_fetch_and_add(&counts->byte_rx, meta->byte_rx);
      __sync_fetch_and_add(&counts->packet_rx, meta->segs);

      KLOG(KLOG_LEVEL_TRACE, "TCP flow [%P]: %A:%u -> %A:%u (%u pkts and %u B)", meta->l4_proto,
           meta->saddr, bpf_ntohs(meta->sport), meta->daddr, bpf_ntohs(meta->dport),
           counts->packet_rx, counts->byte_rx);
    }
  }

#if defined(THIS_ID)
  CHAIN_NEXT(skb, TC, skb->ifindex);
#endif

  return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
