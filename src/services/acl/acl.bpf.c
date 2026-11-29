// clang-format off
#include "src/ebpf/tc_packet.bpf.h"
#include "src/services/klog/klog_helpers.bpf.h"
#include "acl.bpf.h"
// clang-format on

#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

// 内核态 ACL 规则哈希表
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 10240);
  __type(key, struct ipv4_tuple);
  __type(value, __u32);
} hebpf_krules_acl SEC(".maps");

SEC("tc")
int hebpf_acl_tc_ingress(struct __sk_buff *skb) {
  tc_packet_meta_t *meta = hebpf_tc_packet_meta();
  if (meta == NULL || meta->l4_valid == 0 ||
      (meta->l4_proto != HEBPF_IPPROTO_TCP && meta->l4_proto != HEBPF_IPPROTO_UDP)) {
    goto chain;
  }

  struct ipv4_tuple tuple = {};
  tuple.saddr = meta->saddr;
  tuple.daddr = meta->daddr;
  tuple.protocol = meta->l4_proto;
  tuple.sport = ANY_PORT;
  tuple.dport = meta->dport;
  __u16 origin_src_port = meta->sport;

  // 先用任意源端口查找一次
  __u32 *action = bpf_map_lookup_elem(&hebpf_krules_acl, &tuple);
  if (action == NULL) {
    // 再用原始源端口查找
    tuple.sport = origin_src_port;
    action = bpf_map_lookup_elem(&hebpf_krules_acl, &tuple);
  }
  if (action && *action == ACL_ACTION_DENY) {
    KLOG(KLOG_LEVEL_DEBUG, "Hebpf packet drop [%P] %A:%u", tuple.protocol, tuple.saddr,
         bpf_ntohs(origin_src_port));
    return TC_ACT_SHOT;
  }

  KLOG(KLOG_LEVEL_DEBUG, "Hebpf packet [%P]: %A:%u -> %A:%u", tuple.protocol, tuple.saddr,
       bpf_ntohs(origin_src_port), tuple.daddr, bpf_ntohs(tuple.dport));

chain:
  {
#if defined(THIS_ID)
    __u32 ifindex = skb->ifindex;
    CHAIN_NEXT(skb, TC, ifindex);
#endif
  }
  return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
