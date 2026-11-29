// clang-format off
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "src/ebpf/tc_packet.bpf.h"
// clang-format on

#define TC_ACT_OK 0

SEC("tc")
int hebpf_scheduler_tc_ingress(struct __sk_buff *skb) {
  // per-packet 解析一次
  // 尾调用链上的其他程序通过函数内部的 per-CPU map 读取结果，不需要重复解包
  hebpf_tc_packet_parse(skb);

#if defined(THIS_ID)
  __u32 ifindex = skb->ifindex;
  CHAIN_NEXT(skb, TC, ifindex);
#endif

  return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
