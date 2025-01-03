#include "../test_utils/common.h"
#include "proxy_header.h"
#include "utils.h"

SEC("tc_egress")
int tc_egress_func(struct __sk_buff* skb) {
  void* data_ptr = (void*)(long)skb->data;
  void* data_end_ptr = (void*)(long)skb->data_end;
  struct ethhdr* old_eth_ptr = data_ptr;
  if ((void*)(old_eth_ptr + 1) > data_end_ptr) {
    return TC_ACT_OK;
  }
  if (old_eth_ptr->h_proto != __builtin_bswap16(ETH_P_IP)) {
    return TC_ACT_OK;
  }
  struct iphdr* out_ip_ptr = (struct iphdr*)(old_eth_ptr + 1);
  if ((void*)(out_ip_ptr + 1) > data_end_ptr) {
    return TC_ACT_OK;
  }

  // 开始检查是否需要解封装
  if (out_ip_ptr->addrs.saddr != PROXY_IP_BE) {
    return TC_ACT_OK;
  }
  if (out_ip_ptr->protocol != 0X11) {
    return TC_ACT_OK;
  }
  struct udphdr* out_udp_ptr = (struct udphdr*)(out_ip_ptr + 1);
  if ((void*)(out_udp_ptr + 1) > data_end_ptr) {
    return TC_ACT_OK;
  }
  if (out_udp_ptr->source != PROXY_PORT_BE) {
    return TC_ACT_OK;
  }
  struct iphdr* inner_ip_ptr = (struct iphdr*)(out_udp_ptr + 1);
  if ((void*)(inner_ip_ptr + 1) > data_end_ptr) {
    return TC_ACT_OK;
  }
  // bpf_printk("ip src=%x, dst=%x\n", inner_ip_ptr->addrs.saddr, inner_ip_ptr->addrs.daddr);
  __u8 inner_protocol = inner_ip_ptr->protocol;
  // bpf_printk("inner protocol: %x\n",inner_protocol);
  if (inner_protocol == 0x06) {
    struct tcphdr* inner_tcp_ptr = (struct tcphdr*)(inner_ip_ptr + 1);
    if ((void*)(inner_tcp_ptr + 1) > data_end_ptr) {
      return TC_ACT_OK;
    }
    int ret = find_proxy_rule(inner_protocol, inner_ip_ptr->addrs.saddr, inner_tcp_ptr->source);
    if(ret != 1){
      return TC_ACT_OK;
    }
  } else if (inner_protocol == 0x11) {
    struct udphdr* inner_udp_ptr = (struct udphdr*)(inner_ip_ptr + 1);
    if ((void*)(inner_udp_ptr + 1) > data_end_ptr) {
      return TC_ACT_OK;
    }
    int ret = find_proxy_rule(inner_protocol, inner_ip_ptr->addrs.saddr, inner_udp_ptr->source);
    if(ret != 1){
      return TC_ACT_OK;
    }
  } else {
    return TC_ACT_OK;
  }

  // 检查通过，开始解封装
  struct ethhdr old_eth;
  memcpy(&old_eth, old_eth_ptr, sizeof(old_eth));

  // 缩短packet
  int trunc_size = sizeof(struct iphdr) + sizeof(struct udphdr);
  // TODO: 如何使用bpf_skb_adjust_room？？？？？？？？？//
  if(bpf_skb_adjust_room(skb, -trunc_size, BPF_ADJ_ROOM_MAC, 0)){
    return TC_ACT_OK;
  }

  // 恢复eth
  data_ptr = (void*)(long)(skb->data);
  data_end_ptr = (void*)(long)(skb->data_end);
  struct ethhdr* new_eth_ptr = data_ptr;
  if((void*)(new_eth_ptr + 1) > data_end_ptr){
    return TC_ACT_OK;
  }
  memcpy(new_eth_ptr, &old_eth, sizeof(old_eth));

  // struct iphdr* new_ip_ptr = (struct iphdr*)(new_eth_ptr + 1);
  // if((void*)(new_ip_ptr + 1) > data_end_ptr){
  //   return TC_ACT_OK;
  // }
  // bpf_printk("ip src=%x, dst=%x\n", new_ip_ptr->addrs.saddr, new_ip_ptr->addrs.daddr);

  return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";