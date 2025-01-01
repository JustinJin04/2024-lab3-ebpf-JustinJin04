#include <string.h>

#include "../test_utils/common.h"
#include "proxy_header.h"
#include "utils.h"

SEC("xdp_ingress")
int xdp_ingress_func(struct xdp_md* ctx) {
  void* data = (void*)(long)ctx->data;
  void* data_end = (void*)(long)ctx->data_end;
  struct ethhdr* eth_hdr = data;
  if ((void*)(eth_hdr + 1) > data_end) {
    return XDP_PASS;
  }
  if (eth_hdr->h_proto != __builtin_bswap16(ETH_P_IP)) {
    return XDP_PASS;
  }
  struct iphdr* ip_hdr = (struct iphdr*)(eth_hdr + 1);
  if ((void*)(ip_hdr + 1) > data_end) {
    return XDP_PASS;
  }

  __be32 dst_addr = ip_hdr->addrs.daddr;
  __be16 src_port = 0;
  __be16 dst_port = 0;
  __u8 protocol = ip_hdr->protocol;
  if (protocol == 0x06) {
    // TCP
    struct tcphdr* tcp_hdr = (struct tcphdr*)(ip_hdr + 1);
    if ((void*)(tcp_hdr + 1) > data_end) {
      return XDP_PASS;
    }
    src_port = tcp_hdr->source;
    dst_port = tcp_hdr->dest;
  } else if (protocol == 0x11) {
    // UDP
    struct udphdr* udp_hdr = (struct udphdr*)(ip_hdr + 1);
    if ((void*)(udp_hdr + 1) > data_end) {
      return XDP_PASS;
    }
    src_port = udp_hdr->source;
    dst_port = udp_hdr->dest;
  }

  // 添加/删除规则
  if (__builtin_bswap16(src_port) == 123) {
    add_proxy_rule(protocol, dst_addr, dst_port);
    return XDP_PASS;
  } else if (__builtin_bswap16(src_port) == 124) {
    remove_proxy_rule(protocol, dst_addr, dst_port);
    return XDP_PASS;
  }

  // 判断是否符合规则并封装
  int ret = find_proxy_rule(protocol, dst_addr, dst_port);
  if (ret != 1) {
    return XDP_PASS;
  }
  // 命中规则 开始封装
  int add_size = (int)sizeof(struct iphdr) + (int)sizeof(struct udphdr);
  if (bpf_xdp_adjust_head(ctx, 0 - add_size)) {
    return XDP_DROP;
  }

  data = (void*)(long)ctx->data;
  data_end = (void*)(long)ctx->data_end;

  struct ethhdr* new_eth_ptr = data;
  struct ethhdr* old_eth_ptr =
      data + sizeof(struct iphdr) + sizeof(struct udphdr);
  struct iphdr* new_ip_ptr = data + sizeof(struct ethhdr);
  struct udphdr* new_udp_ptr =
      data + sizeof(struct ethhdr) + sizeof(struct iphdr);
  struct iphdr* old_ip_ptr = data + sizeof(struct ethhdr) +
                             sizeof(struct iphdr) + sizeof(struct udphdr);

  if ((void*)(new_eth_ptr + 1) > data_end || (void*)(old_eth_ptr + 1) > data_end ||
      (void*)(new_ip_ptr + 1) > data_end || (void*)(new_udp_ptr + 1) > data_end ||
      (void*)(old_ip_ptr + 1) > data_end) {
    return XDP_DROP;
  }

  // 拷贝原先的eth和ip内容
  struct ethhdr old_eth_content;
  memcpy(&old_eth_content, old_eth_ptr, sizeof(struct ethhdr));
  struct iphdr old_ip_content;
  memcpy(&old_ip_content, old_ip_ptr, sizeof(struct iphdr));

  // 复制eth header
  memcpy(new_eth_ptr, &old_eth_content, sizeof(struct ethhdr));
  // 先复制后修改new ip header
  memcpy(new_ip_ptr, &old_ip_content, sizeof(struct iphdr));
  new_ip_ptr->protocol = 0x11;
  __u16 new_ip_tot_len = __builtin_bswap16(old_ip_content.tot_len) +
                         sizeof(struct iphdr) + sizeof(struct udphdr);
  new_ip_ptr->tot_len = __builtin_bswap16(new_ip_tot_len);
  new_ip_ptr->addrs.daddr = PROXY_IP_BE;
  update_ip_header_checksum(new_ip_ptr);
  // 更新udp header
  new_udp_ptr->source = PROXY_PORT_BE;
  new_udp_ptr->dest = PROXY_PORT_BE;
  __u16 new_udp_len =
      __builtin_bswap16(old_ip_content.tot_len) + sizeof(struct udphdr);
  new_udp_ptr->len = __builtin_bswap16(new_udp_len);
  new_udp_ptr->check = 0;
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";