#include "nat_header.h"
#include "utils.h"

SEC("xdp_ingress")
int xdp_ingress_func(struct xdp_md *ctx) {
  void* data = (void*)(long)ctx->data;
  void* data_end = (void*)(long)ctx->data_end;
  struct ethhdr* eth_hdr = data;
  if((void*)(eth_hdr + 1) > data_end){
    return XDP_PASS;
  }
  if(eth_hdr->h_proto != __builtin_bswap16(ETH_P_IP)){
    return XDP_PASS;
  }
  struct iphdr* ip_hdr = (struct iphdr*)(eth_hdr + 1);
  if((void*)(ip_hdr + 1) > data_end){
    return XDP_PASS;
  }

  __u8 proto = ip_hdr->protocol;
  if(proto == 0x06){
    // TCP
    struct tcphdr* tcp_hdr = (struct tcphdr*)(ip_hdr + 1);
    if((void*)(tcp_hdr + 1) > data_end){
      return XDP_PASS;
    }

    NatValue value;
    memset(&value, 0, sizeof(value));
    value.proto = proto;
    value.conv_ip = ip_hdr->addrs.daddr;
    value.conv_port = tcp_hdr->dest;
    NatKey key;
    memset(&key, 0, sizeof(key));

    int ret = find_reverse_nat_table(&value, &key);
    if(ret < 0){
      return XDP_DROP;
    }

    // 修改ip和port,更新checksum
    struct iphdr old_ip;
    memcpy(&old_ip, ip_hdr, sizeof(old_ip));
    struct tcphdr old_tcp;
    memcpy(&old_tcp, tcp_hdr, sizeof(old_tcp));
    ip_hdr->addrs.daddr = key.src_ip;
    tcp_hdr->dest = key.src_port;
    update_tcp_checksum(&old_ip, &old_tcp, ip_hdr, tcp_hdr);
  } else if (proto == 0x11){
    // UDP
    struct udphdr* udp_hdr = (struct udphdr*)(ip_hdr + 1);
    if((void*)(udp_hdr + 1) > data_end){
      return XDP_PASS;
    }

    NatValue value;
    memset(&value, 0, sizeof(value));
    value.proto = proto;
    value.conv_ip = ip_hdr->addrs.daddr;
    value.conv_port = udp_hdr->dest;
    NatKey key;
    memset(&key, 0, sizeof(key));
  
    int ret = find_reverse_nat_table(&value, &key);
    if(ret < 0){
      return XDP_DROP;
    }

    // udp直接修改ip和port
    ip_hdr->addrs.daddr = key.src_ip;
    udp_hdr->dest = key.src_port;
    udp_hdr->check = 0;
  } else {
    return XDP_PASS;
  }
  // 更新ipheader
  update_ip_header_checksum(ip_hdr);
  
  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
