// #include "../test_utils/common.h"
#include "nat_header.h"
#include "utils.h"

SEC("tc_egress")
int tc_egress_func(struct __sk_buff *skb) {
  void* data = (void*)(long)skb->data;
  void* data_end = (void*)(long)skb->data_end;
  struct ethhdr* eth = data;
  if((void*)(eth+1) > data_end){
    return TC_ACT_OK;
  }
  if(eth->h_proto != __builtin_bswap16(ETH_P_IP)){
    return TC_ACT_OK;
  }
  struct iphdr* ip_hdr = (struct iphdr*)(eth + 1);
  if((void*)(ip_hdr + 1) > data_end){
    return TC_ACT_OK;
  }
  
  __u8 proto = ip_hdr->protocol;
  if(proto == 0x06){
    // TCP
    struct tcphdr* tcp_hdr = (struct tcphdr*)(ip_hdr + 1);
    if((void*)(tcp_hdr + 1) > data_end){
      return TC_ACT_OK;
    }

    NatKey key;
    memset(&key, 0, sizeof(key));
    key.proto = ip_hdr->protocol;
    key.src_ip = ip_hdr->addrs.saddr;
    key.src_port = tcp_hdr->source;
    NatValue value;
    memset(&value, 0, sizeof(value));
    
    int ret = find_nat_table(&key, &value);
    if(ret == -1){
      value.conv_ip = NAT_IP_BE;
      value.conv_port = nat_conv_port_generator();
      value.proto = key.proto;
      ret = insert_nat_table(&key, &value);
      if(ret < 0){
        return TC_ACT_OK;
      }
      ret = insert_reverse_nat_table(&value, &key);
      if(ret < 0){
        return TC_ACT_OK;
      }
    }

    // 用value中ip和port修改
    struct iphdr old_ip;
    memcpy(&old_ip, ip_hdr, sizeof(old_ip));
    struct tcphdr old_tcp;
    memcpy(&old_tcp, tcp_hdr, sizeof(old_tcp));
    ip_hdr->addrs.saddr = value.conv_ip;
    update_ip_header_checksum(ip_hdr);
    tcp_hdr->source = value.conv_port;
    update_tcp_checksum(&old_ip, &old_tcp, ip_hdr, tcp_hdr);
  } else if (proto == 0x11){
    // UDP
    struct udphdr* udp_hdr = (struct udphdr*)(ip_hdr + 1);
    if((void*)(udp_hdr + 1) > data_end){
      return TC_ACT_OK;
    }

    NatKey key;
    memset(&key, 0, sizeof(key));
    key.proto = ip_hdr->protocol;
    key.src_ip = ip_hdr->addrs.saddr;
    key.src_port = udp_hdr->source;
    NatValue value;
    memset(&value, 0, sizeof(value));
    
    int ret = find_nat_table(&key, &value);
    if(ret == -1){
      value.conv_ip = NAT_IP_BE;
      value.conv_port = nat_conv_port_generator();
      value.proto = key.proto;
      ret = insert_nat_table(&key, &value);
      if(ret < 0){
        return TC_ACT_OK;
      }
      ret = insert_reverse_nat_table(&value, &key);
      if(ret < 0){
        return TC_ACT_OK;
      }
    }

    // UDP直接修改ip和port
    ip_hdr->addrs.saddr = value.conv_ip;
    update_ip_header_checksum(ip_hdr);
    udp_hdr->source = value.conv_port;
    udp_hdr->check = 0;
  } else {
    return TC_ACT_OK;
  }

  return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";