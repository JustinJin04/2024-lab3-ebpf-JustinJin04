#include "../test_utils/common.h"
#include "proxy_header.h"
#include "utils.h"

// #define DST_IP 0x0300000a
// #define SELF_IP 0x0400000a

// #define PROXY_PORT 12345

SEC("xdp_ingress")
int xdp_ingress_func(struct xdp_md* ctx) {
  void* data_ptr = (void*)(long)ctx->data;
  void* data_end_ptr = (void*)(long)ctx->data_end;
  struct ethhdr* old_eth_ptr = data_ptr;
  if ((void*)(old_eth_ptr + 1) > data_end_ptr) {
    return XDP_PASS;
  }
  if (old_eth_ptr->h_proto != __builtin_bswap16(ETH_P_IP)) {
    return XDP_PASS;
  }
  struct iphdr* out_ip_ptr = (struct iphdr*)(old_eth_ptr + 1);
  if ((void*)(out_ip_ptr + 1) > data_end_ptr) {
    return XDP_PASS;
  }

  // 来自外网
  if (out_ip_ptr->addrs.saddr == EXTERNAL_IP_BE) {
    // 开始判断是否需要封装
    __u8 protocol = out_ip_ptr->protocol;
    __be16 old_dst_port = 0;
    if (protocol == 0x06) {
      struct tcphdr* old_tcp_ptr = (struct tcphdr*)(out_ip_ptr + 1);
      if ((void*)(old_tcp_ptr + 1) > data_end_ptr) {
        return XDP_PASS;
      }
      old_dst_port = old_tcp_ptr->dest;
    } else if (protocol == 0x11) {
      struct tcphdr* old_udp_ptr = (struct tcphdr*)(out_ip_ptr + 1);
      if ((void*)(old_udp_ptr + 1) > data_end_ptr) {
        return XDP_PASS;
      }
      old_dst_port = old_udp_ptr->dest;
    }
    ProxyServerValue value;
    memset(&value, 0, sizeof(value));
    value.protocol = protocol;
    value.port = old_dst_port;
    ProxyServerKey key;
    memset(&key, 0, sizeof(key));
    int ret = find_reverse_server_table(&value, &key);
    if (ret < 0) {
      return XDP_PASS;
    }
    // 通过检查。代理客户端信息保存在key上。开始封装
    struct ethhdr old_eth;
    memcpy(&old_eth, old_eth_ptr, sizeof(old_eth));
    struct iphdr old_ip;
    memcpy(&old_ip, out_ip_ptr, sizeof(old_ip));

    // 扩大报文
    int add_size = sizeof(struct iphdr) + sizeof(struct udphdr);
    if (bpf_xdp_adjust_head(ctx, 0 - add_size)) {
      return XDP_PASS;
    }

    // 重新检验new eth和new ip
    data_ptr = (void*)(long)(ctx->data);
    data_end_ptr = (void*)(long)(ctx->data_end);
    struct ethhdr* new_eth_ptr = data_ptr;
    if ((void*)(new_eth_ptr + 1) > data_end_ptr) {
      return XDP_PASS;
    }
    struct iphdr* new_out_ip_ptr = (struct iphdr*)(new_eth_ptr + 1);
    if ((void*)(new_out_ip_ptr + 1) > data_end_ptr) {
      return XDP_PASS;
    }

    // 修改扩大后的eth
    memcpy(new_eth_ptr->h_dest, key.mac, sizeof(key.mac));
    memcpy(new_eth_ptr->h_source, old_eth.h_dest, sizeof(key.mac));
    new_eth_ptr->h_proto = old_eth.h_proto;
    // 修改扩大后的out ip
    memcpy(new_out_ip_ptr, &old_ip, sizeof(struct iphdr));
    new_out_ip_ptr->protocol = 0x11;
    __u16 new_ip_tot_len = __builtin_bswap16(old_ip.tot_len) +
                           sizeof(struct iphdr) + sizeof(struct udphdr);
    new_out_ip_ptr->tot_len = __builtin_bswap16(new_ip_tot_len);
    new_out_ip_ptr->addrs.saddr = PROXY_IP_BE;
    new_out_ip_ptr->addrs.daddr = key.ip_1;
    // bpf_printk("ip_1: %x\n",key.ip_1);
    update_ip_header_checksum(new_out_ip_ptr);
    // 修改扩大后的out udp
    struct udphdr* new_out_udp_ptr = (struct udphdr*)(new_out_ip_ptr + 1);
    if ((void*)(new_out_udp_ptr + 1) > data_end_ptr) {
      return XDP_PASS;
    }
    new_out_udp_ptr->source = PROXY_PORT_BE;
    new_out_udp_ptr->dest = key.port_1;
    __u16 new_udp_len =
        sizeof(struct udphdr) + __builtin_bswap16(old_ip.tot_len);
    new_out_udp_ptr->len = __builtin_bswap16(new_udp_len);
    new_out_udp_ptr->check = 0;
    // 修改new inner ip header
    struct iphdr* new_inner_ip_ptr = (struct iphdr*)(new_out_udp_ptr + 1);
    if ((void*)(new_inner_ip_ptr + 1) > data_end_ptr) {
      return XDP_PASS;
    }
    new_inner_ip_ptr->addrs.daddr = key.ip_2;
    update_ip_header_checksum(new_inner_ip_ptr);
    // 修改inner protocol header
    __u8 new_inner_protocol = new_inner_ip_ptr->protocol;
    // bpf_printk("inner protocol: %x\n",new_inner_protocol);
    if (new_inner_protocol == 0x06) {
      struct tcphdr* new_inner_tcp_ptr = (struct tcphdr*)(new_inner_ip_ptr + 1);
      if ((void*)(new_inner_tcp_ptr + 1) > data_end_ptr) {
        return XDP_PASS;
      }
      struct tcphdr old_tcp;
      memcpy(&old_tcp, new_inner_tcp_ptr, sizeof(old_tcp));
      new_inner_tcp_ptr->dest = key.port_2;
      update_tcp_checksum(&old_ip, &old_tcp, new_inner_ip_ptr,
                          new_inner_tcp_ptr);
      // bpf_printk("old src_ip=%x, dst_ip=%x\n", old_ip.addrs.saddr, old_ip.addrs.daddr);
      // bpf_printk("old src_port=%x, dst_port=%x\n", old_tcp.source, old_tcp.dest);
      // bpf_printk("inner_tcp src_ip=%x, dst_ip=%x, checksum=%x\n",
      //            new_inner_ip_ptr->addrs.saddr, new_inner_ip_ptr->addrs.daddr,
      //            new_inner_ip_ptr->check);
      // bpf_printk("new src_port=%x, new dst_port=%x\n", new_inner_tcp_ptr->source, new_inner_tcp_ptr->dest);
    } else if (new_inner_protocol == 0x11) {
      struct udphdr* new_inner_udp_ptr = (struct udphdr*)(new_inner_ip_ptr + 1);
      if ((void*)(new_inner_udp_ptr + 1) > data_end_ptr) {
        return XDP_PASS;
      }
      new_inner_udp_ptr->dest = key.port_2;
      new_inner_udp_ptr->check = 0;
    }
    // 直接转发
    // bpf_printk("dst_ip: %x\n", new_out_ip_ptr->addrs.daddr);
    return XDP_TX;
  }

  // 来自内网
  else {
    // 开始判断是否需要解封装并转发
    if (out_ip_ptr->protocol != 0x11) {
      return XDP_PASS;
    }
    struct udphdr* out_udp_ptr = (struct udphdr*)(out_ip_ptr + 1);
    if ((void*)(out_udp_ptr + 1) > data_end_ptr) {
      return XDP_PASS;
    }
    __be16 out_dst_port = out_udp_ptr->dest;
    if (out_dst_port != PROXY_PORT_BE) {
      return XDP_PASS;
    }
    struct iphdr* inner_ip_ptr = (struct iphdr*)(out_udp_ptr + 1);
    if ((void*)(inner_ip_ptr + 1) > data_end_ptr) {
      return XDP_PASS;
    }
    if (inner_ip_ptr->addrs.daddr != EXTERNAL_IP_BE) {
      return XDP_PASS;
    }
    __u8 inner_protocol = inner_ip_ptr->protocol;
    __be16 inner_src_port = 0;
    if (inner_protocol == 0x06) {
      struct tcphdr* inner_tcp_ptr = (struct tcphdr*)(inner_ip_ptr + 1);
      if ((void*)(inner_tcp_ptr + 1) > data_end_ptr) {
        return XDP_PASS;
      }
      inner_src_port = inner_tcp_ptr->source;
    } else if (inner_protocol == 0x11) {
      struct udphdr* inner_udp_ptr = (struct udphdr*)(inner_ip_ptr + 1);
      if ((void*)(inner_udp_ptr + 1) > data_end_ptr) {
        return XDP_PASS;
      }
      inner_src_port = inner_udp_ptr->source;
    }
    // 符合条件，开始解封装
    ProxyServerKey key;
    memset(&key, 0, sizeof(key));
    memcpy(key.mac, old_eth_ptr->h_source, sizeof(old_eth_ptr->h_source));
    key.ip_1 = out_ip_ptr->addrs.saddr;
    key.port_1 = out_udp_ptr->source;
    key.ip_2 = inner_ip_ptr->addrs.saddr;
    key.protocol = inner_protocol;
    key.port_2 = inner_src_port;
    ProxyServerValue value;
    memset(&value, 0, sizeof(value));
    int ret = find_server_table(&key, &value);
    if (ret == -1) {
      value.port = proxy_server_send_port_generator();
      value.protocol = inner_protocol;
      ret = insert_server_table(&key, &value);
      if (ret < 0) {
        return XDP_PASS;
      }
      ret = insert_reverse_server_table(&value, &key);
      if (ret < 0) {
        return XDP_PASS;
      }
    }
    // 通过value已知发送port，开始发送
    struct ethhdr old_eth;
    memcpy(&old_eth, old_eth_ptr, sizeof(old_eth));
    struct iphdr out_ip;
    memcpy(&out_ip, out_ip_ptr, sizeof(out_ip));
    struct udphdr out_udp;
    memcpy(&out_udp, out_udp_ptr, sizeof(out_udp));
    struct iphdr inner_ip;
    memcpy(&inner_ip, inner_ip_ptr, sizeof(inner_ip));

    // 剥离ip和udp
    int trunc_size = sizeof(struct iphdr) + sizeof(struct udphdr);
    if (bpf_xdp_adjust_head(ctx, trunc_size)) {
      return XDP_PASS;
    }

    data_ptr = (void*)(long)ctx->data;
    data_end_ptr = (void*)(long)ctx->data_end;
    struct ethhdr* new_eth_ptr = data_ptr;
    if ((void*)(new_eth_ptr + 1) > data_end_ptr) {
      return XDP_PASS;
    }
    struct iphdr* new_ip_ptr = (struct iphdr*)(new_eth_ptr + 1);
    if ((void*)(new_ip_ptr + 1) > data_end_ptr) {
      return XDP_PASS;
    }

    // 修改new_eth
    unsigned char dest_mac[6] = {EXTERNAL_ETH};
    memcpy(new_eth_ptr->h_dest, dest_mac, sizeof(dest_mac));
    memcpy(new_eth_ptr->h_source, old_eth.h_dest, sizeof(dest_mac));
    new_eth_ptr->h_proto = old_eth.h_proto;

    // 修改new_ip
    new_ip_ptr->addrs.saddr = PROXY_IP_BE;
    update_ip_header_checksum(new_ip_ptr);

    // 修改protocol
    if (inner_protocol == 0x06) {
      struct tcphdr* new_tcp_ptr = (struct tcphdr*)(new_ip_ptr + 1);
      if ((void*)(new_tcp_ptr + 1) > data_end_ptr) {
        return XDP_PASS;
      }
      struct tcphdr inner_tcp;
      memcpy(&inner_tcp, new_tcp_ptr, sizeof(inner_tcp));
      new_tcp_ptr->source = value.port;
      update_tcp_checksum(&inner_ip, &inner_tcp, new_ip_ptr, new_tcp_ptr);
      // bpf_printk("checksum=%x\n", new_tcp_ptr->check);

    } else if (inner_protocol == 0x11) {
      struct udphdr* new_udp_ptr = (struct udphdr*)(new_ip_ptr + 1);
      if ((void*)(new_udp_ptr + 1) > data_end_ptr) {
        return XDP_PASS;
      }
      new_udp_ptr->source = value.port;
      new_udp_ptr->check = 0;
    }
    // 直接从网卡不经过协议栈发送出去
    return XDP_TX;
  }

  return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
