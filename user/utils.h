#include "../test_utils/common.h"

/**
 * new 相对old只修改了
 * ip: saddr, daddr
 * tcp: port
 * 更新new_tcp的checksum
 */
int 
update_tcp_checksum(struct iphdr* old_ip, struct tcphdr* old_tcp, struct iphdr* new_ip, struct tcphdr* new_tcp){
  if(old_ip == NULL || old_tcp == NULL || new_ip == NULL || new_tcp == NULL){
    return -1;
  }
  __u32 csum = (__u32)(~old_tcp->check) & 0xFFFF;
  // bpf_printk("checksum: before=%x\n", (csum&0x10000));
  // 先计算ip source和dest的差距
  csum = bpf_csum_diff(&old_ip->addrs.saddr, 4, &new_ip->addrs.saddr, 4, csum);
  csum = (csum & 0xffff) + (csum >> 16);
  csum = bpf_csum_diff(&old_ip->addrs.daddr, 4, &new_ip->addrs.daddr, 4, csum);
  csum = (csum & 0xffff) + (csum >> 16);
  // 再计算port
  __u32 old_port = *(__u32*)(old_tcp);
  __u32 new_port = *(__u32*)(new_tcp);
  csum = bpf_csum_diff(&old_port, 4, &new_port, 4, csum);
  csum = (csum & 0xffff) + (csum >> 16);
  // TODO: CSUM计算可能溢出？???
  csum = (csum & 0xffff) + (csum >> 16);

  // bpf_printk("checksum: after=%x\n", (csum&0x10000));

  new_tcp->check = ~csum;
  return 0;
}

/**
 * 只根据ip header修改check字段
 */
__always_inline void
update_ip_header_checksum(struct iphdr* ip_ptr){
  __u32 csum = 0;
  ip_ptr->check = 0;
  __u16* u16_ptr = (__u16*)ip_ptr;
#pragma clang loop unroll(full)
  for(int i=0;i<(sizeof(struct iphdr)>>1);++i){
    csum += *u16_ptr;
    u16_ptr += 1;
    csum = (csum & 0xffff) + (csum >> 16);
  }
  ip_ptr->check = ~csum;
}
