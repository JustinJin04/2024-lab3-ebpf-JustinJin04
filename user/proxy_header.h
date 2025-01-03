#include "../test_utils/common.h"
#include <string.h>

#define PROXY_IP 0x0a000004
#define PROXY_IP_BE (__builtin_bswap32(0x0a000004))
#define PROXY_PORT 12345
#define PROXY_PORT_BE (__builtin_bswap16(12345))

#define EXTERNAL_IP 0x0a000003
#define EXTERNAL_IP_BE (__builtin_bswap32(0x0a000003))
#define EXTERNAL_ETH 0x02, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6


__be16 proxy_server_send_port_generator(){
  static __u16 start_port = 13579;
  return __builtin_bswap16(start_port++);
}

typedef struct ProxyRule {
  __u8 protocol;
  __be32 dst_ip;
  __be16 dst_port;
}__attribute__((aligned(4))) ProxyRule;

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 40);
  __type(key, ProxyRule);
  __type(value, __u8);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} proxy_rule_table SEC(".maps");

/**
 * 0表示正常添加
 * -1表示错误
 */
int add_proxy_rule(__u8 protocol, __be32 dst_ip, __be16 dst_port){
  ProxyRule rule;
  memset(&rule, 0, sizeof(rule));
  rule.protocol = protocol;
  rule.dst_ip = dst_ip;
  rule.dst_port = dst_port;
  __u8 value = 1;
  if(bpf_map_update_elem(&proxy_rule_table, &rule, &value, BPF_ANY)){
    return -1;
  }
  return 0;
}

/**
 * 0表示不存在或正常删除
 * -1表示错误
 */
int remove_proxy_rule(__u8 protocol, __be32 dst_ip, __be16 dst_port){
  ProxyRule rule;
  memset(&rule, 0, sizeof(rule));
  rule.protocol = protocol;
  rule.dst_ip = dst_ip;
  rule.dst_port = dst_port;
  if(bpf_map_delete_elem(&proxy_rule_table, &rule)){
    return -1;
  }
  return 0;
}

/**
 * 1表示存在
 * 0表示不存在
 * -1表示错误
 */
int find_proxy_rule(__u8 protocol, __be32 dst_ip, __be16 dst_port){
  ProxyRule rule;
  memset(&rule, 0, sizeof(rule));
  rule.protocol = protocol;
  rule.dst_ip = dst_ip;
  rule.dst_port = dst_port;
  void* ret = bpf_map_lookup_elem(&proxy_rule_table, &rule);
  if(ret){
    return 1;
  }
  return 0;
}


typedef struct ProxyServerKey {
  unsigned char	mac[ETH_ALEN];
  __be32 ip_1;
  __be16 port_1;
  __be32 ip_2;
  __u8 protocol;
  __be16 port_2;
}__attribute__((aligned(4))) ProxyServerKey;

typedef struct ProxyServerValue {
  __u8 protocol;
  __be16 port;
}__attribute__((aligned(4))) ProxyServerValue;

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 40);
  __type(key, ProxyServerKey);
  __type(value, ProxyServerValue);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} proxy_server_table SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 40);
  __type(key, ProxyServerValue);
  __type(value, ProxyServerKey);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} reverse_proxy_server_table SEC(".maps");

/**
 * 如果找到key则写到value中，返回0
 * 如果没找到则返回-1
 */
int find_server_table(ProxyServerKey* key_ptr, ProxyServerValue* value_ptr){
  if(key_ptr == NULL || value_ptr == NULL){
    return -1;
  }
  ProxyServerValue* ret_ptr = bpf_map_lookup_elem(&proxy_server_table, key_ptr);
  if(ret_ptr){
    *value_ptr = *ret_ptr;
    return 0;
  } else {
    return -1;
  }
}

/**
 * 正常插入返回0
 * 否则返回-1
 */
int insert_server_table(ProxyServerKey* key_ptr, ProxyServerValue* value_ptr){
  if(key_ptr == NULL || value_ptr == NULL){
    return -1;
  }
  return bpf_map_update_elem(&proxy_server_table, key_ptr, value_ptr, BPF_ANY);
}

/**
 * 如果找到则写道key,返回0
 * 否则返回-1
 */
int find_reverse_server_table(ProxyServerValue* value_ptr, ProxyServerKey* key_ptr){
  if(key_ptr == NULL || value_ptr == NULL){
    return -1;
  }
  ProxyServerKey* ret_ptr = bpf_map_lookup_elem(&reverse_proxy_server_table, value_ptr);
  if(ret_ptr){
    *key_ptr = *ret_ptr;
    return 0;
  } else {
    return -1;
  }
}

/**
 * 正常插入返回0
 * 否则返回-1
 */
int insert_reverse_server_table(ProxyServerValue* value_ptr, ProxyServerKey* key_ptr){
  if(key_ptr == NULL || value_ptr == NULL){
    return -1;
  }
  return bpf_map_update_elem(&reverse_proxy_server_table, value_ptr, key_ptr, BPF_ANY);
}






