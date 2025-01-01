#ifndef _NAT_H
#define _NAT_H

#include <string.h>

#include "../test_utils/common.h"

#define NAT_IP 0x0a000002
#define NAT_IP_BE (__builtin_bswap32(0x0a000002))

// TODO: 如何选择port？？？
__be16 nat_conv_port_generator(){
  static __u16 conv_port = 24689;
  return __builtin_bswap16(conv_port++);
}

typedef struct NatKey {
  __u8 proto;
  __be32 src_ip;
  __be16 src_port;
} __attribute__((aligned(4))) NatKey;

typedef struct NatValue {
  __u8 proto;
  __be32 conv_ip;
  __be16 conv_port;
} __attribute__((aligned(4))) NatValue;

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 20);
  __type(key, NatKey);
  __type(value, NatValue);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} pinmap SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 20);
  __type(key, NatValue);
  __type(value, NatKey);
  __uint(pinning, LIBBPF_PIN_BY_NAME);
} reverse_pinmap SEC(".maps");

/**
 * 如果找到key则写到value中，返回0
 * 如果没找到则返回-1
 * 不存在错误
 */
int find_nat_table(NatKey* key_ptr, NatValue* value_ptr){
  if(key_ptr == NULL || value_ptr == NULL){
    return -1;
  }
  NatValue* ret_ptr = bpf_map_lookup_elem(&pinmap, key_ptr);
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
int insert_nat_table(NatKey* key_ptr, NatValue* value_ptr){
  if(key_ptr == NULL || value_ptr == NULL){
    return -1;
  }
  return bpf_map_update_elem(&pinmap, key_ptr, value_ptr, BPF_ANY);
}

int find_reverse_nat_table(NatValue* value_ptr, NatKey* key_ptr){
  if(key_ptr == NULL || value_ptr == NULL){
    return -1;
  }
  NatKey* ret_ptr = bpf_map_lookup_elem(&reverse_pinmap, value_ptr);
  if(ret_ptr){
    *key_ptr = *ret_ptr;
    return 0;
  } else {
    return -1;
  }
}

int insert_reverse_nat_table(NatValue* value_ptr, NatKey* key_ptr){
  if(key_ptr == NULL || value_ptr == NULL){
    return -1;
  }
  return bpf_map_update_elem(&reverse_pinmap, value_ptr, key_ptr, BPF_ANY);
}


// /**
//  * 如果存在key则返回0
//  * 若不存在且有空闲则创建表项并返回value
//  * 若没有空闲则返回-1
//  */
// int nat_key2value(NatKey* key, NatValue* ret_value) {
//   if (key == NULL || ret_value == NULL) {
//     return -1;
//   }
//   NatValue* value;
//   value = bpf_map_lookup_elem(&pinmap, key);
//   if (value) {
//     *ret_value = *value;
//     return 0;
//   }
//   NatValue new_value;
//   memset(&new_value, 0, sizeof(new_value));
//   new_value.proto = key->proto;
//   new_value.conv_ip = __builtin_bswap32(0x0a000002);
//   new_value.conv_port = __builtin_bswap16(conv_port++);
//   int ret = bpf_map_update_elem(&pinmap, key, &new_value, BPF_ANY);
//   if (ret < 0) {
//     return -1;
//   }
//   int ret = bpf_map_update_elem(&reverse_pinmap, &new_value, key, BPF_ANY);
//   if (ret < 0) {
//     return -1;
//   }
//   value = bpf_map_lookup_elem(&pinmap, &hash_key);
//   if (value) {
//     *ret_value = *value;
//     return 0;
//   } else {
//     return -1;
//   }
// }

// /**
//  * 反向查询
//  * 若不存在key则返回-1
//  */
// int nat_value2key(NatValue* value, NatKey* ret_key) {
//   if (value == NULL || ret_key == NULL) {
//     return -1;
//   }
//   __u32 hash_value = hash_nat_value(value);
//   NatKey* key = bpf_map_lookup_elem(&reverse_pinmap, &hash_value);
//   if (key) {
//     *ret_key = *key;
//     return 0;
//   } else {
//     return -1;
//   }
// }

#endif