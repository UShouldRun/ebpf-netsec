#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "maps.h"

u32 maps_percpu_size(const u32 s_value) {
  const i32 nr_cpus = libbpf_num_possible_cpus();
  if (nr_cpus <= 0)
    return 0;

  const u32 s_rounded = (s_value + 7u) & ~7u;
  return (u32)nr_cpus * s_rounded;
}

error8 maps_cidr_parse(const str8 str, FwCidrKey* key) {
  if (str.str == NULL || key == NULL)
    return FW_ERR_NULL;

  /* inet_pton needs a NUL-terminated string; str8 is a slice, not a C string. */
  char buf[64];
  if (str.s_str == 0 || str.s_str >= sizeof(buf))
    return FW_ERR_RULE_BAD_CIDR;

  memcpy(buf, str.str, str.s_str);
  buf[str.s_str] = '\0';

  char* slash = strchr(buf, '/');
  if (slash == NULL)
    return FW_ERR_RULE_SYNTAX;
  *slash = '\0';

  struct in_addr addr;
  if (inet_pton(AF_INET, buf, &addr) != 1)
    return FW_ERR_RULE_BAD_CIDR;

  errno = 0;
  char* end = NULL;
  const u64 prefix = (u64)strtoul(slash + 1, &end, 10);
  if (errno != 0 || end == slash + 1 || *end != '\0' || prefix > 32)
    return FW_ERR_RULE_BAD_CIDR;

  /* Zero the host bits: the trie only compares `prefix` bits, but a canonical
   * key keeps map dumps readable and lookups predictable. */
  const u32 mask = prefix == 0 ? 0 : htonl(0xFFFFFFFFu << (32 - prefix));

  key->prefixlen = (u32)prefix;
  key->addr      = addr.s_addr & mask;
  return FW_OK;
}

/* Split "addr/len" into a NUL-terminated address and a prefix length <= max. */
static error8 __maps_split_cidr(const str8 str, char* buf, const u64 s_buf, const u32 max, u32* prefix) {
  if (str.str == NULL || str.s_str == 0 || str.s_str >= s_buf)
    return FW_ERR_RULE_BAD_CIDR;

  memcpy(buf, str.str, str.s_str);
  buf[str.s_str] = '\0';

  char* slash = strchr(buf, '/');
  if (slash == NULL)
    return FW_ERR_RULE_SYNTAX;
  *slash = '\0';

  errno = 0;
  char* end = NULL;
  const u64 len = (u64)strtoul(slash + 1, &end, 10);
  if (errno != 0 || end == slash + 1 || *end != '\0' || slash[1] == '-' || len > max)
    return FW_ERR_RULE_BAD_CIDR;

  *prefix = (u32)len;
  return FW_OK;
}

/* Zero every bit past `prefix` in a network-order address of n words. */
static void __maps_mask(u32* addr, const u32 n, const u32 prefix) {
  for (u32 i = 0; i < n; i++) {
    const u32 bits = prefix > i * 32 ? prefix - i * 32 : 0;
    const u32 mask = bits >= 32 ? 0xFFFFFFFFu : bits == 0 ? 0 : 0xFFFFFFFFu << (32 - bits);
    addr[i] &= htonl(mask);
  }
}

error8 maps_cidr6_parse(const str8 str, FwCidr6Key* key) {
  if (str.str == NULL || key == NULL)
    return FW_ERR_NULL;

  char buf[64];
  u32 prefix = 0;
  const error8 err = __maps_split_cidr(str, buf, sizeof(buf), 128, &prefix);
  if (err != FW_OK)
    return err;

  struct in6_addr addr;
  if (inet_pton(AF_INET6, buf, &addr) != 1)
    return FW_ERR_RULE_BAD_CIDR;

  key->prefixlen = prefix;
  memcpy(key->addr, &addr, sizeof(key->addr));
  __maps_mask(key->addr, 4, prefix);
  return FW_OK;
}

error8 maps_dst_parse(const str8 str, FwDstKey* key) {
  if (str.str == NULL || key == NULL)
    return FW_ERR_NULL;

  memset(key, 0, sizeof(*key));

  if (memchr(str.str, ':', str.s_str) != NULL) {
    FwCidr6Key net = {0};
    const error8 err = maps_cidr6_parse(str, &net);
    if (err != FW_OK)
      return err;
    key->prefixlen = FW_DST_FIXED_BITS + net.prefixlen;
    memcpy(key->addr, net.addr, sizeof(key->addr));
    return FW_OK;
  }

  /* IPv4 goes in IPv4-mapped form: ::ffff:a.b.c.d/(96 + len). */
  FwCidrKey net = {0};
  const error8 err = maps_cidr_parse(str, &net);
  if (err != FW_OK)
    return err;
  key->prefixlen = FW_DST_FIXED_BITS + FW_DST_V4_BITS + net.prefixlen;
  key->addr[2]   = htonl(0x0000FFFFu);
  key->addr[3]   = net.addr;
  return FW_OK;
}

error8 maps_proto_parse(const str8 str, u8* proto) {
  if (str.str == NULL || proto == NULL)
    return FW_ERR_NULL;

  if (str.s_str == 3 && memcmp(str.str, "tcp", 3) == 0) {
    *proto = IPPROTO_TCP;
    return FW_OK;
  }

  if (str.s_str == 3 && memcmp(str.str, "udp", 3) == 0) {
    *proto = IPPROTO_UDP;
    return FW_OK;
  }

  return FW_ERR_RULE_BAD_PROTO;
}

error8 maps_counter_sum(const i32 fd, const u32 rule_id, FwCounter* out) {
  if (out == NULL)
    return FW_ERR_NULL;
  if (fd < 0)
    return FW_ERR_INVAL;

  const i32 nr_cpus = libbpf_num_possible_cpus();
  if (nr_cpus <= 0)
    return FW_ERR_INVAL;

  /* A per-CPU map returns nr_cpus values, each padded to 8 bytes. */
  const u32 s_value = (u32)((sizeof(FwCounter) + 7u) & ~7u);
  u8* values = calloc((u64)nr_cpus, s_value);
  if (values == NULL)
    return FW_ERR_NOMEM;

  u32 key = rule_id;
  if (bpf_map_lookup_elem(fd, &key, values) != 0) {
    free(values);
    return FW_ERR_MAP_LOOKUP;
  }

  FwCounter total = {0};
  for (i32 cpu = 0; cpu < nr_cpus; cpu++) {
    const FwCounter* counter = (const FwCounter*)(values + (u64)cpu * s_value);
    total.packets += counter->packets;
    total.bytes   += counter->bytes;
  }

  free(values);
  *out = total;
  return FW_OK;
}
