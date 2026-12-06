/* Self-check for the rule parsers in lib/maps (no root, no BPF): make check */

#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "maps.h"

static str8 s(const char* c) { return string8_create(strlen(c), (u8*)c); }

i32 main(void) {
  /* IPv4: host bits are zeroed, bad input refused. */
  FwCidrKey k4 = {0};
  assert(maps_cidr_parse(s("10.1.2.3/8"), &k4) == FW_OK);
  assert(k4.prefixlen == 8 && k4.addr == inet_addr("10.0.0.0"));
  assert(maps_cidr_parse(s("10.0.0.0/33"), &k4) != FW_OK);
  assert(maps_cidr_parse(s("10.0.0.0"), &k4) != FW_OK);
  assert(maps_cidr_parse(s("10.0.0.0/-1"), &k4) != FW_OK);

  /* IPv6: masking across word boundaries. */
  FwCidr6Key k6 = {0};
  assert(maps_cidr6_parse(s("2001:db8:aaaa:bbbb::1/40"), &k6) == FW_OK);
  struct in6_addr want;
  inet_pton(AF_INET6, "2001:db8:aa00::", &want);
  assert(k6.prefixlen == 40 && memcmp(k6.addr, &want, 16) == 0);
  assert(maps_cidr6_parse(s("::/0"), &k6) == FW_OK && k6.addr[0] == 0 && k6.addr[3] == 0);
  assert(maps_cidr6_parse(s("::1/129"), &k6) != FW_OK);
  assert(maps_cidr6_parse(s("2001:db8::zz/64"), &k6) != FW_OK);

  /* Destinations: IPv4 is stored IPv4-mapped, as connect6 sees ::ffff:a.b.c.d. */
  FwDstKey d = {0};
  assert(maps_dst_parse(s("192.168.1.77/24"), &d) == FW_OK);
  assert(d.prefixlen == FW_DST_FIXED_BITS + FW_DST_V4_BITS + 24);
  assert(d.addr[0] == 0 && d.addr[1] == 0 && d.addr[2] == htonl(0xFFFF));
  assert(d.addr[3] == inet_addr("192.168.1.0"));
  assert(d.port == 0 && d.proto == 0 && d.pad == 0);

  assert(maps_dst_parse(s("fd00::5/64"), &d) == FW_OK);
  assert(d.prefixlen == FW_DST_FIXED_BITS + 64 && d.addr[2] == 0 && d.addr[3] == 0);

  u8 proto = 0;
  assert(maps_proto_parse(s("tcp"), &proto) == FW_OK && proto == IPPROTO_TCP);
  assert(maps_proto_parse(s("icmp"), &proto) != FW_OK);

  puts("maps_test: ok");
  return 0;
}
