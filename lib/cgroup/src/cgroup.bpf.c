#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "maps.bpf.h"
#include "cgroup.h"

// ================# PRIVATE #================

static __always_inline FwPortKey __cgroup_port_key(const struct bpf_sock_addr* ctx) {
  FwPortKey key = {
    .port  = bpf_ntohs((u16)ctx->user_port),
    .proto = (u8)ctx->protocol,
    .pad   = 0,
  };
  return key;
}

/* Guarded destination: only the allow-listed workloads may connect. Anything else is open.
 * The specific port is tried first, then the network's any-port guard. */
static __always_inline bool __cgroup_connect_allowed(const struct bpf_sock_addr* ctx, const u32 daddr,
                                                     const u64 cgroup_id, u32* rule_id) {
  FwDstKey dst = {
    .prefixlen = FW_DST_FIXED_BITS + 32,
    .port      = bpf_ntohs((u16)ctx->user_port),
    .proto     = (u8)ctx->protocol,
    .pad       = 0,
    .addr      = daddr,
  };

  FwGuard* guard = bpf_map_lookup_elem(&fw_cg_guard, &dst);
  if (guard == NULL) {
    dst.port  = 0;
    dst.proto = 0;
    guard = bpf_map_lookup_elem(&fw_cg_guard, &dst);
  }
  if (guard == NULL)
    return true;

  FwCgroupKey key = {0}; /* zeroes pad: hash keys compare byte-for-byte */
  key.cgroup_id = cgroup_id;
  key.dst       = guard->dst;

  if (bpf_map_lookup_elem(&fw_cg_connect, &key) != NULL)
    return true;

  *rule_id = guard->rule.id;
  return false;
}

static __always_inline bool __cgroup_bind_denied(const struct bpf_sock_addr* ctx, u32* rule_id) {
  FwPortKey port = __cgroup_port_key(ctx);

  FwRule* rule = bpf_map_lookup_elem(&fw_cg_bind, &port);
  if (rule == NULL)
    return false;

  *rule_id = rule->id;
  return true;
}

/* daddr is the IPv4 destination (mapped too); native IPv6 events carry 0. */
static __always_inline void __cgroup_log(const struct bpf_sock_addr* ctx, const u64 cgroup_id,
                                         const u32 rule_id, const u32 daddr, const FwReason reason) {
  FwEvent event = {
    .ts_ns     = bpf_ktime_get_ns(),
    .cgroup_id = cgroup_id,
    .rule_id   = rule_id,
    .daddr     = daddr,
    .dport     = bpf_ntohs((u16)ctx->user_port),
    .proto     = (u8)ctx->protocol,
    .reason    = (u8)reason,
  };
  fw_log(&event);
}

static __always_inline i32 __cgroup_connect(struct bpf_sock_addr* ctx, const u32 daddr) {
  const u64 cgroup_id = bpf_get_current_cgroup_id();
  u32 rule_id = 0;

  if (__cgroup_connect_allowed(ctx, daddr, cgroup_id, &rule_id))
    return CG_ALLOW;

  fw_count(rule_id, 0);
  __cgroup_log(ctx, cgroup_id, rule_id, daddr, FW_REASON_CONNECT);
  return CG_DENY;
}

static __always_inline i32 __cgroup_bind(struct bpf_sock_addr* ctx, const u32 daddr) {
  u32 rule_id = 0;

  if (!__cgroup_bind_denied(ctx, &rule_id))
    return CG_ALLOW;

  fw_count(rule_id, 0);
  __cgroup_log(ctx, bpf_get_current_cgroup_id(), rule_id, daddr, FW_REASON_BIND);
  return CG_DENY;
}

// ================# PROGRAMS #================

/* Both families are hooked: an IPv6 socket (including a v4-mapped address)
 * would otherwise walk around every IPv4 rule.
 *
 * TODO (security): only connect() and bind() are hooked. An unconnected UDP socket reaches a
 * guarded network with sendto() alone; guard cgroup/sendmsg4 and sendmsg6 the same way.
 * Raw sockets bypass every socket hook: workloads must not hold CAP_NET_RAW. */

SEC("cgroup/connect4")
i32 fw_connect4(struct bpf_sock_addr* ctx) {
  return __cgroup_connect(ctx, ctx->user_ip4);
}

SEC("cgroup/connect6")
i32 fw_connect6(struct bpf_sock_addr* ctx) {
  /* ::ffff:a.b.c.d reaches an IPv4 host through an IPv6 socket, and the kernel
   * then skips connect4: apply the IPv4 rules here. */
  if (ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 && ctx->user_ip6[2] == bpf_htonl(0x0000FFFF))
    return __cgroup_connect(ctx, ctx->user_ip6[3]);

  /* shortcut: rules are IPv4-only, so native IPv6 destinations are not guarded;
   * add an IPv6 trie if a guarded network has IPv6 addresses. */
  return CG_ALLOW;
}

SEC("cgroup/bind4")
i32 fw_bind4(struct bpf_sock_addr* ctx) {
  return __cgroup_bind(ctx, ctx->user_ip4);
}

SEC("cgroup/bind6")
i32 fw_bind6(struct bpf_sock_addr* ctx) {
  return __cgroup_bind(ctx, 0);
}
