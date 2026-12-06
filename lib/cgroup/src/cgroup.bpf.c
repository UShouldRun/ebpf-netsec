#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "maps.bpf.h"
#include "cgroup.h"

// ================# PRIVATE #================

/* The destination of this socket call as an IPv6 address; IPv4 becomes ::ffff:a.b.c.d,
 * the same form the controller stores IPv4 rules in. */
static __always_inline void __cgroup_addr(const struct bpf_sock_addr* ctx, const u8 family, u32 addr[4]) {
  if (family == FW_FAMILY_IPV4) {
    addr[0] = 0;
    addr[1] = 0;
    addr[2] = bpf_htonl(0x0000FFFF);
    addr[3] = ctx->user_ip4;
  } else {
    addr[0] = ctx->user_ip6[0];
    addr[1] = ctx->user_ip6[1];
    addr[2] = ctx->user_ip6[2];
    addr[3] = ctx->user_ip6[3];
  }
}

/* Guarded destination: only the allow-listed workloads may reach it. Anything else is open.
 * The specific port is tried first, then the network's any-port guard. */
static __always_inline bool __cgroup_connect_allowed(const struct bpf_sock_addr* ctx, const u32 addr[4],
                                                     u32* rule_id) {
  FwDstKey dst = {
    .prefixlen = FW_DST_FIXED_BITS + 128,
    .port      = bpf_ntohs((u16)ctx->user_port),
    .proto     = (u8)ctx->protocol,
    .pad       = 0,
  };
  __builtin_memcpy(dst.addr, addr, sizeof(dst.addr));

  FwGuard* guard = bpf_map_lookup_elem(&fw_cg_guard, &dst);
  if (guard == NULL) {
    dst.port  = 0;
    dst.proto = 0;
    guard = bpf_map_lookup_elem(&fw_cg_guard, &dst);
  }
  if (guard == NULL)
    return true;

  FwCgroupKey key = {0}; /* hash keys compare byte-for-byte */
  key.dst = guard->dst;

  /* An allow-listed cgroup covers its whole subtree: a container runtime puts the
   * workload (and every `exec`) in sub-cgroups of the scope the rule names.
   * Unrolled: without CAP_PERFMON, older verifiers (Linux 6.8) also walk the mispredicted
   * side of the exit test (Spectre v1), so a rolled loop never ends ("jumps too complex"). */
#pragma unroll
  for (i32 level = 1; level <= FW_CG_MAX_DEPTH; level++) {
    key.cgroup_id = bpf_get_current_ancestor_cgroup_id(level);
    if (key.cgroup_id == 0) /* past the task's own cgroup */
      break;
    if (bpf_map_lookup_elem(&fw_cg_connect, &key) != NULL)
      return true;
  }

  *rule_id = guard->rule.id;
  return false;
}

static __always_inline bool __cgroup_bind_denied(const struct bpf_sock_addr* ctx, u32* rule_id) {
  FwPortKey port = {
    .port  = bpf_ntohs((u16)ctx->user_port),
    .proto = (u8)ctx->protocol,
    .pad   = 0,
  };

  FwRule* rule = bpf_map_lookup_elem(&fw_cg_bind, &port);
  if (rule == NULL)
    return false;

  *rule_id = rule->id;
  return true;
}

static __always_inline void __cgroup_log(const struct bpf_sock_addr* ctx, const u64 cgroup_id, const u32 rule_id,
                                         const u32 addr[4], const u8 family, const FwReason reason) {
  FwEvent event = {
    .ts_ns     = bpf_ktime_get_ns(),
    .cgroup_id = cgroup_id,
    .rule_id   = rule_id,
    .dport     = bpf_ntohs((u16)ctx->user_port),
    .proto     = (u8)ctx->protocol,
    .reason    = (u8)reason,
    .family    = family,
  };

  if (family == FW_FAMILY_IPV4)
    event.daddr[0] = addr[3];
  else
    __builtin_memcpy(event.daddr, addr, sizeof(event.daddr));

  fw_log(&event);
}

/* connect(2) and unconnected UDP sendto(2): the same egress policy. */
static __always_inline i32 __cgroup_egress(struct bpf_sock_addr* ctx, const u8 family) {
  const u64 cgroup_id = bpf_get_current_cgroup_id();
  u32 addr[4];
  u32 rule_id = 0;

  __cgroup_addr(ctx, family, addr);

  if (__cgroup_connect_allowed(ctx, addr, &rule_id))
    return CG_ALLOW;

  fw_count(rule_id, 0);
  __cgroup_log(ctx, cgroup_id, rule_id, addr, family, FW_REASON_CONNECT);
  return CG_DENY;
}

static __always_inline i32 __cgroup_bind(struct bpf_sock_addr* ctx, const u8 family) {
  u32 rule_id = 0;

  if (!__cgroup_bind_denied(ctx, &rule_id))
    return CG_ALLOW;

  u32 addr[4];
  __cgroup_addr(ctx, family, addr);

  fw_count(rule_id, 0);
  __cgroup_log(ctx, bpf_get_current_cgroup_id(), rule_id, addr, family, FW_REASON_BIND);
  return CG_DENY;
}

// ================# PROGRAMS #================

/* Both families on every hook: an IPv6 socket must not walk around an IPv4 rule
 * (::ffff:a.b.c.d arrives here as IPv6 and matches the IPv4-mapped rule), and
 * sendmsg covers UDP datagrams sent without connect(2). */

SEC("cgroup/connect4")
i32 fw_connect4(struct bpf_sock_addr* ctx) {
  return __cgroup_egress(ctx, FW_FAMILY_IPV4);
}

SEC("cgroup/connect6")
i32 fw_connect6(struct bpf_sock_addr* ctx) {
  return __cgroup_egress(ctx, FW_FAMILY_IPV6);
}

SEC("cgroup/sendmsg4")
i32 fw_sendmsg4(struct bpf_sock_addr* ctx) {
  return __cgroup_egress(ctx, FW_FAMILY_IPV4);
}

SEC("cgroup/sendmsg6")
i32 fw_sendmsg6(struct bpf_sock_addr* ctx) {
  return __cgroup_egress(ctx, FW_FAMILY_IPV6);
}

SEC("cgroup/bind4")
i32 fw_bind4(struct bpf_sock_addr* ctx) {
  return __cgroup_bind(ctx, FW_FAMILY_IPV4);
}

SEC("cgroup/bind6")
i32 fw_bind6(struct bpf_sock_addr* ctx) {
  return __cgroup_bind(ctx, FW_FAMILY_IPV6);
}
