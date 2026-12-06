#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "maps.bpf.h"
#include "xdp.h"

_Static_assert((FW_LOG_SAMPLE & (FW_LOG_SAMPLE - 1)) == 0,
               "FW_LOG_SAMPLE must be a power of two");

// ================# PRIVATE #================

/* Variable offsets (IPv4 options, IPv6 extension headers) are read with
 * bpf_xdp_load_bytes, never as packet pointer + variable: without CAP_PERFMON the
 * verifier forbids that (Spectre v1 hardening), and the firewall loads with
 * CAP_BPF + CAP_NET_ADMIN alone. Fixed offsets keep direct, bounds-checked access. */

/* TCP/UDP ports at byte offset off; anything else keeps them 0. A TCP/UDP header too
 * short to hold its ports is a tiny first fragment (RFC 1858): evasive, not short. */
static __always_inline XdpParseResult __xdp_ports(struct xdp_md* ctx, const u32 off, XdpPacket* pkt) {
  if (pkt->proto != IPPROTO_TCP && pkt->proto != IPPROTO_UDP)
    return XDP_PARSE_OK;

  u16 ports[2];
  if (bpf_xdp_load_bytes(ctx, off, ports, sizeof(ports)) != 0)
    return XDP_PARSE_EVASIVE;

  pkt->sport = bpf_ntohs(ports[0]);
  pkt->dport = bpf_ntohs(ports[1]);
  return XDP_PARSE_OK;
}

/* ip: the IPv4 header, already readable: in the packet (untagged) or copied to the stack
 * (tagged). l3_off: where it starts in the frame, for the reads that follow it. */
static __always_inline XdpParseResult __xdp_parse_ipv4(struct xdp_md* ctx, const struct iphdr* ip, const u32 l3_off, XdpPacket* pkt) {
  /* IPv4 ihl is variable (options): the L4 header starts at a computed offset. */
  const u32 ihl = (u32)ip->ihl * 4;
  if (ihl < (u32)sizeof(struct iphdr))
    return XDP_PARSE_SHORT;

  pkt->family   = FW_FAMILY_IPV4;
  pkt->saddr[0] = ip->saddr;
  pkt->daddr[0] = ip->daddr;
  pkt->proto    = ip->protocol;

  /* Non-first fragment: the L4 header is absent, so only L3 checks apply. */
  if (bpf_ntohs(ip->frag_off) & IP_FRAG_OFF_MASK)
    return XDP_PARSE_FRAGMENT;

  return __xdp_ports(ctx, l3_off + ihl, pkt);
}

static __always_inline bool __xdp_ipv6_ext(const u8 nexthdr) {
  return nexthdr == NH_HOPOPTS || nexthdr == NH_ROUTING || nexthdr == NH_FRAGMENT ||
         nexthdr == NH_AH || nexthdr == NH_DSTOPTS;
}

/* ip6: the fixed IPv6 header, already readable (packet or stack copy); l3_off as for IPv4. */
static __always_inline XdpParseResult __xdp_parse_ipv6(struct xdp_md* ctx, const struct ipv6hdr* ip6, const u32 l3_off, XdpPacket* pkt) {
  pkt->family = FW_FAMILY_IPV6;

  /* Not memcpy from ip6: clang may add the field offset from a register (BPF_X), and the
   * verifier allows pointer arithmetic only with an immediate without CAP_PERFMON. */
  if (bpf_xdp_load_bytes(ctx, l3_off + (u32)offsetof(struct ipv6hdr, saddr), pkt->saddr, sizeof(pkt->saddr)) != 0 ||
      bpf_xdp_load_bytes(ctx, l3_off + (u32)offsetof(struct ipv6hdr, daddr), pkt->daddr, sizeof(pkt->daddr)) != 0)
    return XDP_PARSE_SHORT;

  u8 nexthdr = ip6->nexthdr;
  u32 off = l3_off + (u32)sizeof(struct ipv6hdr);

  /* Walk the extension chain: each header starts with (nexthdr, hdrlen), and is at
   * least 8 bytes; the fragment header has its offset in bytes 2-3. */
#pragma unroll
  for (i32 i = 0; i < FW_IPV6_EXT_MAX; i++) {
    if (!__xdp_ipv6_ext(nexthdr)) {
      pkt->proto = nexthdr;
      return __xdp_ports(ctx, off, pkt);
    }

    u8 ext[8];
    if (bpf_xdp_load_bytes(ctx, off, ext, sizeof(ext)) != 0)
      return XDP_PARSE_EVASIVE; /* a chain cut short hides L4 just as well */

    if (nexthdr == NH_FRAGMENT) {
      pkt->proto = ext[0];
      u16 frag_off = ((u16)ext[2] << 8) | ext[3];
      if (frag_off & IP6_FRAG_OFF_MASK)
        return XDP_PARSE_FRAGMENT; /* non-first fragment: no L4 header */
      nexthdr = ext[0];
      off += 8;
      continue;
    }

    /* AH counts its length in 4-byte units (+2), the others in 8-byte units (+1). */
    off += nexthdr == NH_AH ? ((u32)ext[1] + 2) * 4 : ((u32)ext[1] + 1) * 8;
    nexthdr = ext[0];
  }

  /* Still an extension header after FW_IPV6_EXT_MAX: L4 deliberately out of reach. */
  if (__xdp_ipv6_ext(nexthdr))
    return XDP_PARSE_EVASIVE;

  pkt->proto = nexthdr;
  return __xdp_ports(ctx, off, pkt);
}

static __always_inline bool __xdp_vlan(const u16 proto) {
  return proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD) ||
         proto == bpf_htons(ETH_P_QINQ1);
}

/* A tagged frame: the L3 header at l3_off is copied to the stack, never addressed in the
 * packet (see xdp.h). */
static __always_inline XdpParseResult __xdp_parse_tagged(struct xdp_md* ctx, const u16 proto, const u32 l3_off, XdpPacket* pkt) {
  if (proto == bpf_htons(ETH_P_IP)) {
    struct iphdr ip;
    if (bpf_xdp_load_bytes(ctx, l3_off, &ip, sizeof(ip)) != 0)
      return XDP_PARSE_SHORT;

    return __xdp_parse_ipv4(ctx, &ip, l3_off, pkt);
  }

  if (proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr ip6;
    if (bpf_xdp_load_bytes(ctx, l3_off, &ip6, sizeof(ip6)) != 0)
      return XDP_PARSE_SHORT;

    return __xdp_parse_ipv6(ctx, &ip6, l3_off, pkt);
  }

  return XDP_PARSE_OTHER;
}

static __always_inline XdpParseResult __xdp_parse(struct xdp_md* ctx, XdpPacket* pkt) {
  void
    *data     = (void*)(u64)ctx->data,
    *data_end = (void*)(u64)ctx->data_end;

  struct ethhdr* eth = data;
  if ((void*)(eth + 1) > data_end)
    return XDP_PARSE_SHORT;

  pkt->s_pkt = (u32)bpf_xdp_get_buff_len(ctx); /* data_end - data is pointer - pointer: !root forbids it */

  if (eth->h_proto == bpf_htons(ETH_P_IP)) {
    struct iphdr* ip = (void*)(eth + 1);
    if ((void*)(ip + 1) > data_end)
      return XDP_PARSE_SHORT;

    return __xdp_parse_ipv4(ctx, ip, ETH_HLEN, pkt);
  }

  if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
    struct ipv6hdr* ip6 = (void*)(eth + 1);
    if ((void*)(ip6 + 1) > data_end)
      return XDP_PARSE_SHORT;

    return __xdp_parse_ipv6(ctx, ip6, ETH_HLEN, pkt);
  }

  if (!__xdp_vlan(eth->h_proto))
    return XDP_PARSE_OTHER;

  /* VLAN tags sit at fixed offsets, so they are read in place. */
  XdpVlanHdr* tag = (void*)(eth + 1);
  if ((void*)(tag + 1) > data_end)
    return XDP_PARSE_SHORT;

  if (!__xdp_vlan(tag->proto))
    return __xdp_parse_tagged(ctx, tag->proto, ETH_HLEN + (u32)sizeof(XdpVlanHdr), pkt);

  XdpVlanHdr* inner = tag + 1;
  if ((void*)(inner + 1) > data_end)
    return XDP_PARSE_SHORT;

  if (!__xdp_vlan(inner->proto))
    return __xdp_parse_tagged(ctx, inner->proto, ETH_HLEN + FW_VLAN_MAX * (u32)sizeof(XdpVlanHdr), pkt);

  /* More tags than FW_VLAN_MAX: whatever is inside is out of the parser's reach. */
  return XDP_PARSE_EVASIVE;
}

static __always_inline bool __xdp_match_cidr(const XdpPacket* pkt, u32* rule_id) {
  FwRule* rule = NULL;

  if (pkt->family == FW_FAMILY_IPV4) {
    FwCidrKey key = { .prefixlen = 32, .addr = pkt->saddr[0] };
    rule = bpf_map_lookup_elem(&fw_cidr, &key);
  } else {
    FwCidr6Key key = { .prefixlen = 128 };
    __builtin_memcpy(key.addr, pkt->saddr, sizeof(key.addr));
    rule = bpf_map_lookup_elem(&fw_cidr6, &key);
  }

  if (rule == NULL)
    return false;

  *rule_id = rule->id;
  return true;
}

static __always_inline bool __xdp_match_port(const XdpPacket* pkt, u32* rule_id) {
  if (pkt->proto != IPPROTO_TCP && pkt->proto != IPPROTO_UDP)
    return false;

  FwPortKey key = {
    .port  = pkt->dport,
    .proto = pkt->proto,
    .pad   = 0,
  };

  FwRule* rule = bpf_map_lookup_elem(&fw_ports, &key);
  if (rule == NULL)
    return false;

  *rule_id = rule->id;
  return true;
}

/* GCRA (see FwRateState): true = over the rate. Every CPU updates the same state with a
 * compare-and-swap; one that loses the race re-reads and tries again, and a state too
 * contended to update in FW_RATE_CAS_TRIES attempts counts as over: that is a flood. */
static __always_inline bool __xdp_rate_over(FwRateState* state, const FwRateCfg* cfg, const u64 now) {
  const u64 interval = FW_NSEC_PER_SEC / cfg->rate;
  if (interval == 0)
    return false; /* more than 10^9 packets/s: no limit */

  /* burst is capped so (burst - 1) * interval (interval <= 10^9) stays within 64 bits. */
  const u64 burst = cfg->burst > FW_RATE_BURST_MAX ? FW_RATE_BURST_MAX : cfg->burst;
  const u64 limit = (burst - 1) * interval;

#pragma unroll
  for (i32 i = 0; i < FW_RATE_CAS_TRIES; i++) {
    const u64 tat  = *(volatile u64*)&state->tat;
    const u64 base = tat > now ? tat : now;
    if (base - now > limit)
      return true;

    if (__sync_val_compare_and_swap(&state->tat, tat, base + interval) == tat)
      return false;
  }

  return true;
}

/* The rate state for key in map, created on first sight with tat = 0: a full burst. */
static __always_inline FwRateState* __xdp_rate_state(void* map, const void* key) {
  FwRateState* state = bpf_map_lookup_elem(map, key);
  if (state != NULL)
    return state;

  /* Another CPU may create it first: NOEXIST keeps its state, and either way it exists now. */
  const FwRateState init = { .tat = 0 };
  bpf_map_update_elem(map, key, &init, BPF_NOEXIST);

  return bpf_map_lookup_elem(map, key);
}

static __always_inline const FwRateCfg* __xdp_rate_cfg(const u32 slot) {
  u32 key = slot;
  FwRateCfg* cfg = bpf_map_lookup_elem(&fw_rate_cfg, &key);
  if (cfg == NULL || cfg->rate == 0 || cfg->burst == 0)
    return NULL;
  return cfg;
}

static __always_inline bool __xdp_over_rate(const XdpPacket* pkt, u32* rule_id) {
  const FwRateCfg* cfg = __xdp_rate_cfg(FW_RATE_SOURCE);
  if (cfg == NULL)
    return false;

  FwRateState* state = NULL;
  if (pkt->family == FW_FAMILY_IPV4) {
    state = __xdp_rate_state(&fw_rate, &pkt->saddr[0]);
  } else {
    u64 prefix = ((u64)pkt->saddr[1] << 32) | pkt->saddr[0]; /* the source /64 */
    state = __xdp_rate_state(&fw_rate6, &prefix);
  }

  if (state == NULL || !__xdp_rate_over(state, cfg, bpf_ktime_get_ns()))
    return false;

  *rule_id = cfg->rule_id;
  return true;
}

static __always_inline bool __xdp_over_global_rate(u32* rule_id) {
  const FwRateCfg* cfg = __xdp_rate_cfg(FW_RATE_GLOBAL);
  if (cfg == NULL)
    return false;

  u32 zero = 0;
  FwRateState* state = bpf_map_lookup_elem(&fw_rate_global, &zero); /* an array: always there */
  if (state == NULL || !__xdp_rate_over(state, cfg, bpf_ktime_get_ns()))
    return false;

  *rule_id = cfg->rule_id;
  return true;
}

// ================# PROGRAM #================

SEC("xdp")
i32 fw_xdp(struct xdp_md* ctx) {
  XdpPacket pkt = {0};
  XdpParseResult res = __xdp_parse(ctx, &pkt);

  u32 rule_id = FW_RULE_NONE;
  FwReason reason = FW_REASON_NONE;

  if (res == XDP_PARSE_SHORT || res == XDP_PARSE_OTHER)
    return XDP_PASS; /* truncated or not IP: let the stack decide */

  /* family 0: L3 never reached (a VLAN stack too deep), so there is no source to check. */
  if (pkt.family != 0 && __xdp_match_cidr(&pkt, &rule_id)) {
    reason = FW_REASON_CIDR;
  } else if (res == XDP_PARSE_EVASIVE) {
    /* Headers hidden past what the parser walks: the rules cannot be checked. */
    reason = FW_REASON_EVASIVE;
  } else if (res == XDP_PARSE_OK) {
    /* Non-first fragments carry no ports and are not rate-limited: their first
     * fragment already was, and the stack drops a datagram missing one. */
    if (__xdp_match_port(&pkt, &rule_id))
      reason = FW_REASON_PORT;
    else if (__xdp_over_rate(&pkt, &rule_id))
      reason = FW_REASON_RATE;
    else if (__xdp_over_global_rate(&rule_id))
      reason = FW_REASON_RATE_GLOBAL;
  }

  if (reason == FW_REASON_NONE)
    return XDP_PASS;

  if (reason == FW_REASON_EVASIVE) {
    u32 key = FW_STAT_EVASIVE;
    FwCounter* evasive = bpf_map_lookup_elem(&fw_stats, &key);
    if (evasive != NULL) {
      evasive->packets += 1;
      evasive->bytes   += pkt.s_pkt;
    }
  } else {
    fw_count(rule_id, pkt.s_pkt);
  }

  /* Sampling keeps the ring buffer (and the ktime call) off the flood path. */
  if (FW_LOG_SAMPLE == 1 || (bpf_get_prandom_u32() & (FW_LOG_SAMPLE - 1)) == 0) {
    FwEvent event = {
      .ts_ns     = bpf_ktime_get_ns(),
      .cgroup_id = 0, /* layer 1 has no workload identity */
      .rule_id   = rule_id,
      .sport     = pkt.sport,
      .dport     = pkt.dport,
      .proto     = pkt.proto,
      .reason    = (u8)reason,
      .family    = pkt.family,
    };
    __builtin_memcpy(event.saddr, pkt.saddr, sizeof(event.saddr));
    __builtin_memcpy(event.daddr, pkt.daddr, sizeof(event.daddr));
    fw_log(&event);
  }

  return XDP_DROP;
}
