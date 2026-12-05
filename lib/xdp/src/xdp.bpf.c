#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "maps.bpf.h"
#include "xdp.h"

_Static_assert((FW_LOG_SAMPLE & (FW_LOG_SAMPLE - 1)) == 0,
               "FW_LOG_SAMPLE must be a power of two");

// ================# PRIVATE #================

static __always_inline XdpParseResult __xdp_parse(struct xdp_md* ctx, XdpPacket* pkt) {
  void
    *data     = (void*)(u64)ctx->data,
    *data_end = (void*)(u64)ctx->data_end;

  struct ethhdr* eth = data;
  if ((void*)(eth + 1) > data_end)
    return XDP_PARSE_SHORT;

  if (eth->h_proto != bpf_htons(ETH_P_IP))
    return XDP_PARSE_NOT_IPV4;

  struct iphdr* ip = (void*)(eth + 1);
  if ((void*)(ip + 1) > data_end)
    return XDP_PARSE_SHORT;

  /* IPv4 ihl is variable (options): the L4 header starts at a computed offset. */
  const u32 ihl = (u32)ip->ihl * 4;
  if (ihl < (u32)sizeof(struct iphdr))
    return XDP_PARSE_SHORT;

  pkt->saddr = ip->saddr;
  pkt->daddr = ip->daddr;
  pkt->proto = ip->protocol;
  pkt->sport = 0;
  pkt->dport = 0;
  pkt->s_pkt = (u32)bpf_xdp_get_buff_len(ctx); /* data_end - data is pointer - pointer: !root forbids it */

  /* Non-first fragment: the L4 header is absent, so only L3 checks apply. */
  if (bpf_ntohs(ip->frag_off) & IP_FRAG_OFF_MASK)
    return XDP_PARSE_FRAGMENT;

  if (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP) {
    /* Not ip + ihl: a packet pointer plus a variable needs CAP_PERFMON (Spectre v1
     * hardening). The helper takes a plain offset and bounds-checks it itself, so the
     * firewall loads with CAP_BPF + CAP_NET_ADMIN alone; a short header fails here. */
    u16 ports[2];
    if (bpf_xdp_load_bytes(ctx, (u32)sizeof(struct ethhdr) + ihl, ports, sizeof(ports)) != 0)
      return XDP_PARSE_SHORT;

    pkt->sport = bpf_ntohs(ports[0]);
    pkt->dport = bpf_ntohs(ports[1]);
  }

  return XDP_PARSE_OK;
}

static __always_inline bool __xdp_match_cidr(const XdpPacket* pkt, u32* rule_id) {
  FwCidrKey key = {
    .prefixlen = 32, /* longest-prefix lookup for this source address */
    .addr      = pkt->saddr,
  };

  FwRule* rule = bpf_map_lookup_elem(&fw_cidr, &key);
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

/* TODO (security): the bucket is per source and per CPU, so a flood from spoofed sources gets a
 * fresh full burst per address, and N CPUs allow N times the rate. Add a global limit beside it. */
static __always_inline bool __xdp_over_rate(const XdpPacket* pkt, u32* rule_id) {
  u32 zero = 0;
  FwRateCfg* cfg = bpf_map_lookup_elem(&fw_rate_cfg, &zero);
  if (cfg == NULL || cfg->rate == 0 || cfg->burst == 0)
    return false;

  u64 now = bpf_ktime_get_ns();
  FwRateState* state = bpf_map_lookup_elem(&fw_rate, &pkt->saddr);

  /* A per-CPU map can expose a zero-initialised copy created by another CPU. */
  if (state == NULL || state->last_ns == 0) {
    FwRateState init = {
      .tokens  = cfg->burst,
      .last_ns = now,
    };
    bpf_map_update_elem(&fw_rate, &pkt->saddr, &init, BPF_ANY);

    state = bpf_map_lookup_elem(&fw_rate, &pkt->saddr);
    if (state == NULL)
      return false;
  }

  if (state->tokens > cfg->burst)
    state->tokens = cfg->burst;

  u64 elapsed = now - state->last_ns;

  /* Refill in two parts so the multiplication stays bounded. */
  u64 add = (elapsed / 1000000000ULL) * cfg->rate
          + ((elapsed % 1000000000ULL) * cfg->rate) / 1000000000ULL;

  if (add) {
    if (add >= cfg->burst - state->tokens)
      state->tokens = cfg->burst;
    else
      state->tokens += add;
    state->last_ns = now;
  }

  if (state->tokens == 0) {
    *rule_id = cfg->rule_id;
    return true;
  }

  state->tokens--;
  return false;
}

// ================# PROGRAM #================

SEC("xdp")
i32 fw_xdp(struct xdp_md* ctx) {
  XdpPacket pkt = {0};
  XdpParseResult res = __xdp_parse(ctx, &pkt);

  u32 rule_id = 0;
  FwReason reason = FW_REASON_NONE;

  if (res == XDP_PARSE_FRAGMENT) {
    /* No L4 header, but the source CIDR blocklist still applies. */
    if (!__xdp_match_cidr(&pkt, &rule_id))
      return XDP_PASS;
    reason = FW_REASON_CIDR;
  } else if (res != XDP_PARSE_OK) {
    /* TODO (security): a first fragment cut short before the ports passes here unchecked and
     * its later fragments only meet the CIDR check, so reassembly delivers it to a denied port
     * (tiny-fragment attack). Short TCP/UDP first fragments must be dropped, and the CIDR
     * check must run on every IPv4 packet before anything is passed.
     * TODO (security): IPv6 and VLAN-tagged frames also pass every rule from here; offer a
     * fail-closed mode for what the parser cannot read, then parse IPv6. */
    return XDP_PASS; /* truncated or not IPv4: let the stack decide */
  } else {
    if (__xdp_match_cidr(&pkt, &rule_id))
      reason = FW_REASON_CIDR;
    else if (__xdp_match_port(&pkt, &rule_id))
      reason = FW_REASON_PORT;
    else if (__xdp_over_rate(&pkt, &rule_id))
      reason = FW_REASON_RATE;

    if (reason == FW_REASON_NONE)
      return XDP_PASS;
  }

  fw_count(rule_id, pkt.s_pkt);

  /* Sampling keeps the ring buffer (and the ktime call) off the flood path. */
  if (FW_LOG_SAMPLE == 1 || (bpf_get_prandom_u32() & (FW_LOG_SAMPLE - 1)) == 0) {
    FwEvent event = {
      .ts_ns     = bpf_ktime_get_ns(),
      .cgroup_id = 0, /* layer 1 has no workload identity */
      .rule_id   = rule_id,
      .saddr     = pkt.saddr,
      .daddr     = pkt.daddr,
      .sport     = pkt.sport,
      .dport     = pkt.dport,
      .proto     = pkt.proto,
      .reason    = (u8)reason,
    };
    fw_log(&event);
  }

  return XDP_DROP;
}
