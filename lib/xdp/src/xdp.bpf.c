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
    *data     = (void*)(long)ctx->data,
    *data_end = (void*)(long)ctx->data_end;

  struct ethhdr* eth = data;
  if ((void*)(eth + 1) > data_end)
    return XDP_PARSE_SHORT;

  if (eth->h_proto != bpf_htons(ETH_P_IP))
    return XDP_PARSE_NOT_IPV4;

  struct iphdr* ip = (void*)(eth + 1);
  if ((void*)(ip + 1) > data_end)
    return XDP_PARSE_SHORT;

  /* IPv4 ihl is variable: first prove the fixed header fits, then ihl * 4. */
  u32 ihl = (u32)ip->ihl * 4;
  if (ihl < (u32)sizeof(struct iphdr))
    return XDP_PARSE_SHORT;
  if ((u8*)ip + ihl > (u8*)data_end)
    return XDP_PARSE_SHORT;

  pkt->saddr = ip->saddr;
  pkt->daddr = ip->daddr;
  pkt->proto = ip->protocol;
  pkt->sport = 0;
  pkt->dport = 0;
  pkt->s_pkt = (u32)((long)data_end - (long)data);

  /* Non-first fragment: the L4 header is absent, so only L3 checks apply. */
  if (bpf_ntohs(ip->frag_off) & IP_FRAG_OFF_MASK)
    return XDP_PARSE_FRAGMENT;

  if (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP) {
    void* l4 = (void*)((u8*)ip + ihl);
    if ((u8*)l4 + 4 > (u8*)data_end)
      return XDP_PARSE_SHORT;

    u16* ports = l4;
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
