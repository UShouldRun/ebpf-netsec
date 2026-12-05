#ifndef __XDP_H__
#define __XDP_H__

/**
 * @file xdp.h
 * @brief Layer 1: XDP ingress (kernel side only)
 *
 * * Runs in the driver receive path, before an sk_buff exists.
 * * Order of checks: CIDR blocklist → port/proto denylist → rate limit.
 * * First match drops; no match passes the packet to the stack.
 *
 * * Verifier rules that shape this code:
 * - Every read from ctx->data must be bounds-checked against ctx->data_end.
 * - Map lookups may return NULL: check before every dereference.
 * - Without CAP_PERFMON (the firewall needs only CAP_BPF + CAP_NET_ADMIN), the verifier
 * forbids a packet pointer plus a variable (Spectre v1 hardening) and pointer - pointer.
 * So the L4 ports, at the variable offset 14 + ihl * 4, are read with bpf_xdp_load_bytes,
 * and the packet size comes from bpf_xdp_get_buff_len (both Linux 5.18).
 */

#include "maps.h"

#define ETH_P_IP          0x0800 /* macros are not in vmlinux.h */
#define ETH_P_IPV6        0x86DD
#define IP_FRAG_OFF_MASK  0x1FFF /* fragment offset bits (not the MF flag) */

/* Dropped packets are sampled into the ring buffer: 1 in FW_LOG_SAMPLE.
 * Must be a power of two; set to 1 to log every drop (useful for testing). */
#define FW_LOG_SAMPLE     1024

enum xdp_parse_result {
  XDP_PARSE_OK = 0,
  XDP_PARSE_SHORT,       /* truncated header: let the stack decide */
  XDP_PARSE_NOT_IPV4,    /* TODO: IPv6 */
  XDP_PARSE_FRAGMENT     /* non-first fragment: no L4 header */
};

typedef enum   xdp_parse_result XdpParseResult;
typedef struct xdp_packet       XdpPacket;

struct xdp_packet {
  u32 saddr; /* source address, network order */
  u32 daddr; /* destination address, network order */
  u32 s_pkt; /* packet size (bpf_xdp_get_buff_len), for the byte counters */
  u16 sport; /* source port, host order (0 if not TCP/UDP) */
  u16 dport; /* destination port, host order (0 if not TCP/UDP) */
  u8  proto; /* IPPROTO_* */
};

#endif // !__XDP_H__
