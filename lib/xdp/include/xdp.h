#ifndef __XDP_H__
#define __XDP_H__

/**
 * @file xdp.h
 * @brief Layer 1: XDP ingress (kernel side only)
 *
 * * Runs in the driver receive path, before an sk_buff exists.
 * * IPv4 and IPv6, untagged or behind up to FW_VLAN_MAX VLAN tags (802.1Q, 802.1ad);
 * IPv6 extension headers are walked to find the L4 ports.
 * * Order of checks: CIDR blocklist → port/proto denylist → per-source rate → global rate.
 * * First match drops; no match passes the packet to the stack.
 *
 * * Verifier rules that shape this code:
 * - Every read from ctx->data must be bounds-checked against ctx->data_end.
 * - Map lookups may return NULL: check before every dereference.
 * - Without CAP_PERFMON (the firewall needs only CAP_BPF + CAP_NET_ADMIN), the verifier
 * forbids a packet pointer plus a variable (Spectre v1 hardening) and pointer - pointer.
 * So everything at a variable offset (L4 ports after IPv4 options, IPv6 extension
 * headers) is read with bpf_xdp_load_bytes, and the packet size comes from
 * bpf_xdp_get_buff_len (both Linux 5.18).
 * * TCP/UDP whose ports cannot be read (tiny first fragment, truncated extension chain)
 * is dropped as evasive after the CIDR check, never passed; so is a frame with more VLAN
 * tags than FW_VLAN_MAX, whose IP header the parser does not reach.
 * * Tagged frames: the L3 header sits 4 or 8 bytes further in, so it is copied to the stack
 * with bpf_xdp_load_bytes (a packet pointer at that offset could reach the verifier as
 * pointer + variable once clang merges the branches). Untagged frames keep direct access.
 * * Rate limits are shared by all CPUs (GCRA with compare-and-swap, see FwRateState).
 */

#include "maps.h"

#define ETH_P_IP          0x0800 /* macros are not in vmlinux.h */
#define ETH_P_IPV6        0x86DD
#define ETH_P_8021Q       0x8100 /* VLAN tag */
#define ETH_P_8021AD      0x88A8 /* service tag (QinQ outer) */
#define ETH_P_QINQ1       0x9100 /* pre-standard QinQ outer tag */
#define ETH_HLEN          14
#define IP_FRAG_OFF_MASK  0x1FFF /* fragment offset bits (not the MF flag) */
#define IP6_FRAG_OFF_MASK 0xFFF8 /* IPv6 fragment header: offset bits */

/* IPv6 next-header values that are extension headers, not L4. */
#define NH_HOPOPTS  0
#define NH_ROUTING  43
#define NH_FRAGMENT 44
#define NH_AH       51
#define NH_DSTOPTS  60

/* Extension headers walked before giving up. An attacker can chain them to push
 * the L4 header out of reach; past this many the packet is dropped as evasive.
 * Legitimate traffic rarely carries more than two. */
#define FW_IPV6_EXT_MAX   6

/* VLAN tags parsed: one (802.1Q) or two (QinQ). A third tag hides L3 from the parser,
 * so the frame is dropped as evasive rather than passed unchecked. */
#define FW_VLAN_MAX       2

/* GCRA compare-and-swap attempts before a contended rate state counts as over the rate. */
#define FW_RATE_CAS_TRIES 4
#define FW_NSEC_PER_SEC   1000000000ULL
#define FW_RATE_BURST_MAX (1ULL << 32) /* larger bursts are capped: the GCRA limit stays in 64 bits */

/* Dropped packets are sampled into the ring buffer: 1 in FW_LOG_SAMPLE.
 * Must be a power of two; 1 logs every drop (make BPF_EXTRA=-DFW_LOG_SAMPLE=1). */
#ifndef FW_LOG_SAMPLE
#define FW_LOG_SAMPLE     1024
#endif

enum xdp_parse_result {
  XDP_PARSE_OK = 0,
  XDP_PARSE_SHORT,       /* truncated header: let the stack decide */
  XDP_PARSE_OTHER,       /* neither IPv4 nor IPv6 (ARP, ...), tagged or not: pass */
  XDP_PARSE_FRAGMENT,    /* non-first fragment: no L4 header, L3 checks only */
  XDP_PARSE_EVASIVE      /* L4 or L3 out of reach: extension chain or VLAN stack too long: drop */
};

typedef enum   xdp_parse_result XdpParseResult;
typedef struct xdp_packet       XdpPacket;
typedef struct xdp_vlan_hdr     XdpVlanHdr;

/* One VLAN tag, after the Ethernet addresses (vmlinux.h may not carry struct vlan_hdr). */
struct xdp_vlan_hdr {
  u16 tci;   /* priority, DEI, VLAN id */
  u16 proto; /* ethertype of what follows, network order */
};

struct xdp_packet {
  u32 saddr[4]; /* source address, network order; IPv4 in saddr[0] */
  u32 daddr[4]; /* destination address, network order; IPv4 in daddr[0] */
  u32 s_pkt;    /* packet size (data_end - data), for the byte counters */
  u16 sport;    /* source port, host order (0 if not TCP/UDP) */
  u16 dport;    /* destination port, host order (0 if not TCP/UDP) */
  u8  proto;    /* IPPROTO_* (IPv6: the L4 next header, after extensions) */
  u8  family;   /* FW_FAMILY_IPV4 / FW_FAMILY_IPV6; 0 = L3 not reached */
};

#endif // !__XDP_H__
