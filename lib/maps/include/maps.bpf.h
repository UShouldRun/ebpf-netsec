#ifndef __MAPS_BPF_H__
#define __MAPS_BPF_H__

/**
 * @file maps.bpf.h
 * @brief BTF map definitions and shared helpers (kernel side only)
 *
 * * Include after vmlinux.h and <bpf/bpf_helpers.h>.
 *
 * * Why __weak:
 * - Every .bpf.c includes this header, so each object carries its own copy of the maps.
 * - When `bpftool gen object` links them into fw.bpf.o, identical weak definitions merge
 * into one map, so XDP and the cgroup hooks share the same counters and ring buffer.
 *
 * * Maps are declared as
 *   struct { __uint(type, ...); __uint(max_entries, ...); __type(key, ...); __type(value, ...); } name SEC(".maps") __weak;
 * so `bpftool gen object` can merge the copies into one shared map set.
 */

#include "maps.h"

// ================# LAYER 1 #================

/* fw_cidr: CIDR blocklist (layer 1)
 * Longest-prefix match on the source address. The LPM trie requires
 * BPF_F_NO_PREALLOC, and the lookup key uses prefixlen = 32.
 */
struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, FW_MAX_CIDR);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, FwCidrKey);
  __type(value, FwRule);
} fw_cidr SEC(".maps") __weak;

/* fw_cidr6: IPv6 CIDR blocklist (layer 1), lookup prefixlen = 128. */
struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, FW_MAX_CIDR);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, FwCidr6Key);
  __type(value, FwRule);
} fw_cidr6 SEC(".maps") __weak;

/* fw_ports: port/protocol denylist (layer 1), exact match. */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, FW_MAX_PORTS);
  __type(key, FwPortKey);
  __type(value, FwRule);
} fw_ports SEC(".maps") __weak;

/* fw_rate_cfg: rate limiter configuration (layer 1), one slot per FwRateSlot. */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, FW_RATE_SLOTS);
  __type(key, u32);
  __type(value, FwRateCfg);
} fw_rate_cfg SEC(".maps") __weak;

/* fw_rate: per-source rate state (layer 1), GCRA (see FwRateState).
 * LRU: a spoofed flood cannot fill the map permanently.
 * Shared by all CPUs: updated with compare-and-swap, so a flood spread over N CPUs
 * still gets the configured rate, not N times it.
 */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, FW_MAX_RATE);
  __type(key, u32); /* source address, network order */
  __type(value, FwRateState);
} fw_rate SEC(".maps") __weak;

/* fw_rate6: per-source rate state for IPv6, keyed by the source /64.
 * One host owns a whole /64, so a per-address bucket would be free to dodge. */
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, FW_MAX_RATE);
  __type(key, u64); /* first 64 bits of the source address */
  __type(value, FwRateState);
} fw_rate6 SEC(".maps") __weak;

/* fw_rate_global: one rate state for all sources together, so spoofed sources
 * (a fresh state each) cannot multiply the allowed rate. Shared by all CPUs. */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, u32);
  __type(value, FwRateState);
} fw_rate_global SEC(".maps") __weak;

// ================# LAYER 2 #================

/* fw_cg_connect: connect allow-list (layer 2), workload + guarded destination. */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, FW_MAX_CGROUP);
  __type(key, FwCgroupKey);
  __type(value, FwRule);
} fw_cg_connect SEC(".maps") __weak;

/* fw_cg_guard: destinations that have an allow-list (layer 2).
 * A network (and port) named by any connect rule is guarded: only the
 * allow-listed workloads may connect to it. Longest-prefix match. */
struct {
  __uint(type, BPF_MAP_TYPE_LPM_TRIE);
  __uint(max_entries, FW_MAX_CGROUP);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, FwDstKey);
  __type(value, FwGuard);
} fw_cg_guard SEC(".maps") __weak;

/* fw_cg_bind: host service ports no workload may bind (layer 2). */
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, FW_MAX_PORTS);
  __type(key, FwPortKey);
  __type(value, FwRule);
} fw_cg_bind SEC(".maps") __weak;

// ================# SHARED #================

/* fw_counters: per-rule counters (both layers).
 * Per-CPU: indexed by rule id, no contention in the hot path.
 */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FW_MAX_RULES);
  __type(key, u32); /* rule id */
  __type(value, FwCounter);
} fw_counters SEC(".maps") __weak;

/* fw_stats: firewall-wide counters (FwStat slots), per-CPU like fw_counters. */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, FW_STAT_COUNT);
  __type(key, u32);
  __type(value, FwCounter); /* packets = occurrences; bytes unused */
} fw_stats SEC(".maps") __weak;

/* fw_events: drop log to user space (both layers). */
struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, FW_RINGBUF_SIZE); /* bytes, power of 2 */
} fw_events SEC(".maps") __weak;

/* Shared helpers for both layers. */

static __always_inline void fw_count(const u32 rule_id, const u32 s_bytes) {
  /* An out-of-range id makes the lookup return NULL: the array bounds-checks it. */
  u32 key = rule_id;
  FwCounter *counter = bpf_map_lookup_elem(&fw_counters, &key);
  if (counter == NULL)
    return;

  counter->packets += 1;
  counter->bytes   += s_bytes;
}

static __always_inline void fw_log(const FwEvent* event) {
  /* Non-blocking: fails when the ring buffer is full. Count the loss so it
   * is reported, not hidden. */
  if (bpf_ringbuf_output(&fw_events, (void*)event, sizeof(*event), 0) == 0)
    return;

  u32 key = FW_STAT_RB_LOST;
  FwCounter *lost = bpf_map_lookup_elem(&fw_stats, &key);
  if (lost != NULL)
    lost->packets += 1;
}

#endif // !__MAPS_BPF_H__
