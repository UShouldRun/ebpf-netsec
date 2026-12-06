#ifndef __MAPS_H__
#define __MAPS_H__

/**
 * @file maps.h
 * @brief Shared map types: the contract between kernel and user space
 *
 * * Include order:
 * - Kernel side: vmlinux.h first, then this header.
 * - User side:   this header directly.
 *
 * * Rules:
 * - Fixed-width types and explicit padding only: both compilers must agree on the layout.
 * - Hash keys are compared byte-for-byte, so pads must be zeroed before every lookup/update.
 */

#include "utils.h"

#define FW_MAX_RULES    1024         /* counter slots, indexed by rule id; resized at open to fit every rule map */
#define FW_MAX_CIDR     1024         /* resized at open: 1k / 10k / 100k */
#define FW_MAX_PORTS    1024
#define FW_MAX_RATE     65536        /* tracked sources (LRU-evicted) */
#define FW_MAX_CGROUP   1024
#define FW_RINGBUF_SIZE (256 * 1024) /* bytes, power of 2 */

enum fw_reason {
  FW_REASON_NONE = 0,
  FW_REASON_CIDR,                    /* layer 1 */
  FW_REASON_PORT,
  FW_REASON_RATE,
  FW_REASON_CONNECT,                 /* layer 2: connect(2) or UDP sendto(2) */
  FW_REASON_BIND,
  FW_REASON_RATE_GLOBAL,             /* layer 1, after RATE: total across sources */
  FW_REASON_EVASIVE                  /* layer 1: L4 or L3 out of reach (IPv6 extension chain, VLAN stack) */
};

/* Address family tag in events (not AF_*: no libc headers on the kernel side). */
#define FW_FAMILY_IPV4 4
#define FW_FAMILY_IPV6 6

/* fw_rate_cfg slots. */
enum fw_rate_slot {
  FW_RATE_SOURCE = 0,                /* per source (IPv4 address, IPv6 /64) */
  FW_RATE_GLOBAL,                    /* total, every source together */
  FW_RATE_SLOTS                      /* keep last */
};

/* fw_stats slots: firewall-wide counters that belong to no rule. */
enum fw_stat {
  FW_STAT_RB_LOST = 0,               /* drop-log events lost: ring buffer full */
  FW_STAT_EVASIVE,                   /* packets dropped: headers hidden past what the parser walks */
  FW_STAT_COUNT                      /* keep last */
};

typedef enum   fw_reason     FwReason;
typedef struct fw_cidr_key   FwCidrKey;
typedef struct fw_cidr6_key  FwCidr6Key;
typedef struct fw_port_key   FwPortKey;
typedef struct fw_dst_key    FwDstKey;
typedef struct fw_guard      FwGuard;
typedef struct fw_cgroup_key FwCgroupKey;
typedef struct fw_rule       FwRule;
typedef struct fw_rate_cfg   FwRateCfg;
typedef struct fw_rate_state FwRateState;
typedef struct fw_counter    FwCounter;
typedef struct fw_event      FwEvent;

struct fw_cidr_key {
  u32 prefixlen; /* prefix length in bits; an LPM trie key must start with it */
  u32 addr;      /* IPv4 address, network order (as read from struct iphdr) */
};

struct fw_cidr6_key {
  u32 prefixlen; /* 0..128 */
  u32 addr[4];   /* IPv6 address, network order (as in struct ipv6hdr) */
};

struct fw_port_key {
  u16 port;  /* destination port, host order */
  u8  proto; /* IPPROTO_TCP / IPPROTO_UDP */
  u8  pad;   /* explicit padding, zeroed: hash keys compare byte-for-byte */
};

struct fw_rule {
  u32 id;  /* rule index: which counter slot a match increments */
  u32 gen; /* controller load generation: entries of an older load are swept on reload */
};

/* A guarded destination (layer 2): network, optionally narrowed to one port.
 * LPM trie key: port and proto come first and are always matched in full,
 * so prefixlen = FW_DST_FIXED_BITS + the address prefix length. port = proto = 0 means any port.
 * One trie for both families: IPv4 is stored IPv4-mapped (::ffff:a.b.c.d, prefix 96 + len),
 * which is also what an IPv6 socket connecting to an IPv4 host presents. */
#define FW_DST_FIXED_BITS 32
#define FW_DST_V4_BITS    96 /* bits of the ::ffff:0:0/96 prefix */
struct fw_dst_key {
  u32 prefixlen; /* FW_DST_FIXED_BITS + address prefix length */
  u16 port;      /* destination port, host order; 0 = any */
  u8  proto;     /* IPPROTO_TCP / IPPROTO_UDP; 0 = any */
  u8  pad;       /* zeroed: part of the matched bits */
  u32 addr[4];   /* IPv6 (or IPv4-mapped) network, network order, host bits zeroed */
};

/* fw_cg_guard value: the rule whose counter takes the denies, and the exact
 * destination that matched (an LPM lookup returns the value, not the key). */
struct fw_guard {
  struct fw_rule  rule; /* first: the sweep reads the generation from it */
  struct fw_dst_key dst;
};

/* fw_cg_connect key: this workload may connect to this guarded destination. */
struct fw_cgroup_key {
  u64 cgroup_id;          /* workload identity: inode of its cgroup v2 directory */
  struct fw_dst_key dst;  /* the guard's destination, byte-for-byte */
};

struct fw_rate_cfg {
  u64 rate;    /* tokens added per second (packets/s) */
  u64 burst;   /* bucket capacity: the largest burst allowed */
  u32 rule_id; /* counter slot for the rate rule */
  u32 gen;     /* controller load generation (rate 0 = disabled) */
};

/* Rate limiter state: GCRA (the generic cell rate algorithm), a token bucket kept as one
 * timestamp, so every CPU can update it with a single compare-and-swap and the limit holds
 * across CPUs. A packet passes while tat - now <= (burst - 1) * interval, and moves tat on
 * by interval = 1 s / rate: up to `burst` back-to-back packets, then `rate` per second. */
struct fw_rate_state {
  u64 tat; /* theoretical arrival time of the next packet (bpf_ktime_get_ns) */
};

struct fw_counter {
  u64 packets; /* packets that matched the rule */
  u64 bytes;   /* bytes of those packets */
};

struct fw_event {
  u64 ts_ns;     /* when the drop happened */
  u64 cgroup_id; /* workload that was denied (0 on layer 1) */
  u32 rule_id;   /* rule that matched (FW_RULE_NONE: none, see reason) */
  u32 saddr[4];  /* source address, network order; IPv4 in saddr[0] */
  u32 daddr[4];  /* destination address, network order; IPv4 in daddr[0] */
  u16 sport;     /* source port, host order */
  u16 dport;     /* destination port, host order */
  u8  proto;     /* IPPROTO_* */
  u8  reason;    /* FwReason: which check dropped it */
  u8  family;    /* FW_FAMILY_IPV4 / FW_FAMILY_IPV6 */
  u8  pad[5];    /* explicit padding to 64 bytes */
};

#define FW_RULE_NONE 0xFFFFFFFFu /* event not tied to a rule (e.g. FW_REASON_EVASIVE) */

/* Both compilers must agree byte for byte; a drift here silently corrupts
 * lookups (hash keys) or the ring buffer records. */
_Static_assert(sizeof(struct fw_cidr_key) == 8,   "FwCidrKey ABI changed");
_Static_assert(sizeof(struct fw_cidr6_key) == 20, "FwCidr6Key ABI changed");
_Static_assert(sizeof(struct fw_port_key) == 4,   "FwPortKey ABI changed");
_Static_assert(sizeof(struct fw_rule) == 8,       "FwRule ABI changed");
_Static_assert(sizeof(struct fw_dst_key) == 24,    "FwDstKey ABI changed");
_Static_assert(sizeof(struct fw_guard) == 32,      "FwGuard ABI changed");
_Static_assert(sizeof(struct fw_cgroup_key) == 32, "FwCgroupKey ABI changed");
_Static_assert(sizeof(struct fw_rate_cfg) == 24,  "FwRateCfg ABI changed");
_Static_assert(sizeof(struct fw_rate_state) == 8,  "FwRateState ABI changed");
_Static_assert(sizeof(struct fw_counter) == 16,   "FwCounter ABI changed");
_Static_assert(sizeof(struct fw_event) == 64,     "FwEvent ABI changed");

#ifndef __bpf__

#include <string8/string8.h>

#include "error.h"

/* User-side helpers around the shared types. */

u32    maps_percpu_size  (const u32 s_value);                 /* nr_cpus * round_up(s_value, 8) */
error8 maps_cidr_parse   (const str8 str, FwCidrKey* key);    /* "a.b.c.d/len" */
error8 maps_cidr6_parse  (const str8 str, FwCidr6Key* key);   /* "x:y::/len" */
error8 maps_dst_parse    (const str8 str, FwDstKey* key);     /* either family; port/proto left 0 */
error8 maps_proto_parse  (const str8 str, u8* proto);         /* "tcp" | "udp" */
error8 maps_counter_sum  (const i32 fd, const u32 rule_id, FwCounter* out);

#endif /* !__bpf__ */

#endif // !__MAPS_H__
