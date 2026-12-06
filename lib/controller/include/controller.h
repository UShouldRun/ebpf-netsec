#ifndef __CONTROLLER_H__
#define __CONTROLLER_H__

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>

#include <string8/string8.h>

#include "utils.h"
#include "error.h"
#include "firewall.h"

/**
 * @file controller.h
 * @brief User-space policy: rule file → maps, counters export, drop log
 *
 * * Policy lives in maps: applying rules never reloads or re-attaches a program.
 *
 * * Rule file (one rule per line, '#' starts a comment):
 * - cidr    <a.b.c.d/len | x:y::/len>         layer 1, drop source prefix
 * - port    <tcp|udp> <port>                  layer 1, drop destination port (both families)
 * - rate    <pps> <burst>                     layer 1, per-source token bucket (IPv6: per /64)
 * - rate-global <pps> <burst>                 layer 1, one bucket for all sources together,
 *                                             so spoofed sources cannot multiply the rate
 * - connect <cgroup-path> <cidr> [<tcp|udp> <port>]
 *                                             layer 2, allow-list connect(2) and UDP sendto(2):
 *                                             the network (or that port on it, IPv4 or IPv6)
 *                                             becomes guarded, only allow-listed cgroups reach it
 * - bind    <tcp|udp> <port>                  layer 2, deny bind(2) on host service ports
 *
 * * Each rule gets a rule id (its index among the rules) that keys fw_counters;
 * fw_counters is sized at open to hold as many rules as the rule maps can.
 *
 * * Reload (controller_load_rules again, e.g. on SIGHUP):
 * - The whole file is parsed first; a bad file changes nothing and the old policy stays.
 * - New entries are written over the old ones, then entries of the previous load are
 * deleted, so removed rules stop matching and the maps are never empty in between.
 * - A file without a `rate` line disables the rate limit. Counters restart from zero,
 * since rule ids are line positions and may now name different rules.
 *
 * * Audit (controller_audit, every few seconds; tamper repair):
 * - After every apply the controller keeps a digest of each policy map (keys and values,
 * generation masked out). The audit re-reads the maps and compares; it writes nothing
 * while they match.
 * - Each call reads at most FW_AUDIT_BUDGET entries and resumes where the last one stopped
 * (ControllerCursor), so its cost per period is bounded whatever the rule count: a policy
 * of N entries is checked in full every ceil(N / FW_AUDIT_BUDGET) periods.
 * Time: O(FW_AUDIT_BUDGET) bpf() calls per call. Space: O(1).
 * - A map that differs was changed from outside (bpftool, bpf_map_get_fd_by_id): the rules
 * are re-applied from memory as a new generation, which restores deleted and changed
 * entries, and the sweep removes injected ones. Counters are kept.
 *
 * * Memory: the rule file is kept in one malloc'd buffer (tokens point into it) for the
 * audit; a reload swaps it only once the new file has validated.
 */

#define FW_AUDIT_BUDGET 4096 /* policy entries the audit reads per call (~7 ms of CPU) */

struct ring_buffer; /* libbpf, opaque */

typedef struct controller        Controller;
typedef struct controller_cursor ControllerCursor;

/* A position in the audit's walk over the policy maps, kept between calls. */
struct controller_cursor {
  u8  key[32];                 /* next key to read in the current map (FwCgroupKey is the largest) */
  u64
    sum,                       /* digest of the entries read so far in this map */
    n;                         /* entries read so far in this map */
  u32 map;                     /* index into the policy maps */
  bool
    open,                      /* the walk of this map has begun */
    have;                      /* key holds an entry still to read */
};

struct controller {
  Firewall* fw;                /* the loaded firewall it drives */
  struct ring_buffer* events;  /* consumer of the drop log */
  u8* rules;                   /* the loaded rule file, kept for the audit */
  u64 s_rules_buf;             /* its size in bytes */
  u32 s_rules;                 /* rules loaded = next rule id */
  u32 gen;                     /* load generation, stamped on every map entry */
  bool dry_run;                /* parse and validate only: the rule handlers skip map writes */
  bool audit;                  /* re-applying from memory after a tamper was seen */
  u64 digest[FW_MAP_COUNT];    /* policy maps as the last apply left them */
  ControllerCursor cursor;     /* where the audit resumes */
  volatile bool running;       /* cleared by the signal handler (main.c uses it) */
};

error8 controller_init          (Controller* ctl, Firewall* fw);
error8 controller_load_rules    (Controller* ctl, const str8 path);
error8 controller_audit         (Controller* ctl, u32* repaired); /* maps changed from outside, repaired */
error8 controller_dump_counters (Controller* ctl, FILE* file);
error8 controller_poll          (Controller* ctl, const i32 timeout_ms);
void   controller_free          (Controller* ctl);

#endif // !__CONTROLLER_H__
