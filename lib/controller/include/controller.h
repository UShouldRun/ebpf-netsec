#ifndef __CONTROLLER_H__
#define __CONTROLLER_H__

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>

#include <alloc/alloc.h>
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
 * - cidr    <a.b.c.d/len>                     layer 1, drop source prefix
 * - port    <tcp|udp> <port>                  layer 1, drop destination port
 * - rate    <pps> <burst>                     layer 1, per-source token bucket
 * - connect <cgroup-path> <a.b.c.d/len> [<tcp|udp> <port>]
 *                                             layer 2, allow-list connect(2): the network
 *                                             (or that port on it) becomes guarded, and
 *                                             only allow-listed cgroups may reach it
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
 * * Memory: one Arena holds the whole rule load (file buffer, split lines, tokens) and is
 * reset after it, so a reload (e.g. on SIGHUP) never grows the controller.
 * - arena_alloc refuses a single allocation > s_arena: size it from the file (see load_rules).
 */

struct ring_buffer; /* libbpf, opaque */

typedef struct controller Controller;

struct controller {
  Firewall* fw;                /* the loaded firewall it drives */
  struct ring_buffer* events;  /* consumer of the drop log */
  Arena* arena;                /* rule-load scratch, reset after every load */
  u32 s_rules;                 /* rules loaded = next rule id */
  u32 gen;                     /* load generation, stamped on every map entry */
  bool dry_run;                /* parse and validate only: the rule handlers skip map writes */
  volatile bool running;       /* cleared by the signal handler (main.c uses it) */
};

error8 controller_init          (Controller* ctl, Firewall* fw);
error8 controller_load_rules    (Controller* ctl, const str8 path);
error8 controller_dump_counters (Controller* ctl, FILE* file);
error8 controller_poll          (Controller* ctl, const i32 timeout_ms);
void   controller_free          (Controller* ctl);

#endif // !__CONTROLLER_H__
