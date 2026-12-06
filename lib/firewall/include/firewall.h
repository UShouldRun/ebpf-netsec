#ifndef __FIREWALL_H__
#define __FIREWALL_H__

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>

#include "utils.h"
#include "error.h"
#include "maps.h"

/**
 * @file firewall.h
 * @brief BPF object lifecycle: one linked fw.bpf.o, one skeleton, both layers
 *
 * * Lifecycle:
 * - firewall_open:   open skeleton → resize maps → load (the verifier runs here).
 * - firewall_attach: XDP on the interface, connect4/6, sendmsg4/6 and bind4/6 on the cgroup.
 * Call it after the rules are in the maps: attaching first would run the programs on
 * empty maps, and everything would pass until the rules land.
 * - firewall_verify: re-attach anything detached from outside (tamper repair).
 * - firewall_pin:    pin the links in bpffs: the firewall now outlives the controller, so a
 * crash or kill -9 leaves it enforcing the last policy (fail-closed).
 * - firewall_stop:   unpin, for a deliberate stop: firewall_close then detaches.
 * - firewall_close:  release; what is pinned stays attached.
 *
 * * Pinning (opts.pin_dir, one directory per interface):
 * - Only links are pinned, never maps. A pinned map can be opened by any process holding
 * CAP_BPF that can open the file, including a root-uid one; an unpinned map is reachable
 * only by id, which needs CAP_SYS_ADMIN. That removes the map-tamper route of M5.
 * - Takeover: links a previous fw left pinned (crash, -k) get this run's program swapped in
 * (bpf_link_update), atomically: the interface is never without a firewall. A defunct
 * link (detached meanwhile) is unpinned and replaced by a fresh attach.
 * - The directory is locked (flock) while fw runs: a second fw on it is refused.
 * - A directory fw cannot create (no write access to bpffs) is warned about and skipped:
 * that run fails open.
 *
 * * Privileges: CAP_BPF + CAP_NET_ADMIN only (never CAP_SYS_ADMIN), plus write access to bpffs.
 */

enum fw_map {
  FW_MAP_CIDR = 0,
  FW_MAP_CIDR6,
  FW_MAP_PORTS,
  FW_MAP_RATE_CFG,
  FW_MAP_RATE,
  FW_MAP_RATE6,
  FW_MAP_RATE_GLOBAL,
  FW_MAP_CG_CONNECT,
  FW_MAP_CG_BIND,
  FW_MAP_CG_GUARD,
  FW_MAP_COUNTERS,
  FW_MAP_EVENTS,
  FW_MAP_STATS,
  FW_MAP_COUNT /* keep last */
};

typedef enum   fw_map        FwMap;
typedef struct firewall      Firewall;
typedef struct firewall_opts FirewallOpts;

struct firewall_opts {
  str8
    ifname,      /* XDP interface, e.g. "eth0" */
    cgroup_path, /* cgroup v2 parent, e.g. "/sys/fs/cgroup/fw.slice"; NULL = skip layer 2 */
    pin_dir;     /* bpffs directory for the links, STR8_NULL = don't pin (fails open) */
  u32
    s_cidr,      /* CIDR map entries, 0 = FW_MAX_CIDR (the 1k/10k/100k runs) */
    s_ports,     /* port map entries, 0 = FW_MAX_PORTS */
    s_rate,      /* tracked sources, 0 = FW_MAX_RATE */
    s_cgroup;    /* cgroup policy entries, 0 = FW_MAX_CGROUP */
  bool xdp_generic; /* SKB mode for veth / VMs (slower; state it in the benchmarks).
                     * false = native only: attach fails instead of silently falling back. */
};

error8 firewall_open   (Firewall** fw, const FirewallOpts* opts);
error8 firewall_attach (Firewall* fw);
error8 firewall_pin    (Firewall* fw);
void   firewall_stop   (Firewall* fw);
void   firewall_close  (Firewall* fw);

i32    firewall_map_fd (const Firewall* fw, const FwMap map);
u32    firewall_map_max(const Firewall* fw, const FwMap map); /* max_entries, 0 if unknown */
bool   firewall_layer2 (const Firewall* fw);                  /* layer 2 requested (cgroup given) */
bool   firewall_pinned (const Firewall* fw);                  /* links pinned: survives fw's exit */
error8 firewall_verify (Firewall* fw, u32* repaired);         /* re-attach what was detached; counts repairs */

#endif // !__FIREWALL_H__
