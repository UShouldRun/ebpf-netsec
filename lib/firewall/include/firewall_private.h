#ifndef __FIREWALL_PRIVATE_H__
#define __FIREWALL_PRIVATE_H__

#include "firewall.h"
#include "journal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/file.h>

#include <linux/if_link.h> /* XDP_FLAGS_SKB_MODE */

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "fw.skel.h" /* generated: bpftool gen skeleton build/fw.bpf.o */

/**
 * @file firewall_private.h
 * @brief Implementation details: the skeleton and the attach links
 *
 * - Links (bpf_link) instead of legacy attach: detaching is bpf_link__destroy, and a pinned
 * link keeps the program attached after the process exits.
 * - A link opened from a pin (takeover) carries its pin path; bpf_link__unpin removes it.
 * - firewall_verify compares what the kernel has attached with our program ids, so a
 * link detached from outside (bpftool link detach) is noticed and re-attached.
 */

/* Layer 2 hooks, in attach order. */
enum fw_cg_hook {
  FW_CG_CONNECT4 = 0,
  FW_CG_CONNECT6,
  FW_CG_SENDMSG4,
  FW_CG_SENDMSG6,
  FW_CG_BIND4,
  FW_CG_BIND6,
  FW_CG_HOOKS /* keep last */
};

struct firewall {
  struct fw_bpf* skel;               /* generated skeleton: programs and maps */
  struct bpf_link* xdp;              /* layer 1 attachment (native mode) */
  struct bpf_link* cg[FW_CG_HOOKS];  /* layer 2 attachments */
  i32
    ifindex,                         /* interface XDP is attached to */
    cgroup_fd,                       /* cgroup the hooks are attached to */
    pin_fd;                          /* the locked pin directory, -1 = not pinning */
  u64 cgroup_id;                     /* its id (inode), to recognise our pinned links */
  bool
    xdp_direct,                      /* generic mode: attached with bpf_xdp_attach, no bpf_link */
    persist;                         /* pinned: left attached when fw exits */
  FirewallOpts opts;                 /* copy of the options it was opened with */
};

error8 __firewall_resize      (Firewall* fw);                   /* bpf_map__set_max_entries, before load */
error8 __firewall_attach_xdp  (Firewall* fw);                   /* if_nametoindex + bpf_program__attach_xdp */
void   __firewall_detach_xdp  (Firewall* fw);
error8 __firewall_attach_hook (Firewall* fw, const u32 hook);   /* one cgroup hook on cgroup_fd */
error8 __firewall_attach_cg   (Firewall* fw);                   /* open(cgroup_path) + every hook */
error8 __firewall_pin_open    (Firewall* fw);                   /* create, lock, clear stale map pins */
error8 __firewall_pin_link    (const Firewall* fw, struct bpf_link* link, const char* name);
struct bpf_link* __firewall_takeover (Firewall* fw, const char* name, struct bpf_program* prog,
                                      const u32 type, const u64 target, const u32 attach_type, error8* err);
error8 __firewall_errno       (const i32 err, const error8 fallback); /* libbpf -errno → error8 */
u32    __firewall_prog_id     (struct bpf_program* prog);       /* kernel id of a loaded program, 0 on error */

#endif // !__FIREWALL_PRIVATE_H__
