#ifndef __CGROUP_H__
#define __CGROUP_H__

/**
 * @file cgroup.h
 * @brief Layer 2: cgroup/socket hooks (kernel side only)
 *
 * * Attached once to a parent cgroup v2 (e.g. the containers' slice); applies to every child.
 * * Workload identity is bpf_get_current_cgroup_id(), the key into the policy maps,
 * so a new container needs a map entry, never a new attach.
 * * Policy:
 * - connect: a network (optionally one port on it) named by any connect rule is guarded
 * (fw_cg_guard, longest prefix); only cgroups allow-listed for that destination
 * (fw_cg_connect) may connect. Unguarded destinations stay open. A port-specific
 * guard wins over the network's any-port guard. IPv4 only, including v4-mapped IPv6.
 * - bind: ports in fw_cg_bind may not be bound by any workload under the attach point.
 * * shortcut: identity is the exact cgroup the task sits in; a container that nests
 * sub-cgroups needs bpf_get_current_ancestor_cgroup_id() at its level.
 * * shortcut: unconnected UDP sendto() is not seen by connect4/6; cover it with
 * cgroup/sendmsg4/6 if UDP egress matters.
 *
 * * Context: struct bpf_sock_addr.
 * - ctx->user_ip4 and ctx->user_port are in network order (bpf_ntohs the port).
 * - Return CG_ALLOW or CG_DENY; deny makes connect(2)/bind(2) fail with EPERM.
 */

#include "maps.h"

#define CG_DENY  0
#define CG_ALLOW 1

#endif // !__CGROUP_H__
