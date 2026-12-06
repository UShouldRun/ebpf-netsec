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
 * (fw_cg_connect) may connect(2) to it or sendto(2) it over UDP. Unguarded destinations
 * stay open. A port-specific guard wins over the network's any-port guard.
 * IPv4 and IPv6 share one trie: IPv4 is stored IPv4-mapped, so an IPv6 socket aimed at
 * ::ffff:a.b.c.d meets the same rule as an IPv4 one.
 * - bind: ports in fw_cg_bind may not be bound by any workload under the attach point.
 * * A connect rule names a cgroup and covers its subtree: the task's cgroup and its
 * ancestors (bpf_get_current_ancestor_cgroup_id, up to FW_CG_MAX_DEPTH levels below
 * the root) are tried in turn, so a rule on a container's scope also covers the
 * sub-cgroups the runtime creates for the workload and for `exec`.
 * * Not covered: raw sockets (CAP_NET_RAW) build their own packets and skip these hooks;
 * containers must not hold CAP_NET_RAW (run them with --cap-drop=NET_RAW).
 *
 * * Context: struct bpf_sock_addr.
 * - ctx->user_ip4 and ctx->user_port are in network order (bpf_ntohs the port).
 * - Return CG_ALLOW or CG_DENY; deny makes connect(2)/bind(2) fail with EPERM.
 */

#include "maps.h"

#define CG_DENY  0
#define CG_ALLOW 1

#define FW_CG_MAX_DEPTH 16 /* cgroup levels walked for the allow-list */

#endif // !__CGROUP_H__
