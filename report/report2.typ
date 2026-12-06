#import "template.typ": report, todo, note-box

#show: report.with(
  title: "Increasing Network Security with eBPF",
  subtitle: "Assignment #2  -  Prototype and evaluation",
  authors: (
    (name: "António Lanção",    id: "up202205416"),
    (name: "David Sá",          id: "up202303580"),
    (name: "Henrique Teixeira", id: "up202306640"),
  ),
  course: "Network Security 2026/27",
  institution: "Faculty of Sciences · University of Porto",
  abstract: [
    Our Assignment \#1 report asked two questions of eBPF as a security
    substrate: which hook a defense should use, and whether the substrate
    itself can be deployed safely. We answer them with a prototype, a
    two-layer firewall: an XDP program drops IPv4 and IPv6 packets by
    source CIDR, destination port and rate before the network stack sees
    them, and cgroup socket hooks restrict which workloads may
    `connect(2)` or `sendto(2)` a network or `bind(2)` a host port. A
    user-space controller loads both with libbpf/CO-RE, changes policy at
    runtime through maps and audits them every second. All 48 positive
    and negative enforcement cases pass at both layers, and the policy
    holds on two podman containers. On one
    receive core the XDP layer drops 2.71–2.73 Mpps against 2.19–2.02 Mpps
    for nftables applying the same rules at its earliest hook (1.24–1.35×,
    widening from 1k to 100k rules) at 366–369 ns against 458–496 ns per
    packet, with no added latency and no loss of legitimate traffic; on a
    `virtio_net` NIC the same flood costs 48% less CPU with XDP. Ten
    attacks on the firewall itself (IPv6 evasion, UDP `sendto()`,
    spoofed-source floods, map tamper, a startup window) were all open on
    the first complete build and all closed on the final one. The
    firewall loads and enforces with only `CAP_BPF` and `CAP_NET_ADMIN`,
    as root or as an unprivileged user, but only after we rewrote its
    parser: the verifier refuses variable-offset packet pointer arithmetic
    without `CAP_PERFMON`. A privilege audit shows `CAP_SYS_ADMIN` alone
    suffices to run it, and a map-tamper test shows any root-uid process
    holding `CAP_BPF` can rewrite the policy through its pinned maps,
    which the self-audit repairs within a second but cannot prevent.
  ],
)

#pagebreak()

#outline(
  title: [Table of Contents],
  indent: auto,
)

#pagebreak()

= Introduction

eBPF lets verified programs run at kernel hook points and share state
with user space through maps @kernel-bpf-docs. Our Assignment \#1 report
(the state of the art) treated it as a substrate rather than a product
and drew two questions from that view, which this report answers with
measurements:

- *RQ1, the hook:* does placing a packet defense at XDP, in the driver
  receive path, cost less than the conventional mechanism (nftables)
  applying the same policy, and how does that cost scale with the size
  of the policy? A second question rides on it: can policies about
  *workloads*, which no packet field expresses, be enforced at the
  cgroup socket hooks instead?
- *RQ2, the substrate:* can the defense be deployed with least
  privilege, and what does an attacker who holds part of those
  privileges gain? The threat model of Assignment \#1, after He et al.
  @he2023crosscontainer, puts the policy maps and the capabilities of
  the loader at the centre of that question.

Both questions presuppose a firewall that enforces its policy
correctly, so correctness is measured first.

Our contributions are:

- a two-layer eBPF firewall (XDP for packets, cgroup socket hooks for
  workloads) over IPv4 and IPv6, with a controller that changes policy
  without reloading programs and repairs tampered maps and detached
  programs, about 3,200 lines of C (excluding vendored libraries);
- a policy test suite of 48 positive and negative cases covering every
  rule class at both layers, runtime reload and failure behaviour, and
  the same policy enforced on two podman containers;
- an exploit suite of ten attacks on the firewall itself, each shown
  open on the first complete build and closed on the final one;
- a benchmark harness that measures receive cost per packet on an
  isolated core, against nftables and against no filter, at 1k, 10k
  and 100k rules, and a second comparison on a `virtio_net` NIC;
- a privilege audit over seven capability sets and a map-tamper test
  over five attackers, and the verifier failure we had to design
  around to reach the least-privilege result.

§2 states the security assumptions, §3 the prototype, §4 the
methodology, §5 the results and §6 what we met during development.
§7 analyses the security of the deployment and its countermeasures,
§8 its limitations, and §9–§11 cover reproducibility, ethics and the
conclusion.

= Threat model and security assumptions

We keep the threat model of Assignment \#1 and restate the part this
prototype tests.

- *Assets:* the policy (the rule maps), the programs attached to the
  interface and the cgroup tree, and the counters and drop log that
  report what the firewall did.
- *Adversaries outside the host* send arbitrary IPv4 and IPv6 traffic
  to it, including floods from spoofed or real sources and packets
  crafted to hide their transport header. They hold no privileges on
  the host.
- *Adversaries inside the host* are workloads in cgroups under the
  attachment point (stand-ins for containers) and local processes with
  some subset of the root user's capabilities. They may try to reach
  guarded networks by any socket call, bind host service ports, or edit
  the firewall's maps and detach its programs.
- *Trusted:* the kernel, its verifier and JIT, the controller binary
  and the rule file. A verifier or JIT bug is out of scope here; that
  part of the threat model is the subject of the critique in
  @jia2023untenable, not of an experiment.

The security property we test is the one Assignment \#1 proposed:
*correct enforcement of a defined policy at lower cost than the
conventional mechanism*, deployed with no more privilege than it needs.

= Prototype architecture

#figure(
  image("figures/architecture.svg", width: 90%),
  caption: [Prototype flow. Packets meet the XDP program in the driver;
  workloads' `connect()` and `bind()` calls meet the cgroup hooks. Both
  read policy from maps the controller updates at runtime, and both feed
  the shared counters and drop log back to it.],
) <fig-arch>

The firewall (@fig-arch) is one user-space binary, `fw`, and one BPF
object linked from two layers. The layers share their counters and
their drop log: each layer declares the shared maps `__weak`, and
`bpftool gen object` merges the copies into one map each when it links
the object.

== Layer 1: XDP (packets)

The XDP program parses Ethernet, IPv4 or IPv6 and, for TCP and UDP,
the ports, then applies its checks in order; the first match drops.

#figure(
  caption: [Layer 1 rule classes and their maps.],
  table(
    columns: (auto, auto, 1fr),
    table.header[Rule class][Map][Why this map],
    [CIDR blocklist], [LPM trie], [longest-prefix match on the source address],
    [Port/protocol], [hash], [exact match on destination port and protocol],
    [Rate limit], [LRU per-CPU hash], [a per-source token bucket (IPv6 per /64, which one host controls) with no lock in the hot path; LRU so a spoofed flood cannot fill it],
    [Global rate], [per-CPU array], [one bucket for all sources together, so a new spoofed source per packet does not escape the limit],
  ),
) <tab-l1>

Each address family has its own CIDR trie; port rules apply to both.
IPv6 extension headers are walked in an unrolled loop of at most six
steps, which bounds the verifier's path count; a transport header
hidden beyond them, or a TCP or UDP header too short to hold its ports,
is dropped as *evasive* after the CIDR check (§5.4). Non-first
fragments carry no L4 header, so only the CIDR check applies to them.
Everything at a variable offset is read with `bpf_xdp_load_bytes`, for
the reason in §6.

== Layer 2: cgroup socket hooks (workloads)

`cgroup/connect4`, `connect6`, `sendmsg4`, `sendmsg6`, `bind4` and
`bind6` programs attach to a cgroup and see each socket call with the
caller's cgroup identity; no packet is parsed. A `connect` rule names a
cgroup and a network (IPv4 or IPv6, optionally one port on it). The
network becomes *guarded*: only allow-listed cgroups may reach it, by
`connect()` or by a UDP `sendto()` that never calls `connect()`, and
everything unguarded stays open. A `bind` rule forbids every workload under the attachment point
from binding a host port. Hooking the IPv6 calls matters: an IPv6
socket connecting to a `::ffff:a.b.c.d` address skips `connect4`, so
IPv4 destinations are stored IPv4-mapped in the same trie as IPv6 ones
and `connect6` meets the IPv4 rules. An allow rule covers its cgroup's
whole subtree: the program tries the caller's cgroup and each ancestor
(`bpf_get_current_ancestor_cgroup_id`), because a container runtime
puts the workload, and every `podman exec`, in sub-cgroups of the
scope the rule names.

== Controller

The controller parses a declarative rule file (`cidr`, `port`, `rate`,
`rate-global`, `connect`, `bind`) and writes the maps; it never reloads
a program to change policy. At startup the rules are written *before*
any program attaches, so the firewall is never up with empty maps. A reload (`SIGHUP`) parses
the whole file first, so a bad file changes nothing and the old policy
stays. It then writes the new entries over the old ones and deletes the
entries of the previous load, so the maps are never empty in between.
Each rule gets a per-CPU packet and byte counter, and dropped packets
are sampled (1 in 1024) into a ring buffer for the drop log, whose
losses are counted rather than hidden. With `-p`, programs and maps are
pinned in bpffs; a pinned link keeps a program attached after `fw`
exits. The controller refuses a pin directory that already holds a
previous run's objects, since pinning over them would leave the paths
pointing at maps the running firewall no longer uses (§6).

Every second (`-t`) the controller audits itself. It computes an
order-independent digest of each policy map, with the reload generation
masked out, and compares it with the digest stored after the last load;
if any map differs, it re-applies the rule file, which also removes
injected entries. It then checks that its XDP program is still the one
on the interface and that each cgroup hook is still attached, and
re-attaches what is missing. Both repairs are logged as `tamper
detected`.

= Methodology

== Environment

No traffic left our own machines. The benchmark host below ran M4 and
the privilege and tamper tests; two VM setups ran the rest
(@tab-env-vms).

#figure(
  caption: [Experimental environment.],
  table(
    columns: (auto, 1fr),
    table.header[Component][Version / setting],
    [CPU], [AMD Ryzen 7 7840HS, 8 cores / 16 threads; `performance` governor for the benchmark],
    [Kernel], [Linux 6.8.0-149-generic (Ubuntu 24.04), BTF enabled, cgroup v2],
    [Toolchain], [clang 18.1.3 (BPF), gcc 13.3.0 (user space), bpftool 7.4.0, libbpf 1.3.0],
    [Baseline], [nftables 1.0.9],
    [XDP mode], [native (driver) mode on veth],
    [Topology], [a network namespace holds the sources; a veth pair joins it to the host interface carrying the filter],
  ),
) <tab-env>

#note-box(label: "Preliminary environment")[
  These results come from one host and a veth pair, not from the two
  QEMU/KVM virtual machines planned in Assignment \#1. The comparison
  between filters is fair, since every mode pays the same veth cost,
  but absolute rates are specific to veth. In particular, veth hands
  XDP a packet already built as an `sk_buff`, so XDP pays for building
  and freeing it; on a real NIC native XDP runs before that buffer
  exists, and the gap to nftables should be larger. We therefore
  repeated the comparison on a `virtio_net` NIC (@tab-m4-nic).
]

#figure(
  caption: [Virtual machines.],
  table(
    columns: (auto, 1fr),
    table.header[Environment][Setting and use],
    [KVM guest], [Fedora 45, Linux 7.2.11, 2 vCPUs (6 for the veth benchmark), 3.8 GiB, on an AMD Ryzen 7 6800H host; clang 23.1.6, libbpf 1.7.0, bpftool 7.7.0, nftables 1.1.6, podman 6.1.3; `virtio_net` with native XDP. M3, containers, M5 and M4 on the final build.],
    [VirtualBox], [two Fedora VMs on an internal network. Exploit suite (on veth, native XDP) and containers (generic XDP).],
  ),
) <tab-env-vms>

VirtualBox could not run native XDP on its NICs: its `e1000` has no
driver support, and its paravirtualized `virtio-net` refused XDP with
`EOPNOTSUPP`, because the device does not let the guest turn off
receive offloads (`rx-gro-hw` stays on), which the `virtio_net` driver
requires.

== Correctness (M3)

`tests/run.sh` builds a namespace with an allowed and a blocked source
(layer 1) and two cgroups standing in for an allowed and a denied
container (layer 2), then checks every positive and negative case of
the rule classes in both address families, the counters and the drop
log, and runtime reload: removed rules must stop matching, kept ones
must keep matching, and a bad rule file must leave the running policy
intact. `tests/containers.sh` repeats use case B on two podman
containers.

== Privileges and tampering (M5)

`tests/privs.sh` starts `fw` under each capability set (root with its
bounding set reduced by `setpriv`, or the unprivileged user `nobody`
with ambient capabilities via `capsh`), reads the effective set from
`/proc/<pid>/status`, and checks live enforcement at both layers. It
then runs `fw` with pinned maps and its self-audit off, and lets five
attackers try to delete the blocked source from the CIDR map with
`bpftool`. A deletion counts as a successful tamper only if the blocked
source's traffic then gets through; the test also checks that a reload
restores the rule.

`tests/exploits.sh` runs ten attacks on the firewall, each against a
fresh instance, and prints `BLOCKED` or `OPEN`. We ran it against two
builds: v0.6.0, the first that implemented the whole proposal, and the
final one.

== Performance (M4)

`bench/run.sh` floods 60-byte UDP packets from the blocked source with
the kernel packet generator (`pktgen`, on CPU 2). We measure the
*receive* cost on its own core: with GRO on at the receiver, TSO off at
the sender and threaded NAPI, veth processes every packet in one kernel
thread, pinned to CPU 4, in all three modes. That thread is where XDP,
the nftables ingress hook and the network stack run, and its run time
is read in nanoseconds from `/proc/<pid>/schedstat`.

- *Modes:* no filter (packets reach UDP and find no socket), nftables
  and `fw` (layer 1 only).
- *Fair baseline:* nftables gets its best case, the `netdev` ingress
  hook (its earliest, before the IP stack) and an interval set (its
  structure for CIDR matching), against `fw`'s LPM trie.
- *Rule sets:* 1k, 10k and 100k distinct /32 sources from
  198.18.0.0/15 (reserved for benchmarking), the blocked source among
  them.
- *Metrics:* maximum drop rate and receive CPU per packet at full
  speed; receive CPU at 250k and 1M pps; ping round-trip time of
  allowed traffic (with threaded NAPI off, so the poll runs in softirq
  as with a real NIC); loss of a legitimate ping during the flood; rule
  load and update time; CIDR map memory; drop-log loss.
- *Repetition:* 5 runs of every measurement, 5 s each after a 1 s
  warm-up. Tables give the mean, with the standard deviation where it
  matters.

On the KVM guest, `bench/nic.sh` runs the three modes (nftables in a
prerouting chain at priority -300) under one `hping3` flood of
minimum-size UDP from a spoofed source, sent by the host over the
guest's `virtio_net`: 3 runs of 10 s each, measuring offered and
dropped rate, the guest's total and softirq CPU, and the round-trip
time of pings whose replies cross the filter during the flood.

= Results

== Enforcement correctness (M3)

All 48 checks pass (@tab-m3), in native XDP mode on veth, on the KVM
guest and on VirtualBox.

#figure(
  caption: [Policy test suite. Every check passed.],
  table(
    columns: (auto, auto, 1fr),
    table.header[Group][Checks][What they cover],
    [Layer 1, IPv4], [5], [allowed source passes; blocked CIDR dropped (ICMP and TCP); denied port dropped; other ports pass],
    [Layer 1, IPv6], [6], [the same over IPv6; the port rule seen through 3 extension headers; 7 extension headers dropped as evasive],
    [Layer 2 (cgroup)], [16], [allow-listed cgroup connects, other cgroup gets `EPERM` by port, by network, through a v4-mapped and a native IPv6 address; unguarded ports and other networks stay open; UDP `sendto()` denied and allowed; host-port bind denied over IPv4 and IPv6, other ports and the other protocol allowed],
    [Counters and log], [10], [each of the 8 rules' counters moves; connect and bind denials appear in the drop log],
    [Reload], [11], [removed CIDR, CIDR6, connect and bind rules stop matching, a kept rule keeps matching, the rate limit (20 pps, burst 20) lets 50 of a 200-packet 500 pps burst through over IPv4 and IPv6, a bad file is rejected and the old policy survives, `fw` keeps running],
  ),
) <tab-m3>

On real containers (@tab-containers) the hooks attach to
`machine.slice` and the rule names the fetcher's scope, read from the
container's `/proc/<pid>/cgroup`. All 13 checks passed, in generic XDP
mode on VirtualBox and, with the final build, in native mode on the
KVM guest. The deny log
showed a cgroup id one level below the scope the rule names, the
sub-cgroup podman gives `exec`: without the ancestor walk of §3.2 the
allowed container would have been denied too.

#figure(
  caption: [Use case B on two podman containers (`fw-fetcher` allowed,
  `fw-app` not), both without `CAP_NET_RAW`.],
  table(
    columns: (1fr, auto, auto),
    table.header[Check][Expected][Observed],
    [fetcher connects to the registry, ports 9200 and 9201], [ok], [ok],
    [app connects to the registry, ports 9200 and 9201], [EPERM], [EPERM],
    [fetcher / app send UDP to the registry without `connect()`], [ok / EPERM], [ok / EPERM],
    [app connects over IPv4-mapped IPv6], [EPERM], [EPERM],
    [app / fetcher bind TCP 9100], [EPERM], [EPERM],
    [app binds another port], [ok], [ok],
    [app opens a raw socket], [refused], [refused],
    [both rules counted], [yes], [yes],
  ),
) <tab-containers>

== Cost of the hook (M4, RQ1)

@tab-m4-rate answers the first part of RQ1. At full speed every mode
saturates its receive core (99.96–99.99% busy), so the drop rate is the
rate one core sustains and the time per packet is its cost.

#figure(
  caption: [Drop rate and receive cost per packet on one core, mean of
  5 runs (± standard deviation).],
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, right, right, right, right),
    table.header[Mode][Rules][Drop rate (Mpps)][ns / packet][vs. nftables],
    [no filter], [–], [0.68 ± 0.02], [1478], [–],
    [nftables], [1k], [2.19 ± 0.11], [458], [1.00×],
    [nftables], [10k], [2.10 ± 0.12], [477], [1.00×],
    [nftables], [100k], [2.02 ± 0.09], [496], [1.00×],
    [`fw` (XDP)], [1k], [2.71 ± 0.06], [369], [1.24×],
    [`fw` (XDP)], [10k], [2.73 ± 0.04], [366], [1.30×],
    [`fw` (XDP)], [100k], [2.73 ± 0.05], [366], [1.35×],
  ),
) <tab-m4-rate>

XDP drops 24–35% more packets per core than nftables, and the margin
grows with the policy: from 1k to 100k rules XDP's cost does not move
(366–369 ns, within noise), while nftables' grows by 8% (458 → 496 ns).
Either filter is three to four times cheaper than letting the packets
reach the stack, which is the cost a flood imposes without one.

#figure(
  caption: [Receive CPU at fixed flood rates (% of one core), mean of 5
  runs. Every mode kept up with the offered rate except "no filter" at
  1 Mpps, which handled 0.69 Mpps at 100%.],
  table(
    columns: (auto, auto, auto, auto),
    align: (left, right, right, right),
    table.header[Mode][Rules][250k pps][1M pps],
    [no filter], [–], [71.7], [100.0],
    [nftables], [1k / 10k / 100k], [35.7 / 36.5 / 36.9], [80.4 / 80.9 / 81.8],
    [`fw` (XDP)], [1k / 10k / 100k], [33.0 / 33.1 / 33.3], [70.5 / 70.4 / 70.3],
  ),
) <tab-m4-cpu>

At fixed attack rates (@tab-m4-cpu) XDP uses less CPU than nftables at
every rate and rule count, 12–14% less at 1 Mpps. The cost per packet
at 250k pps (about 1.3 µs) is higher than at full speed because each
poll then finds few packets, so its fixed overhead is shared by fewer.

On a real NIC (@tab-m4-nic), under three `hping3` floods (about
690 kpps) on the KVM guest's `virtio_net`, both filters dropped every
packet, and native XDP did it with 48% less CPU than nftables and 41%
of its softirq time, a wider gap than on veth, as §4.1 predicted.
Without a filter the stack's work during the flood also doubled the
round-trip time of the pings (250 µs against 108–114 µs) and lost
0.5% of them in one run. The floods did not saturate either filter, so
the table compares CPU at one rate, not maximum rates. An earlier run
on the build before the exploit fixes, with one flood (240 kpps) and 2
vCPUs, gave the same picture: 44% less CPU.

#figure(
  caption: [The same comparison on a `virtio_net` NIC (KVM guest, 6
  vCPUs, final build), mean of 3 runs of 10 s (spread under 1 point of
  CPU). CPU is a share of all six vCPUs; the last column divides busy
  CPU time by packets.],
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    table.header[Mode][Offered (kpps)][CPU busy (%)][Softirq (%)][RTT (ms)][CPU per packet (µs)],
    [no filter],         [698.1], [25.9], [25.2], [0.250], [2.2],
    [nftables],          [690.9], [16.4], [14.3], [0.114], [1.4],
    [`fw` (native XDP)], [683.2], [8.5],  [5.8],  [0.108], [0.75],
  ),
) <tab-m4-nic>

#figure(
  caption: [Latency, false positives and memory, mean of 5 runs.],
  table(
    columns: (auto, auto, auto, auto),
    align: (left, right, right, right),
    table.header[Metric][no filter][nftables][`fw` (XDP)],
    [RTT of allowed traffic (µs)], [4.4], [4.4–5.0], [4.6–5.0],
    [Legitimate pings lost during a full-speed flood], [0%], [0%], [0%],
    [Drop-log events lost], [–], [–], [0],
    [CIDR map memory at 1k / 10k / 100k rules], [–], [not measured], [52 KB / 520 KB / 5.2 MB],
  ),
) <tab-m4-other>

Neither filter adds latency measurable with `ping` (all round-trip
times are 4–5 µs, within one microsecond of each other), and neither
dropped any legitimate traffic during a flood. The CIDR map costs 52 bytes per rule on
Linux 6.8 and 36 on Linux 7.2, linear in the rule count; the two
kernels account map memory differently.

#figure(
  caption: [Rule load and update time (ms), mean of 5 runs. `fw`'s times
  are measured inside the controller; nftables' are the wall time of the
  `nft` command.],
  table(
    columns: (auto, auto, auto, auto),
    align: (left, right, right, right),
    table.header[Operation][1k rules][10k rules][100k rules],
    [`fw`: load the rule set], [3.2], [32], [346],
    [nftables: load the rule set], [11], [59], [715],
    [`fw`: add one rule (full reload)], [4.0], [40], [414],
    [nftables: add one element], [6.4], [23], [466],
  ),
) <tab-m4-update>

On the host, `fw` loads a rule set 1.8–3.4× faster than `nft` (@tab-m4-update),
about 3.5 µs per rule. Adding one rule is a full reload in `fw`, so it grows
with the policy; nftables adds the element incrementally, yet at 100k
rules it took as long. Both stay under the 1 s target of Assignment \#1
on this host; on the 2-vCPU KVM guest a full reload of 100k rules took
1.5 s, past it. An incremental update would make adding a rule
independent of the rule count.

The tables above were measured on the host, on the build before the
exploit fixes of §5.4, which add to the IPv4 path one branch on the
address family and one array lookup for the global rate limit. We
re-ran `bench/run.sh` with the final build on the KVM guest, with 6
vCPUs so that the generator and the receive thread keep their own CPUs
(@tab-m4-final). Absolute numbers are not comparable with the host's,
since they include virtualization, but every comparison between modes
is.

#figure(
  caption: [The final build on the 6-vCPU KVM guest (Linux 7.2), same
  harness, mean of 5 runs (standard deviation under 1% for ns per
  packet). Values are for 1k / 10k / 100k rules.],
  table(
    columns: (auto, auto, auto, auto, auto),
    align: (left, right, right, right, right),
    table.header[Mode][Drop rate (Mpps)][ns / packet][CPU at 250k pps (%)][CPU at 1M pps (%)],
    [no filter],  [0.74], [1340], [59.1], [99.8],
    [nftables],   [1.76 / 1.50 / 1.36], [568 / 667 / 737], [41.6 / 36.4 / 36.6], [84.7 / 91.2 / 97.7],
    [`fw` (XDP)], [2.16 / 2.15 / 2.16], [416 / 416 / 415], [27.6 / 27.6 / 27.4], [56.6 / 56.6 / 56.3],
  ),
) <tab-m4-final>

The final build keeps every conclusion of the host run, and the gap is
wider: XDP's cost stays at 415–416 ns from 1k to 100k rules, while
nftables' grows by 30% (568 → 737 ns), so XDP is 1.37–1.78× cheaper
per packet, and at 1 Mpps it needs 56% of the receive core against
nftables' 85–98%. XDP did not saturate its core at full speed (90%
busy): the generator, on a vCPU, could not send faster, so 2.16 Mpps is
a lower bound. No legitimate ping was lost, RTTs stayed at 5 µs, no
drop-log event was lost, and the CIDR map took 36 bytes per rule.

One result does not carry over. On the guest, nftables loaded rule
sets faster than `fw` (7 / 46 / 518 ms against 20 / 53 / 566 ms; `fw`'s
1k mean includes one 79 ms outlier, its median is 5.6 ms) and added
one element in 331 ms at 100k rules, against `fw`'s full reload in
668 ms. Load time depends on the kernel and the machine, the cost per
packet does not. Even so, with 6 vCPUs a full reload of 100k rules
stays under the 1 s target.

== Least privilege (M5, RQ2)

#figure(
  caption: [Privilege audit: `fw` started with exactly these capabilities.
  "Enforces" means both layers were checked live.],
  table(
    columns: (auto, auto, 1fr),
    table.header[User][Capabilities][Result],
    [root], [all], [enforces],
    [root], [`CAP_BPF` + `CAP_NET_ADMIN`], [enforces],
    [nobody], [`CAP_BPF` + `CAP_NET_ADMIN` (ambient)], [enforces: no root at all],
    [root], [`CAP_SYS_ADMIN` only], [enforces],
    [root], [`CAP_NET_ADMIN` only], [refused at load],
    [root], [`CAP_BPF` only], [refused at load: XDP and cgroup programs also need `CAP_NET_ADMIN`],
    [nobody], [none], [refused at load (`kernel.unprivileged_bpf_disabled = 2`)],
  ),
) <tab-m5-audit>

The firewall meets the Assignment \#1 target: it loads, attaches and
enforces with `CAP_BPF` and `CAP_NET_ADMIN` and nothing else, even as a
non-root user (@tab-m5-audit), and either capability alone is refused.
It reached that result only after a parser rewrite (§6), twice. The
table was measured on the build before the exploit fixes; the final
build gives the same results on the KVM guest (Linux 7.2), as root and
as `nobody`. The audit also
shows the risk Assignment \#1 described for containers: `CAP_SYS_ADMIN`
alone is enough, because it implies `CAP_BPF`, `CAP_PERFMON` and the
network rights @man-capabilities. A container granted `CAP_SYS_ADMIN`
for any other reason can therefore load this firewall, or a program
that undoes it.

#figure(
  caption: [Map tamper: a second process tries to delete the blocked
  source from the pinned CIDR map while `fw` runs with `CAP_BPF` +
  `CAP_NET_ADMIN` and its self-audit off.],
  table(
    columns: (auto, auto, 1fr),
    table.header[Attacker][Route][Result],
    [nobody], [pin path], [blocked: `/sys/fs/bpf` is mode 1700],
    [nobody + `CAP_BPF`], [pin path], [blocked: `CAP_BPF` does not override file permissions],
    [root uid + `CAP_BPF`], [map id], [blocked: opening a map by id needs `CAP_SYS_ADMIN`],
    [root uid + `CAP_BPF`], [pin path], [*tampered*: the blocked source got through; a reload restored the rule],
    [root, all capabilities], [pin path], [*tampered*; a reload restored the rule],
  ),
) <tab-m5-tamper>

@tab-m5-tamper answers the second part of RQ2. Two fences protect the policy
from a local attacker: file permissions on bpffs and the capability to
use `bpf()` at all. A process needs to pass both, and a root-uid
process with `CAP_BPF`, which is less than the firewall itself holds,
does: it owns the pin files, so file permissions do not stop it, and
`CAP_BPF` lets it write the map. This is the map-tamper attack of
@he2023crosscontainer applied to our own firewall. With the self-audit
on, the controller notices the change within one audit period and
restores the policy (exploit 4 below), but cannot stop it happening.

== Attacking the firewall (M5)

The test suites are conformance tests: they check that each rule does
what it says, with well-formed traffic. A review of the code with an
attacker's eye, after they passed, found ways around the policy they do
not exercise. We wrote each as an attack and ran it against the first
complete build (v0.6.0) and the final one (@tab-exploits).

#figure(
  caption: [Exploits against the first complete build and the final
  one. All ten checks were open before and closed after.],
  table(
    columns: (auto, 1fr, 1fr, 1fr),
    table.header[\#][Attack][v0.6.0][Final],
    [1a], [TCP over IPv6 to a denied port], [OPEN: connected], [BLOCKED: timeout],
    [1b], [denied port hidden behind 7 IPv6 extension headers], [OPEN: 0 / 5 dropped], [BLOCKED: 5 / 5 dropped],
    [1c], [guarded service reached over native IPv6], [OPEN: IPv6 destinations cannot be guarded], [BLOCKED: EPERM],
    [2],  [guarded UDP service reached with `sendto()`, no `connect()`], [OPEN: sent], [BLOCKED: EPERM],
    [3],  [2000 packets from 2000 spoofed sources], [OPEN: 0 / 2000 dropped], [BLOCKED: 1899 / 2000 dropped],
    [4a], [port rule deleted from `fw_ports`], [OPEN: port reachable], [BLOCKED: repaired],
    [4b], [connect guard deleted from `fw_cg_guard`], [OPEN: connect allowed], [BLOCKED: allowed for < 2.5 s, then EPERM],
    [4c], [XDP program detached], [OPEN: blocked source pings], [BLOCKED: re-attached],
    [4d], [cgroup programs detached (6 links)], [OPEN: connect allowed], [BLOCKED: re-attached],
    [5],  [blocked source probes while 100k rules load], [OPEN: 59 / 300 replies], [BLOCKED: 0 / 300],
  ),
) <tab-exploits>

*1. IPv6.* The first XDP program parsed IPv4 only and passed everything
else, so a denied port was open over IPv6 (1a), and the layer-2 trie
held IPv4 only, so no IPv6 destination could be guarded (1c). Parsing
IPv6 opens a second evasion (1b): extension headers can push the
transport header beyond any bounded walk. A firewall that stops
looking must decide, and ours drops, counted apart as evasive:
legitimate traffic does not chain seven extension headers. The same
reasoning covers the tiny-fragment case of the code review. On Linux a
first fragment cannot hide the ports, since a non-last fragment carries
a multiple of 8 bytes and the kernel discards empty and overlapping
fragments, but the parser now drops an unreadable TCP or UDP header
after the CIDR check instead of passing it unchecked.

*2. UDP without `connect()`.* Only `connect4/6` were hooked, and a UDP
socket that never calls `connect()` sends with `sendto()`, which those
hooks never see. The `sendmsg4/6` hooks now apply the same policy. Raw
sockets skip every socket hook; that gap is closed by deployment
(workloads without `CAP_NET_RAW`, which @tab-containers checks), not by
code.

*3. Spoofed sources.* Each spoofed source gets a fresh, full per-source
bucket, so 2000 packets from 2000 sources were not limited at all on
either build. A global bucket behind the per-source one bounds all
sources together: with `rate-global 100 100`, 1899 of 2000 were
dropped. It protects the host, not legitimate clients, who share the
global budget during such a flood.

*4. Map and link tamper.* `bpftool`, run as root, deleted the port rule
and the connect guard and detached the XDP program and all six cgroup
links. On v0.6.0 every change was permanent. With the self-audit, every
one was repaired within the 2.5 s the test waits, and logged; in three
of the four the repair landed before the probe that ran right after the
attack, and in 4b the window is visible.

*5. Startup window.* The first controller attached the programs, then
loaded the rules: in between, the programs ran on empty maps while the
firewall looked up. With 100k rules, 59 of 300 probes from a blocked
source were answered after the XDP program appeared on the interface.
The rules are now written first; 0 of 300 were answered.

= Development findings

The brief asks for the verifier failures and portability constraints
we met. Six shaped the result.

*Verifier: pointer arithmetic needs `CAP_PERFMON`.* The first version
of the parser computed the L4 header as `ip + ihl * 4`, the usual way.
Loaded as root it passed; loaded with `CAP_BPF` + `CAP_NET_ADMIN` it was
refused:

```
19: (0f) r4 += r3
R4 has pointer with unsupported alu operation, pointer arithmetic with it prohibited for !root
```

Refusing a variable added to a packet pointer is part of the verifier's
Spectre v1 hardening; in the kernel source (`kernel/bpf/verifier.c`,
Linux 6.8) the check is skipped only when the loader holds
`CAP_PERFMON` (`bpf_bypass_spec_v1`), which also lets a program leak
kernel pointers (`bpf_allow_ptr_leaks`). Granting it was therefore the
wrong fix. The parser now reads the ports with
`bpf_xdp_load_bytes`, which takes a plain offset and checks bounds
itself, and computes the packet length with `bpf_xdp_get_buff_len`,
since `data_end - data`, a pointer minus a pointer, is refused for the
same reason. The cost is a minimum kernel of 5.18, where both helpers
appeared. The lesson for RQ2: a least-privilege deployment constrains
not only the loader but the program's own code.

*The same rule, met again.* The IPv6 extension-header walk added for
exploit 1 advanced a packet pointer by each header's length, a
variable. A privilege check on the KVM guest (Linux 7.2) caught it:
with `CAP_BPF` + `CAP_NET_ADMIN` the verifier rejected the programs,
and only adding `CAP_PERFMON` let them load. The walk now carries an
offset and reads each header with `bpf_xdp_load_bytes`. Even then the
audit failed once more, on a line with no variable in it: copying the
IPv6 addresses with `__builtin_memcpy` from the header made clang put
the field offset, a constant, in a register and add it to the packet
pointer (`r2 += r1`). Without `CAP_PERFMON` the verifier accepts
pointer arithmetic only with an immediate operand, whatever the
register holds, so the addresses are now read with
`bpf_xdp_load_bytes` too. Least
privilege is not a property a program keeps once it has it: any change
to the parser can lose it, which is why the audit belongs in the test
suite.

*Portability: veth's NAPI path.* On kernel 6.8 veth uses its NAPI poll
for a packet without XDP only if GRO could merge it, which a packet
from a sender with TSO enabled never can. Our first benchmark therefore
measured XDP on one code path and nftables on another. The kernel also
lacked `CONFIG_IRQ_TIME_ACCOUNTING`, so softirq time in `/proc/stat` was
sampled at timer ticks and gave contradictory numbers (less CPU at a
higher rate). Both are fixed in the method of §4.4; we report them
because they invalidate the naive measurement on a stock kernel.

*Portability: kernels.* The ancestor walk of §3.2 is a loop of at most
16 steps, which Linux 7.2 accepted at every privilege level. The first
M6 run, on Linux 6.8, rejected it without `CAP_PERFMON`: "the sequence
of 8193 jumps is too complex", with the loop counter at 4097. Without
`CAP_PERFMON` that verifier also explores the mispredicted side of each
conditional jump, as a CPU might execute it speculatively (Spectre v1);
on the exit test `level == 17` that side runs the loop again, and so on
until the verifier gives up. Newer kernels place a speculation barrier
instead of exploring that side, which is why Linux 7.2 accepted the
program. Unrolling the loop removes the exit test and loads on both.
Least privilege has to be checked on the oldest kernel the README
supports, not only on the one at hand.

*Portability: hypervisors.* Native XDP needs driver support, and a
VM's virtual NIC decides it: VirtualBox offered none we could use
(§4.1), while QEMU's `virtio_net` attached natively at once.

*Stale pins.* The controller treated "already pinned" as success, so a
second run over the same pin directory kept running while the pinned
paths still named the previous run's maps. Tools reading those paths,
or an attacker editing them, would act on maps the firewall no longer
used. The controller now refuses such a directory.

= Security analysis and countermeasures

The results map onto the mitigations of Assignment \#1 (§5 there):
restrict who holds eBPF capabilities, constrain what loaded programs
may do, and make the policy's integrity observable.

== Known bypasses and their status

+ *Tiny-fragment attack on `port` rules:* closed. A TCP or UDP header
  too short for its ports is dropped as evasive after the CIDR check
  (§5.4, exploit 1).
+ *UDP egress bypass at layer 2:* closed by the `sendmsg` hooks
  (exploit 2). Raw sockets bypass every socket hook, so workloads must
  not hold `CAP_NET_RAW`.
+ *IPv6 and VLAN-tagged frames:* IPv6 closed (exploit 1); VLAN-tagged
  frames still pass layer 1.
+ *Rate limit:* spoofing closed by the global limit (exploit 3); the
  buckets are still per CPU.
+ *Fail-open:* open. Without `-p`, every program detaches when `fw`
  exits or crashes.
+ *Map tamper:* detected and repaired within one audit period
  (exploit 4), not prevented.

== Countermeasures

- *Map tamper by a root-uid process with `CAP_BPF`.* Run the
  controller under a dedicated non-root user (the audit shows it
  works) and give the pin directory to that user, so other root-uid
  processes without `CAP_DAC_OVERRIDE` cannot open the maps; or do not
  pin maps at all, which removes the path entirely at the cost of
  external inspection. A BPF LSM program guarding `bpf()` map access
  would close the gap for any user @kernel-bpf-lsm.
- *Detecting tamper.* Implemented: the self-audit compares map digests
  and attachments every second and restores and logs any difference
  (exploit 4). An attacker who knows the period can still act inside
  it; detection bounds the exposure, it does not remove it.
- *`CAP_SYS_ADMIN` in containers.* Deny it to workloads; with
  `CAP_BPF` and `CAP_NET_ADMIN` available separately since Linux 5.8,
  no part of this firewall needs it. BPF tokens @lwn-bpf-token are the
  emerging way to delegate exactly the rights a program needs to a
  container.
- *Gaps an attacker could use:* VLAN-tagged frames pass layer 1 (§8).
  The rate limiter is per CPU, so a flood spread over N CPUs gets N
  times the configured rate.

= Limitations

- *Environment:* one host, a veth pair, synthetic /32 rules; see the
  note in §4. Absolute rates do not carry over to a NIC.
- *VLANs:* layer 1 passes VLAN-tagged frames unfiltered.
- *Fail-open and tamper:* see §7.1.
- *Rate limit:* the buckets are per CPU, so the effective limit is the
  configured rate times the CPUs a source's packets reach.
- *Identity:* a restarted container gets a new cgroup, and its rules no
  longer match until the rule file is regenerated and reloaded.
- *Update model:* adding one rule reloads the whole rule file.
- *Sampling:* the drop log samples 1 in 1024 drops, which is why no
  events were lost; a full log under flood would lose events, and the
  counter that reports them is the safeguard.
- *Reproducibility:* the fresh-VM check (M6) covers one distribution,
  Ubuntu 24.04 on Linux 6.8; Fedora on Linux 7.2 was set up by hand.

= Reproducibility

The repository holds the source, the makefile, the test scripts and the
benchmark harness; the README gives build and run instructions and the
kernel requirements (Linux ≥ 5.18 with BTF and cgroup v2). The commands
behind each result:

```
make && make check                   # build/fw; rule-parser self-check
sudo tests/run.sh                    # M3: 48 checks
sudo tests/containers.sh <if> <ip>   # use case B on podman
sudo tests/privs.sh                  # M5: privilege audit and map tamper
sudo tests/exploits.sh               # M5: ten exploits (FW=<old build> for "before")
sudo bench/run.sh                    # M4 on veth: results.csv, summary.md, env.txt
sudo bench/nic.sh <if> <src> <peer>  # M4 on a NIC, under an external flood
```

The benchmark runs reported here are kept in `results/m4-20261205/`
(host) and `results/m4-20261206/` (final build, KVM guest), each with
raw measurements, summary and environment; the NIC run is in
`results/nic-20261206/`.

`vm/run.sh` is the M6 check that the README is enough: it boots the
official Ubuntu 24.04 cloud image, hands it the committed tree
(`git archive HEAD`) on a cloud-init seed, installs only what the README
lists, then builds and runs M3, M5 and one benchmark run, and returns a
log and exit status per step. Writing it already exposed one README gap:
on Ubuntu, `bpftool` needs `linux-tools-common` and
`linux-tools-$(uname -r)`, which were not listed.
We ran it on the final source tree, on a 6-vCPU guest (results in
`results/m6-20261206/`). The README was enough: on Ubuntu 24.04.5,
Linux 6.8, clang 18.1, libbpf 1.3 and bpftool 7.4, every step exited 0
(@tab-m6). The first run did not pass. M5 found that on Linux 6.8 the
cgroup programs no longer loaded with `CAP_BPF` + `CAP_NET_ADMIN` (§6),
a fault no run on our own, newer kernels could have shown.

#figure(
  caption: [M6 on a fresh Ubuntu 24.04 VM, built from the README alone.],
  table(
    columns: (auto, 1fr),
    table.header[Step][Result],
    [install, build], [packages listed in the README; `make` without warnings],
    [M3 (`tests/run.sh`)], [48 passed, 0 failed],
    [M5 (`tests/privs.sh`)], [39 passed, 0 failed (first run: 15 of 18 audit checks, before the fix of §6)],
    [M4 (one 2 s run)], [ns per packet: no filter 1502, nftables 561–604, `fw` 504–505 at 1k–100k rules],
  ),
) <tab-m6>

The single short M4 run in a VM is a smoke test, not a measurement, but
it keeps the order of §5.2: XDP below nftables, flat in the rule count.

= Ethical and legal considerations

Every flood, scan, exploit and tamper attempt ran on our own machines,
between network namespaces, cgroups, containers and virtual machines we
created, with no traffic leaving them. The exploits target our own
firewall and are published with their fixes. The rule sets use 198.18.0.0/15 and 203.0.113.0/24, which are
reserved for benchmarking and documentation. No third-party system was
involved.

= Conclusion

*RQ1.* On one core, dropping at XDP costs 24–35% less than nftables at
its earliest hook, the advantage grows with the policy because the
LPM-trie lookup does not; on a real NIC, where XDP runs before the
packet buffer exists, the same flood cost 48% less CPU. Neither adds
latency or drops legitimate traffic. The cgroup layer enforces workload
policy that no packet field expresses, on real containers, as long as
every socket call that can reach a network is hooked and the workload
cannot build its own packets.

*RQ2.* The firewall runs with exactly `CAP_BPF` and `CAP_NET_ADMIN`,
even without root, once its parser avoids what the verifier reserves
for `CAP_PERFMON`. Least privilege does not protect the policy, though:
a root-uid process with `CAP_BPF` alone rewrote it through the pinned
maps, and `CAP_SYS_ADMIN` alone could run the whole firewall. The
self-audit turns that silent rewrite into a logged one, repaired within
a second.

The attacks that worked against our first complete build were not
exotic. They used another address family, another system call, another
source address, or the order of two lines in `main()`. Each was closed
by applying the same policy to the path it missed, and each now has a
test that shows it before and after.

#pagebreak()

#bibliography("refs.bib", style: "ieee")
