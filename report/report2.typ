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
    receive core the XDP layer costs 20–24% less per packet than
    nftables applying the same rules at its earliest hook on the host,
    and 27–44% less in a KVM guest, flat from 1k to 100k rules while
    nftables' cost grows, with no added latency and no loss of
    legitimate traffic; on a `virtio_net` NIC, under the same 700 kpps
    flood, it used 49% less CPU. Eight
    attacks on the firewall itself (IPv6 evasion, VLAN tags, UDP
    `sendto()`, spoofed and multi-CPU floods, map tamper, a startup
    window, a crash of the controller), fifteen checks in all, each
    worked on an earlier build and none works on the final one. The
    firewall loads and enforces with only `CAP_BPF` and `CAP_NET_ADMIN`,
    as root or as an unprivileged user, but only after we rewrote its
    parser: the verifier refuses variable-offset packet pointer arithmetic
    without `CAP_PERFMON`. A privilege audit shows `CAP_SYS_ADMIN` alone
    suffices to run it, and a map-tamper test showed that any root-uid
    process holding `CAP_BPF` could rewrite the policy through pinned
    maps. The final build pins only its links, which closes that route;
    a program detached through a link is re-attached within a second.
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
- an exploit suite of eight attacks (fifteen checks) on the firewall
  itself, each shown open on an earlier build and closed on the final
  one;
- a benchmark harness that measures receive cost per packet on an
  isolated core, against nftables and against no filter, at 1k, 10k
  and 100k rules, and a second comparison on a `virtio_net` NIC;
- a privilege audit over seven capability sets and a tamper test of
  six attacks on the maps and links, and the verifier failure we had to design
  around to reach the least-privilege result.

§2 states the security assumptions, §3 the prototype, §4 the
methodology, §5 the results and §6 what we met during development.
§7 analyses the security of the deployment and its countermeasures,
§8 its limitations, and §9–§11 cover reproducibility, ethics and the
conclusion.

#pagebreak()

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

#pagebreak()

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
    [Rate limit], [LRU hash], [a per-source token bucket (IPv6 per /64, which one host controls) shared by all CPUs; LRU so a spoofed flood cannot fill it],
    [Global rate], [array], [one bucket for all sources together, so a new spoofed source per packet does not escape the limit],
  ),
) <tab-l1>

Each address family has its own CIDR trie; port rules apply to both.
Frames behind one or two VLAN tags (802.1Q, QinQ) are parsed like
untagged ones, with the IP header copied to the stack since it sits at
a different offset; a deeper tag stack is dropped as evasive. A
bucket is kept in GCRA form (the generic cell rate algorithm of ATM traffic shaping),
as one timestamp, the theoretical arrival time of the next packet,
which every CPU updates with a single compare-and-swap: no lock, and a
flood spread over several CPUs still gets the configured rate.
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
losses are counted rather than hidden.

The firewall fails closed. The controller pins its links (never its
maps) in a bpffs directory per interface, so a crash or a `kill -9`
leaves the programs attached and enforcing the last policy. The next
controller on that interface takes the pinned links over with
`bpf_link_update`, swapping its program in atomically, and a lock on
the directory refuses a second controller while one runs. Only a
deliberate stop (`SIGTERM`) removes the firewall, and `-k` keeps it.
Maps stay unpinned because a pin is a file its owner can open: a
root-uid process with `CAP_BPF` could write a pinned map, while an
unpinned one is reachable only by id, which needs `CAP_SYS_ADMIN`.

Every second (`-t`) the controller audits itself. It computes an
order-independent digest of each policy map, with the reload generation
masked out, and compares it with the digest stored after the last load;
if any map differs, it re-applies the rule file, which also removes
injected entries. It then checks that its XDP program is still the one
on the interface and that each cgroup hook is still attached, and
re-attaches what is missing. Both repairs are logged as `tamper
detected`. To bound its cost, each period reads at most 4096 map
entries and resumes there the next one: a policy of $N$ entries is
checked in full every $ceil(N slash 4096)$ periods, 25 s at 100k rules.

#pagebreak()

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

#note-box(label: "Three benchmark settings")[
  The benchmark ran on the host over a veth pair, on a 6-vCPU KVM guest
  over the same veth setup, and on that guest's `virtio_net` NIC under
  an external flood. On veth the comparison between filters is fair,
  since every mode pays the same veth cost, but veth hands XDP a packet
  already built as an `sk_buff`, so XDP pays for building and freeing
  it; on a real NIC native XDP runs before that buffer exists, and the
  gap to nftables should be larger.
]

#figure(
  caption: [Virtual machines.],
  table(
    columns: (auto, 1fr),
    table.header[Environment][Setting and use],
    [KVM guest], [Fedora 45, Linux 7.2.11, 2 vCPUs (6 for the veth benchmark), 3.8 GiB, on an AMD Ryzen 7 6800H host; clang 23.1.6, libbpf 1.7.0, bpftool 7.7.0, nftables 1.1.6, podman 6.1.3; `virtio_net` with native XDP. M3, containers, M5, the exploit suite and M4 on the final build (v1.0.10).],
    [VirtualBox], [two Fedora VMs on an internal network. Exploit suite (on veth, native XDP) and containers (generic XDP).],
  ),
) <tab-env-vms>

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
then runs `fw` with its self-audit off and lets attackers with
different privileges try to delete the blocked source from the CIDR
map with `bpftool`, and to detach the XDP program through its pinned
link. A tamper counts only if the blocked source's traffic then gets
through; the test also checks that a reload restores a deleted rule.

`tests/exploits.sh` runs eight attacks (fifteen checks) on the
firewall, each against a fresh instance, and prints `BLOCKED` or
`OPEN`. We ran it against the build each attack was found on, v0.6.0
(the first that implemented the whole proposal) for 1–5 and v1.0.7
for 6–8, and against the final one.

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
  load and update time; CIDR map memory; drop-log loss; and, with no
  traffic, `fw`'s own CPU with its self-audit off and on (`-a` runs
  only this).
- *Repetition:* 5 runs of every measurement, 5 s each after a 1 s
  warm-up. Tables give the mean, with the standard deviation where it
  matters.

The same harness ran on the KVM guest, with 6 vCPUs so that the
generator and the receive thread keep their own. There, `bench/nic.sh`
runs the three modes (nftables in a prerouting chain at priority -300)
under three parallel `hping3` floods of minimum-size UDP from a spoofed
source, sent by the host over the guest's `virtio_net`: 3 runs of 10 s
each, measuring offered and
dropped rate, the guest's total and softirq CPU, and the round-trip
time of pings whose replies cross the filter during the flood.

#pagebreak()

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

@tab-m4-summary answers the first part of RQ1 for the final build in
the three settings of §4.1; the tables after it give the detail. Ranges
run from 1k to 100k rules.

#figure(
  caption: [RQ1 in one table: nftables at its earliest hook against
  `fw`'s XDP layer; the final build in every setting. On veth one receive core is saturated; the NIC row
  compares CPU at one flood rate that neither filter found hard, not
  maximum rates.],
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.header[Setting][Measure][No filter][nftables][`fw` (XDP)][`fw` vs. nftables],
    [Host, veth], [ns / packet], [1587], [498–522], [398–399], [20–24% less],
    [KVM guest, veth], [ns / packet], [1676], [569–741], [416], [27–44% less],
    [Host, veth], [CPU at 1 Mpps (%)], [100], [82–84], [74], [10–11% less],
    [KVM guest, veth], [CPU at 1 Mpps (%)], [100], [85–98], [56], [34–42% less],
    [KVM guest, `virtio_net`], [CPU at 700 kpps (% of 6 vCPUs)], [27.5], [16.3], [8.3], [49% less],
  ),
) <tab-m4-summary>

#figure(
  caption: [Detail of the two veth runs, both on the final build, mean
  of 5 runs of 5 s. Values are for 1k / 10k / 100k rules.
  The standard deviation is at most 5% of the mean for the drop rate
  and 22 ns (host nftables at 1k; 3 ns for `fw`) or 6 ns (guest, except
  10k#super[c]) for the cost per packet. Every mode kept up with the fixed rates except no
  filter at 1 Mpps, which saturated its core (0.63 Mpps on the host).],
  text(size: 0.85em, table(
    columns: (auto, auto, auto, auto, auto, auto),
    align: (left, left, right, right, right, right),
    table.header[Setting][Mode][Drop rate (Mpps)][ns / packet][CPU at 250k pps (%)][CPU at 1M pps (%)],
    [Host], [no filter], [0.63], [1587], [76.7], [100.0],
    [], [nftables], [1.98 / 2.01 / 1.92], [506 / 498 / 522], [40.2 / 40.0 / 40.5], [82.5 / 82.3 / 83.7],
    [], [`fw` (XDP)], [2.51 / 2.51 / 2.51], [399 / 398 / 399], [37.0 / 37.0 / 36.9], [74.1 / 74.2 / 74.1],
    [KVM guest], [no filter], [0.60], [1676], [68.7], [99.8],
    [], [nftables], [1.76 / 1.41 / 1.35], [569 / 722 / 741], [40.2 / 38.8 / 36.6], [85.4 / 92.9 / 97.6],
    [], [`fw` (XDP)], [2.20 / 2.16 / 2.18#super[a]], [416 / 438 / 416], [29.7 / 30.4 / 29.6], [56.4 / 60.8 / 56.4],
  )),
) <tab-m4-veth>

#text(size: 0.85em)[#super[a] A lower bound: XDP's core was 90% busy, because
the generator, on a vCPU, could not send faster. #super[c] At 10k rules
the same run was disturbed in both modes (nftables 933 ns, `fw` 538 ns); the
other four give 670 and 413 ns.]

At full speed the receive core is saturated, so the drop rate is the
rate one core sustains and the time per packet is its cost
(@tab-m4-veth). XDP's cost does not depend on the policy: from 1k to
100k rules it moves by 1 ns on the host and on the guest. nftables'
grows with the policy, by 3% on the host (Linux 6.8, from 506 to 522 ns,
with 10k in between at 498) and by 30% on the guest (Linux 7.2), which
is why the gap is wider there. Either filter is three to four times cheaper
than letting the packets reach the stack, which is the cost a flood
imposes without one. At 250k pps the cost per packet is higher than at
full speed, because each poll then finds few packets and its fixed
overhead is shared by fewer.

On the KVM guest's `virtio_net` NIC (@tab-m4-nic), three `hping3`
floods from the host offered about 700 kpps. Both filters dropped every
packet, and native XDP did it with 49% less CPU than nftables and 40%
of its softirq time, a wider gap than on veth, as §4.1 predicted.
Without a filter the flood also reached the pings: their round-trip
time rose to 0.18–1.9 ms against about 0.10 ms with either filter, and
in one run, where the host's generator itself slowed to 466 kpps, half
of them were lost; that run is left out of the no-filter row. This is a
comparison at one rate, not of maximum rates: XDP used about half of
one vCPU, and nftables about one, so neither was near its limit, and a
generator able to saturate them was beyond our host. The maximum drop
rates of @tab-m4-veth come from veth, which understates XDP's lead.

#figure(
  caption: [The NIC comparison (KVM guest, 6 vCPUs, final build), mean
  of 3 runs of 10 s (2 for no filter; spread under 1 point of CPU for
  the filters). CPU is a share of all
  six vCPUs; the last column divides busy CPU time by packets.],
  table(
    columns: (auto, auto, auto, auto, auto, auto),
    table.header[Mode][Offered (kpps)][CPU busy (%)][Softirq (%)][RTT (ms)][CPU per packet (µs)],
    [no filter],         [703.5], [27.5], [26.8], [0.18–1.9], [2.3],
    [nftables],          [697.7], [16.3], [14.2], [0.105], [1.4],
    [`fw` (native XDP)], [696.4], [8.3],  [5.7],  [0.104], [0.72],
  ),
) <tab-m4-nic>

#figure(
  caption: [Latency, false positives, memory and the self-audit, host,
  mean of 5 runs.],
  table(
    columns: (1fr, auto, auto, auto),
    align: (left, right, right, right),
    table.header[Metric][No filter][nftables][`fw` (XDP)],
    [RTT of allowed traffic (µs)], [5.0], [4.8–5.6], [5.0–5.6],
    [Legitimate pings lost during a full-speed flood], [0%], [0%], [0%],
    [Drop-log events lost], [–], [–], [0],
    [CIDR map memory at 1k / 10k / 100k rules], [–], [not measured], [52 KB / 520 KB / 5.2 MB],
    [`fw`'s own CPU, no traffic, audit off (% of a core)], [–], [–], [0.03],
    [`fw`'s own CPU, 1 s audit reading every entry (v1.0.7), 1k / 10k / 100k rules], [–], [–], [0.26 / 1.8 / 18.0],
    [`fw`'s own CPU, 1 s audit reading 4096 entries a period (final), 1k / 10k / 100k rules], [–], [–], [0.26 / 0.66 / 0.84],
  ),
) <tab-m4-other>

Neither filter adds latency measurable with `ping`: all round-trip
times are 4.8–5.6 µs on the host and 6–7 µs on the guest, within the
run-to-run spread. Neither dropped legitimate traffic during a flood.
The CIDR map costs 52 bytes per rule on Linux 6.8 and 36 on Linux 7.2,
linear in the rule count; the two kernels account map memory
differently.

*The price of the self-audit.* The audit recomputes its digests with
two `bpf()` calls per entry (next key and lookup). In v1.0.7 it read
every policy entry every second: without traffic, `fw` used 0.03% of a
core with the audit off and 0.26% / 1.8% / 18.0% with it on at 1k /
10k / 100k rules (@tab-m4-other, standard deviation under 3%), about
1.8 µs per entry. At 100k rules that was more than XDP saved over
nftables at 1 Mpps in that build (11.6 points of the receive core), so the audit
cancelled the CPU advantage of RQ1 below about 1.3 Mpps, and it
blocked the controller's event loop for 180 ms each second. The final
build reads at most 4096 entries a period and resumes there the next
one: 0.84% of a core at 100k rules (0.26 / 0.69 / 0.89% on the guest),
21 times less, and never more than
about 7 ms per period. The price is detection time: a change to a
100k-rule policy is found within 25 s instead of 1 s. Attachments are
still checked every second, and since the maps are no longer pinned
(§5.3), changing them needs `CAP_SYS_ADMIN`, so the slower map check
covers an attacker who already holds more than the firewall.

#figure(
  caption: [Rule load and update time (ms), host / KVM guest, mean of 5
  runs. `fw`'s times are measured inside the controller; nftables' are
  the wall time of the `nft` command.],
  table(
    columns: (auto, auto, auto, auto),
    align: (left, right, right, right),
    table.header[Operation][1k rules][10k rules][100k rules],
    [`fw`: load the rule set], [4.8 / 10#super[b]], [49 / 53], [547 / 569],
    [nftables: load the rule set], [11 / 7.6], [58 / 43], [738 / 515],
    [`fw`: add one rule (full reload)], [7.3 / 6.6], [61 / 62], [660 / 660],
    [nftables: add one element], [6.6 / 6.0], [24 / 24], [506 / 327],
  ),
) <tab-m4-update>

#text(size: 0.85em)[#super[b] One of 10 loads took 52 ms; the fastest took 5.5 ms.]

`fw` loads a rule set 1.2–2.3× faster than `nft` on the host, about
5.5 µs per rule; on the guest nftables loaded 10k and 100k rules 10–24%
faster (@tab-m4-update). Adding one rule is a full reload in `fw`, so
it grows with the policy, while nftables adds the element
incrementally and is faster at every size on the host and from 10k
rules on the guest. A full
reload of 100k rules stays under the 1 s target of Assignment \#1 on
both, but took 1.5 s on a 2-vCPU guest; an incremental update would
make adding a rule independent of the rule count.

*What the exploit fixes cost.* The fixes of §5.4 came in two rounds,
and the host benchmark ran after each. Before the first, XDP took
366–369 ns per packet (`results/m4-20261205/`); after it (v1.0.7:
IPv6, the global rate limit), 375–383 ns (`results/m4-20261206-host/`),
2–5% more, an upper bound, since nftables measured 4–7% slower in that
run too. After the second (v1.0.8: VLAN, shared rate buckets, link
pinning), 398–399 ns (`results/m4-v108/`), another 4–6%. The
instructions an untagged IPv4 packet runs to a CIDR drop are the same
in v1.0.7 and v1.0.8, but the program doubled in size (641 to 1383
instructions, the parsers inlined again for tagged frames), and no
filter measured 3.5% slower in that run as well; we did not separate
the two. In all, the fixes cost XDP about 9% per packet, and it still
costs 20–24% less than nftables. Loading
rules became about 55% slower (346 → 549 ms at 100k): a load now
validates the whole file before touching a map, then sweeps out the
previous generation and takes the digests the audit compares against,
and each step walks every entry. That is the price of an atomic reload
and of tamper detection. On the guest (Linux 7.2), measured on both
sides of the second round (v1.0.5 and v1.0.10), XDP's cost did not
move: 415–416 ns both times, and 49% less CPU than nftables on the NIC
against 48% before. The host's 4–6% is therefore at most what the
second round costs, and may be that run's noise.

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
  caption: [Tamper: while `fw` runs with `CAP_BPF` + `CAP_NET_ADMIN` and
  its self-audit off, a second process tries to delete the blocked
  source from the CIDR map, or to detach the XDP program through its
  pinned link. Final build; v1.0.7 pinned its maps.],
  table(
    columns: (auto, auto, 1fr),
    table.header[Attacker][Route][Result],
    [nobody], [map by id], [blocked: opening a map by id needs `CAP_SYS_ADMIN`],
    [nobody + `CAP_BPF`], [map by id], [blocked, as above],
    [root uid + `CAP_BPF`], [map by id], [blocked, as above; in v1.0.7 it went through the map's pin and *tampered*],
    [root, all capabilities], [map by id], [*tampered*; a reload restored the rule],
    [nobody + `CAP_BPF`], [link pin], [blocked: `/sys/fs/bpf` is mode 1700],
    [root uid + `CAP_BPF`], [link pin], [*detached*: the blocked source got through],
  ),
) <tab-m5-tamper>

@tab-m5-tamper answers the second part of RQ2. Two fences protect the
policy from a local attacker: file permissions on bpffs and the
capability to use `bpf()` at all. A root-uid process with `CAP_BPF`,
which is less than the firewall itself holds, passes both for anything
pinned: it owns the pin files, so file permissions do not stop it. In
v1.0.7 that let it delete rules through the pinned maps, the
map-tamper attack of @he2023crosscontainer applied to our own
firewall. The final build pins no maps, so the only route left to them
is the map id, which needs `CAP_SYS_ADMIN`. The pinned links, which
make the firewall fail closed, remain a route: through one the same
process detached the XDP program. The self-audit re-attaches it within
one period (exploit 4c), but cannot stop it happening; a different
owner for the pin directory or a BPF LSM policy would (§7).

== Attacking the firewall (M5)

The test suites are conformance tests: they check that each rule does
what it says, with well-formed traffic. A review of the code with an
attacker's eye, after they passed, found ways around the policy they do
not exercise. We wrote each as an attack and ran it against the build
it was found on and the final one (@tab-exploits): v0.6.0, the first
complete build, for 1–5, and v1.0.7 for 6–8, found when we evaluated
the project after the first round of fixes.

#figure(
  caption: [Exploits against the build each was found on (v0.6.0 for
  1–5, v1.0.7 for 6–8) and the final one. All fifteen checks were open
  before and closed after.],
  table(
    columns: (auto, 1fr, 1fr, 1fr),
    table.header[\#][Attack][Before][Final],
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
    [6a], [blocked source behind one VLAN tag], [OPEN: 0 / 5 dropped], [BLOCKED: 5 / 5 dropped],
    [6b], [the same behind two tags (QinQ)], [OPEN: 0 / 5 dropped], [BLOCKED: 5 / 5 dropped],
    [6c], [the same behind three tags], [OPEN: 0 / 5 dropped], [BLOCKED: 5 / 5 dropped as evasive],
    [7],  [one source flooding from 4 CPUs, `rate 100 100`], [OPEN: 400 / 4000 passed], [BLOCKED: 100 / 4000 passed],
    [8],  [blocked source after `kill -9` of `fw`], [OPEN: 3 / 3 replies], [BLOCKED: 0 / 3],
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
attack, and in 4b the window is visible. The attacker here is full
root; one with only `CAP_BPF` can no longer reach the maps at all
(@tab-m5-tamper).

*5. Startup window.* The first controller attached the programs, then
loaded the rules: in between, the programs ran on empty maps while the
firewall looked up. With 100k rules, 59 of 300 probes from a blocked
source were answered after the XDP program appeared on the interface.
The rules are now written first; 0 of 300 were answered.

*6. VLAN tags.* The parser read untagged frames only and passed
everything else, so a blocked source behind one 802.1Q tag got
through, and so did one behind two. The parser now reads up to two
tags; behind three, the IP header is out of its reach, and the frame
is dropped as evasive, by the same reasoning as 1b. Whether a frame
arrives tagged depends on the driver: a NIC that strips the tag in
hardware hands XDP an untagged frame, which was always filtered.

*7. One source, many CPUs.* The buckets lived in per-CPU maps, so
each CPU gave a source its own full burst: four senders on four CPUs
got exactly four bursts through (400 of 4000). The buckets are now
shared: each is one timestamp, updated with compare-and-swap, and
exactly one burst (100) got through.

*8. Crash.* Links that are not pinned close with the process that
holds them, so killing `fw` removed the firewall: the blocked source
was answered right away. Pinned links outlive the controller: after
`kill -9` the blocked source got no reply, and the next `fw` took all
seven links over in place, without a gap. A deliberate `SIGTERM` still
removes the firewall, since an operator who stops it means it.

#pagebreak()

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
VM's virtual NIC decides it. VirtualBox offered none we could use: its
`e1000` has no driver support, and its `virtio-net` refused XDP with
`EOPNOTSUPP`, because the device does not let the guest turn off
receive offloads (`rx-gro-hw` stays on), which the `virtio_net` driver
requires. QEMU's `virtio_net` attached natively at once.

*Stale pins.* The controller treated "already pinned" as success, so a
second run over the same pin directory kept running while the pinned
paths still named the previous run's maps. Tools reading those paths,
or an attacker editing them, would act on maps the firewall no longer
used. Refusing such a directory fixed that; making the firewall fail
closed turned it around, since a crashed run's pins are now the
firewall itself: the next run takes the links over, removes any map
pins an older build left, and checks that each pinned link belongs to
its own interface and cgroup before touching it.

*Toolchain: 128-bit arithmetic.* An overflow check in the rate limiter,
`burst - 1 > ~0 / interval`, made clang emit a call to `__multi3`, a
128-bit multiplication BPF does not have, and the object failed to
build. Capping the burst at $2^32$ keeps the product in 64 bits. The
compare-and-swap itself needs the version 3 BPF instruction set
(`-mcpu=v3`, Linux 5.12), within our minimum of 5.18.

#pagebreak()

= Security analysis and countermeasures

The results map onto the mitigations of Assignment \#1 (§5 there):
restrict who holds eBPF capabilities, constrain what loaded programs
may do, and make the policy's integrity observable.

== Known bypasses and their status

All six bypasses of the code review are closed or reduced to a smaller
residue, each with an exploit that shows it before and after.

+ *Tiny-fragment attack on `port` rules:* closed. A TCP or UDP header
  too short for its ports is dropped as evasive after the CIDR check
  (exploit 1).
+ *UDP egress bypass at layer 2:* closed by the `sendmsg` hooks
  (exploit 2). Raw sockets bypass every socket hook, so workloads must
  not hold `CAP_NET_RAW`.
+ *IPv6 and VLAN-tagged frames:* closed (exploits 1 and 6).
+ *Rate limit:* closed: spoofing by the global limit (exploit 3), and
  the per-CPU multiplication by shared buckets (exploit 7).
+ *Fail-open:* closed for crashes (exploit 8): the pinned links keep
  enforcing. A user who cannot write to bpffs gets a warning and an
  unpinned firewall that still fails open.
+ *Map tamper:* closed for a root-uid process with `CAP_BPF`, which
  can no longer reach the maps. Left: such a process can detach a
  program through its pinned link, which the audit repairs within a
  second (exploit 4c), and full root can do anything.

== Countermeasures

- *Detaching through a pinned link (deployment requirement).* Run the
  controller under a dedicated non-root user with `CAP_BPF` and
  `CAP_NET_ADMIN` as ambient capabilities (the audit shows it works),
  owning a pin directory created for it under `/sys/fs/bpf`, so other
  root-uid processes without `CAP_DAC_OVERRIDE` cannot open the links.
  Workloads must hold neither `CAP_BPF` nor `CAP_SYS_ADMIN`, nor
  `CAP_NET_RAW` (§7.1). The attacker this leaves is one that already
  holds more than the firewall.
- *Detecting tamper.* Implemented: the self-audit restores and logs
  any change to a map or an attachment. An attacker who knows the
  period can still act inside it; detection bounds the exposure, it
  does not remove it.
- *`CAP_SYS_ADMIN` in containers.* Deny it to workloads; with
  `CAP_BPF` and `CAP_NET_ADMIN` available separately since Linux 5.8,
  no part of this firewall needs it. BPF tokens @lwn-bpf-token are the
  emerging way to delegate exactly the rights a program needs to a
  container.

== Future work

- *A BPF LSM guard.* A program on the `bpf()` syscall hook could let
  only the controller and named tool cgroups use `bpf()` at all,
  whatever capabilities other processes hold @kernel-bpf-lsm. It would
  close the link detach for any attacker short of full root, at two
  costs: the `bpf` LSM must be enabled at boot (it is not on stock
  Ubuntu 24.04), and loading LSM programs needs `CAP_PERFMON` and more,
  so the firewall would lose its least-privilege result.
- *Attaching without links.* XDP attached through netlink survives the
  controller as a pinned link does, has no file to open, and detaching
  it needs `CAP_NET_ADMIN`. The same does not work for layer 2: a cgroup
  program attached without a link can be detached only with its program
  fd, which an attacker with `CAP_BPF` cannot get, but neither can a
  restarted controller, which would then stack its programs on the dead
  run's for good. Fail-closed and tamper-proof pull against each other
  here; a hybrid (netlink for XDP, pinned links for cgroups) would close
  the gap for layer 1 only.
- *Raw sockets.* A `cgroup/sock_create` program could refuse `SOCK_RAW`
  to the firewalled cgroups, instead of relying on the runtime to drop
  `CAP_NET_RAW`.
- *Incremental updates.* Diffing a reloaded file against the loaded
  one, and adjusting the digests by the difference, would make adding a
  rule cost the size of the change, not of the policy (§5.2).
- *Workload identity.* Resolving rule paths to cgroup ids again when
  containers restart, instead of on reload.

#pagebreak()

= Limitations

- *Maximum rates:* measured on veth only, which understates XDP's
  lead. On the NIC the floods (700 kpps) used about half a vCPU with
  XDP, so that test compares CPU at one rate.
- *Workload:* one flow from one source, received on one core, and /32
  rules only: the trie never matches across prefix lengths, and
  scaling over several receive queues is not measured.
- *Tamper window:* attachments are checked every second, but a full
  check of the maps takes $ceil(N slash 4096)$ seconds, 25 s at 100k
  rules (§5.2); a detach through a pinned link is repaired, not
  prevented (§7.1).
- *Identity:* a restarted container gets a new cgroup, and its rules no
  longer match until the rule file is regenerated and reloaded.
- *Update model:* adding one rule reloads the whole rule file.
- *Sampling:* the drop log samples 1 in 1024 drops, which is why no
  events were lost; a full log under flood would lose events, and the
  counter that reports them is the safeguard.
- *Reproducibility:* the fresh-VM check (M6) covers one distribution,
  Ubuntu 24.04 on Linux 6.8; Fedora on Linux 7.2 was set up by hand.

#pagebreak()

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
sudo tests/exploits.sh               # M5: eight exploits (FW=<old build> for "before")
sudo bench/run.sh                    # M4 on veth: results.csv, summary.md, env.txt
sudo bench/nic.sh <if> <src> <peer>  # M4 on a NIC, under an external flood
```

The benchmark runs reported here are kept in `results/m4-v108/`
(final build, host), `results/m4-20261206-host/` (host, v1.0.7),
`results/audit-20261206/` and `results/audit-v108/`
(self-audit cost before and after its budget, host), `results/m4-20261205/` (host, build before the
exploit fixes), `results/m4-kvm-v110/` (final build, KVM guest) and
`results/m4-20261206/` (KVM guest, v1.0.5), each with
raw measurements, summary and environment; the NIC run is in
`results/nic-v110.txt` (final build; `results/nic-20261206/` for v1.0.6).

`vm/run.sh` is the M6 check that the README is enough: it boots the
official Ubuntu 24.04 cloud image, hands it the committed tree
(`git archive HEAD`) on a cloud-init seed, installs only what the README
lists, then builds and runs M3, M5 and one benchmark run, and returns a
log and exit status per step. Writing it already exposed one README gap:
on Ubuntu, `bpftool` needs `linux-tools-common` and
`linux-tools-$(uname -r)`, which were not listed.
We ran it on the final source tree, v1.0.10 (commit `6142b3f`), on a
6-vCPU guest (results in `results/m6-v110/`). The README was enough: on
Ubuntu 24.04.5, Linux 6.8, clang 18.1, libbpf 1.3 and bpftool 7.4,
every step exited 0 (@tab-m6). The first run, on v1.0.3, did not pass.
M5 found that on Linux 6.8 the cgroup programs no longer loaded with
`CAP_BPF` + `CAP_NET_ADMIN` (§6), a fault no run on our own, newer
kernels could have shown; the v1.0.4 re-run that confirmed the fix is
in `results/m6-20261206/`.

#figure(
  caption: [M6 on a fresh Ubuntu 24.04 VM, built from the README alone.],
  table(
    columns: (auto, 1fr),
    table.header[Step][Result],
    [install, build], [packages listed in the README; `make` without warnings],
    [M3 (`tests/run.sh`)], [48 passed, 0 failed],
    [M5 (`tests/privs.sh`)], [38 passed, 0 failed (first run, v1.0.3: 15 of 18 audit checks, before the fix of §6)],
    [M4 (one 2 s run)], [ns per packet: no filter 1501, nftables 564–604, `fw` 504–505 at 1k–100k rules],
  ),
) <tab-m6>

The single short M4 run in a VM is a smoke test, not a measurement, but
it keeps the order of §5.2: XDP below nftables, flat in the rule count.

#pagebreak()

= Ethical and legal considerations

Every flood, scan, exploit and tamper attempt ran on our own machines,
between network namespaces, cgroups, containers and virtual machines we
created, with no traffic leaving them. The exploits target our own
firewall and are published with their fixes. The rule sets use 198.18.0.0/15 and 203.0.113.0/24, which are
reserved for benchmarking and documentation. No third-party system was
involved.

#pagebreak()

= Conclusion

*RQ1.* On one core, dropping at XDP costs 20–24% less per packet than
nftables at its earliest hook on the host and 27–44% less on the KVM
guest; the advantage grows with the policy, because nftables' cost
grows with it and the LPM-trie lookup's does not. On a real NIC, where
XDP runs before the packet buffer exists, the same 700 kpps flood cost
49% less CPU; that rate stressed neither filter, so the NIC's maximum
rates remain to be measured. Neither adds
latency or drops legitimate traffic. The cgroup layer enforces workload
policy that no packet field expresses, on real containers, as long as
every socket call that can reach a network is hooked and the workload
cannot build its own packets.

*RQ2.* The firewall runs with exactly `CAP_BPF` and `CAP_NET_ADMIN`,
even without root, once its parser avoids what the verifier reserves
for `CAP_PERFMON`. Least privilege does not protect the policy by
itself, though: a root-uid process with `CAP_BPF` alone rewrote it
through pinned maps, and `CAP_SYS_ADMIN` alone could run the whole
firewall. Pinning only the links closed the first route while keeping
the firewall up through a crash; the one that remains, detaching a
program through its link, the self-audit repairs within a second, at a
bounded cost of under 1% of a core.

The attacks that worked against our builds were not exotic. They used
another address family, another frame format, another system call,
another source address, another CPU, the order of two lines in
`main()`, or the controller's death. Each was closed by applying the
same policy to the path it missed, and each now has a test that shows
it before and after.

#pagebreak()

#bibliography("refs.bib", style: "ieee")
