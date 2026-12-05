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
    two-layer firewall: an XDP program drops packets by source CIDR,
    destination port and per-source rate before an `sk_buff` exists, and
    cgroup socket hooks restrict which workloads may `connect(2)` to a
    network or `bind(2)` a host port. A user-space controller loads both
    with libbpf/CO-RE and changes policy at runtime through maps. All 34
    positive and negative enforcement cases pass at both layers. On one
    receive core the XDP layer drops 2.71–2.73 Mpps against 2.19–2.02 Mpps
    for nftables applying the same rules at its earliest hook (1.24–1.35×,
    widening from 1k to 100k rules) at 366–369 ns against 458–496 ns per
    packet, with no added latency and no loss of legitimate traffic. The
    firewall loads and enforces with only `CAP_BPF` and `CAP_NET_ADMIN`,
    as root or as an unprivileged user, but only after we rewrote its
    parser: the verifier refuses variable-offset packet pointer arithmetic
    without `CAP_PERFMON`. A privilege audit shows `CAP_SYS_ADMIN` alone
    suffices to run it, and a map-tamper test shows any root-uid process
    holding `CAP_BPF` can rewrite the policy through its pinned maps.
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
  workloads) with a controller that changes policy without reloading
  programs, about 2,600 lines of C (excluding vendored libraries);
- a policy test suite of 34 positive and negative cases covering every
  rule class at both layers, runtime reload and failure behaviour;
- a benchmark harness that measures receive cost per packet on an
  isolated core, against nftables and against no filter, at 1k, 10k
  and 100k rules;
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
- *Adversaries outside the host* send arbitrary IPv4 traffic to it,
  including floods from spoofed or real sources. They hold no
  privileges on the host.
- *Adversaries inside the host* are workloads in cgroups under the
  attachment point (stand-ins for containers) and local processes with
  some subset of the root user's capabilities. They may try to reach
  guarded networks, bind host service ports, or edit the firewall's
  maps.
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

The XDP program parses Ethernet, IPv4 and, for TCP and UDP, the ports,
then applies three rule classes in order; the first match drops.

#figure(
  caption: [Layer 1 rule classes and their maps.],
  table(
    columns: (auto, auto, 1fr),
    table.header[Rule class][Map][Why this map],
    [CIDR blocklist], [LPM trie], [longest-prefix match on the source address],
    [Port/protocol], [hash], [exact match on destination port and protocol],
    [Rate limit], [LRU per-CPU hash], [a per-source token bucket with no lock in the hot path; LRU so a spoofed flood cannot fill it],
  ),
) <tab-l1>

Non-first IPv4 fragments carry no L4 header, so only the CIDR check
applies to them. IPv6 packets pass unfiltered; this is a stated gap
(§8).

== Layer 2: cgroup socket hooks (workloads)

`cgroup/connect4`, `connect6`, `bind4` and `bind6` programs attach to a
cgroup and see each socket call with the caller's cgroup identity; no
packet is parsed. A `connect` rule names a cgroup and a network
(optionally one port on it). The network becomes *guarded*: only
allow-listed cgroups may connect to it, and everything unguarded stays
open. A `bind` rule forbids every workload under the attachment point
from binding a host port. Hooking the IPv6 calls matters: an IPv6
socket connecting to a `::ffff:a.b.c.d` address skips `connect4`, so
`connect6` applies the IPv4 rules to v4-mapped addresses.

== Controller

The controller parses a declarative rule file and writes the maps; it
never reloads a program to change policy. A reload (`SIGHUP`) parses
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

= Methodology

== Environment

All experiments ran on one machine; no traffic left it.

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
  exists, and the gap to nftables should be larger. #todo[Repeat on the
  planned VMs (virtio_net) and report both.]
]

== Correctness (M3)

`tests/run.sh` builds a namespace with an allowed and a blocked source
(layer 1) and two cgroups standing in for an allowed and a denied
container (layer 2), then checks every positive and negative case of
the rule classes, the counters and the drop log, and runtime reload:
removed rules must stop matching, kept ones must keep matching, and a
bad rule file must leave the running policy intact.

== Privileges and tampering (M5)

`tests/privs.sh` starts `fw` under each capability set (root with its
bounding set reduced by `setpriv`, or the unprivileged user `nobody`
with ambient capabilities via `capsh`), reads the effective set from
`/proc/<pid>/status`, and checks live enforcement at both layers. It
then runs `fw` with pinned maps and lets five attackers try to delete
the blocked source from the CIDR map with `bpftool`. A deletion counts
as a successful tamper only if the blocked source's traffic then gets
through; the test also checks that a reload restores the rule.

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

= Results

== Enforcement correctness (M3)

All 34 checks pass (@tab-m3).

#figure(
  caption: [Policy test suite. Every check passed.],
  table(
    columns: (auto, auto, 1fr),
    table.header[Group][Checks][What they cover],
    [Layer 1 (XDP)], [5], [allowed source passes; blocked CIDR dropped (ICMP and TCP); denied port dropped; other ports pass],
    [Layer 2 (cgroup)], [13], [allow-listed cgroup connects, other cgroup gets `EPERM`, also through a v4-mapped IPv6 address; unguarded ports and other networks stay open; a guarded network is closed on every port; host-port bind denied over IPv4 and IPv6, other ports and the other protocol allowed; native IPv6 destinations not guarded (the known gap, asserted as such)],
    [Counters and log], [7], [every rule's counter moves; connect and bind denials appear in the drop log],
    [Reload], [9], [removed rules stop matching, kept rules keep matching, the rate limit (20 pps, burst 20) lets fewer than half of a 500 pps burst through (75 and 90 of 200 in two runs), a bad file is rejected and the old policy survives, `fw` keeps running],
  ),
) <tab-m3>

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

#figure(
  caption: [Latency, false positives and memory, mean of 5 runs.],
  table(
    columns: (auto, auto, auto, auto),
    align: (left, right, right, right),
    table.header[Metric][no filter][nftables][`fw` (XDP)],
    [RTT of allowed traffic (µs)], [4.4], [4.4–5.0], [4.6–5.0],
    [Legitimate pings lost during a full-speed flood], [0%], [0%], [0%],
    [Drop-log events lost], [–], [–], [0],
    [CIDR map memory at 1k / 10k / 100k rules], [–], [#todo[measure]], [52 KB / 520 KB / 5.2 MB],
  ),
) <tab-m4-other>

Neither filter adds latency measurable with `ping` (all round-trip
times are 4–5 µs, within one microsecond of each other), and neither
dropped any legitimate traffic during a flood. The CIDR map costs
52 bytes per rule, linear in the rule count.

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

`fw` loads a rule set 1.8–3.4× faster than `nft` (@tab-m4-update),
about 3.5 µs per rule. Adding one rule is a full reload in `fw`, so it grows
with the policy; nftables adds the element incrementally, yet at 100k
rules it took as long. Both stay under the 1 s target of Assignment \#1.
#todo[Incremental update in `fw` would make adding a rule independent of the rule count.]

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
It reached that result only after a parser rewrite (§6). The audit also
shows the risk Assignment \#1 described for containers: `CAP_SYS_ADMIN`
alone is enough, because it implies `CAP_BPF`, `CAP_PERFMON` and the
network rights @man-capabilities. A container granted `CAP_SYS_ADMIN`
for any other reason can therefore load this firewall, or a program
that undoes it.

#figure(
  caption: [Map tamper: a second process tries to delete the blocked
  source from the pinned CIDR map while `fw` runs with `CAP_BPF` +
  `CAP_NET_ADMIN`.],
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
@he2023crosscontainer applied to our own firewall. The controller
neither notices nor repairs it until the next reload.

= Development findings

The brief asks for the verifier failures and portability constraints
we met. Three shaped the result.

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

*Portability: veth's NAPI path.* On kernel 6.8 veth uses its NAPI poll
for a packet without XDP only if GRO could merge it, which a packet
from a sender with TSO enabled never can. Our first benchmark therefore
measured XDP on one code path and nftables on another. The kernel also
lacked `CONFIG_IRQ_TIME_ACCOUNTING`, so softirq time in `/proc/stat` was
sampled at timer ticks and gave contradictory numbers (less CPU at a
higher rate). Both are fixed in the method of §4.4; we report them
because they invalidate the naive measurement on a stock kernel.

*Stale pins.* The controller treated "already pinned" as success, so a
second run over the same pin directory kept running while the pinned
paths still named the previous run's maps. Tools reading those paths,
or an attacker editing them, would act on maps the firewall no longer
used. The controller now refuses such a directory.

= Security analysis and countermeasures

#todo[Expand and connect to §5 of Assignment \#1 (mitigations).]

== Known bypasses (code review, not yet fixed)

The test suites are conformance tests: they check that each rule does
what it says, with well-formed traffic. A review of the code with an
attacker's eye, after they passed, found bypasses they do not exercise.
#todo[Fix 1 and 2, add an evasion test per item to `tests/run.sh`
(failing before the fix, passing after), and report the results here;
keep 3–6 as limitations or fix them.]

+ *Tiny-fragment attack on `port` rules (high).* A first IPv4 fragment
  cut short before the L4 ports is parsed as "truncated" and passed,
  without even the CIDR check; its later fragments carry no L4 header
  and meet only the CIDR check. The kernel reassembles them and the
  packet reaches the denied port: the classic tiny-fragment evasion.
  Fix: drop TCP/UDP first fragments too short to hold the ports, and
  apply the CIDR check to every IPv4 packet before passing anything.
+ *UDP egress bypass at layer 2 (high).* Only `connect` and `bind` are
  hooked. A denied workload can `sendto()` a guarded network from an
  unconnected UDP socket, which never calls `connect()`. Fix: guard
  `cgroup/sendmsg4` and `sendmsg6` the same way. Raw sockets bypass
  every socket hook, so workloads must not hold `CAP_NET_RAW`.
+ *IPv6 and VLAN-tagged frames (high where reachable).* Layer 1 parses
  only untagged IPv4 and passes everything else. Fix: a fail-closed
  mode for unparsed traffic, then IPv6 parsing.
+ *Rate limit (medium).* Per source and per CPU: a flood from spoofed
  sources gets a full burst per address, and N CPUs allow N× the rate.
  Fix: a global limit beside the per-source one.
+ *Fail-open (medium).* Without `-p`, every program detaches when `fw`
  exits or crashes, so protection ends with the controller.
+ *Map tamper (medium).* As measured in §5.3.

- *Map tamper by a root-uid process with `CAP_BPF`.* Run the
  controller under a dedicated non-root user (the audit shows it
  works) and give the pin directory to that user, so other root-uid
  processes without `CAP_DAC_OVERRIDE` cannot open the maps; or do not
  pin maps at all, which removes the path entirely at the cost of
  external inspection. A BPF LSM program guarding `bpf()` map access
  would close the gap for any user @kernel-bpf-lsm.
- *Detecting tamper.* The controller could re-read its maps
  periodically and compare them with the rule file, restoring and
  logging any difference; today only a reload restores the policy.
- *`CAP_SYS_ADMIN` in containers.* Deny it to workloads; with
  `CAP_BPF` and `CAP_NET_ADMIN` available separately since Linux 5.8,
  no part of this firewall needs it. BPF tokens @lwn-bpf-token are the
  emerging way to delegate exactly the rights a program needs to a
  container.
- *Gaps an attacker could use:* IPv6 traffic passes layer 1, and IPv6
  destinations are not guarded at layer 2 (§8). The rate limiter is per
  CPU, so a flood spread over N CPUs gets N times the configured rate.

= Limitations

- *Environment:* one host, a veth pair, synthetic /32 rules; see the
  note in §4. Absolute rates do not carry over to a NIC.
- *IPv6 and VLANs:* layer 1 passes IPv6 and VLAN-tagged frames
  unfiltered, and layer 2 does not guard native IPv6 destinations
  (v4-mapped addresses are covered).
- *Evasion:* the bypasses of §7.1 are open. #todo[Close or keep each.]
- *Rate limit:* enforced per source and per CPU, not per host, so it
  does not stop a spoofed-source flood.
- *Update model:* adding one rule reloads the whole rule file.
- *Sampling:* the drop log samples 1 in 1024 drops, which is why no
  events were lost; a full log under flood would lose events, and the
  counter that reports them is the safeguard.
- *Reproducibility:* M6, a fresh VM built from the README alone, has a
  harness (`vm/run.sh`) but has not been run yet. #todo[Run M6 and
  report it here and in §9.]

= Reproducibility

The repository holds the source, the makefile, the test scripts and the
benchmark harness; the README gives build and run instructions and the
kernel requirements (Linux ≥ 5.18 with BTF and cgroup v2). The commands
behind each result:

```
make                     # build/fw
sudo tests/run.sh        # M3: 34 checks
sudo tests/privs.sh      # M5: 39 checks
sudo bench/run.sh        # M4: results.csv, summary.md, env.txt
```

The benchmark run reported here is kept in `results/m4-20261205/`
(raw measurements, summary and environment).

`vm/run.sh` is the M6 check that the README is enough: it boots the
official Ubuntu 24.04 cloud image, hands it the committed tree
(`git archive HEAD`) on a cloud-init seed, installs only what the README
lists, then builds and runs M3, M5 and one benchmark run, and returns a
log and exit status per step. Writing it already exposed one README gap:
on Ubuntu, `bpftool` needs `linux-tools-common` and
`linux-tools-$(uname -r)`, which were not listed.
#todo[M6: install `qemu-system-x86` and `qemu-utils`, run `vm/run.sh`
(no root needed, only `/dev/kvm` access; about 15–25 min), fix any README
gap it finds, and report the result with the commit hash it ran
(`results/commit`).]

= Ethical and legal considerations

Every flood, scan and tamper attempt ran on our own machine, between
network namespaces and cgroups we created, with no traffic leaving the
host. The rule sets use 198.18.0.0/15 and 203.0.113.0/24, which are
reserved for benchmarking and documentation. No third-party system was
involved.

= Conclusion

#todo[Write; one paragraph per research question.]

*RQ1.* On one core, dropping at XDP costs 24–35% less than nftables at
its earliest hook, the advantage grows with the policy because the
LPM-trie lookup does not, and neither adds latency or drops legitimate
traffic. The cgroup layer enforces workload policy that no packet field
expresses: all 13 layer-2 checks pass, one of which asserts the known
IPv6 gap.

*RQ2.* The firewall runs with exactly `CAP_BPF` and `CAP_NET_ADMIN`,
even without root, once its parser avoids what the verifier reserves
for `CAP_PERFMON`. Least privilege does not protect the policy, though:
a root-uid process with `CAP_BPF` alone rewrote it through the pinned
maps, and `CAP_SYS_ADMIN` alone could run the whole firewall.

#pagebreak()

#bibliography("refs.bib", style: "ieee")
