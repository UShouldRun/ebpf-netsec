# Two-Layer eBPF Firewall

eBPF-based firewall for Assignment #2 of **Network Security 2026/27**,
Faculty of Sciences · University of Porto: an **XDP packet layer** and a
**cgroup/socket workload layer**, driven by one user-space controller.

- António Lanção — up202205416
- David Sá — up202303580
- Henrique Teixeira — up202306640

## eBPF in one paragraph

Extended Berkeley Packet Filter (eBPF) lets small, verified programs run
*inside* the kernel. A program is compiled from restricted C to bytecode,
proven safe by an in-kernel **verifier** (termination, memory safety, type
safety over all paths), JIT-compiled to native code, then attached to a
**hook point** — a place in the kernel where events pass. **Maps** are the
kernel-provided key→value stores that give programs memory across events
and serve as the channel to user space. Safety is paid once at load;
execution runs at native speed with zero per-event overhead.

## The prototype

The firewall turns one security question into two layers: XDP answers
*"what may this packet do"*, the cgroup/socket hooks answer *"what may
this workload do"*. Enforcement lives in the kernel; policy lives in
maps, updated at runtime by the controller — no program reloads.

![Prototype architecture: a user-space controller feeding maps shared with
an XDP ingress layer and a cgroup/socket
layer](report/figures/architecture.svg)

### Layer 1 — XDP ingress (packets)

Runs in the driver receive path, **before** the socket buffer exists —
the cheapest place in the kernel to drop a packet. Three rule classes,
each backed by its own map:

| Rule                          | Map type                 | Notes |
|-------------------------------|--------------------------|-------|
| `cidr <a.b.c.d/len \| x::/len>` | LPM trie (one per family) | longest-prefix match on source IP |
| `port <tcp\|udp> <port>`       | hash map                 | denylist keyed by port + protocol, both families |
| `rate <pps> <burst>`          | LRU hash                 | GCRA token bucket per source (IPv6: per /64), shared by all CPUs (compare-and-swap, no lock) |
| `rate-global <pps> <burst>`   | array                    | one bucket for every source: spoofed sources cannot multiply the rate |

IPv4 and IPv6 are both parsed. IPv6 extension headers are walked (up to 6)
to find the ports; a longer chain is dropped as evasive, since it only
serves to hide the L4 header. Frames behind one or two VLAN tags (802.1Q,
QinQ) are parsed the same way; a deeper tag stack is dropped as evasive.

Every verdict increments per-rule counters; dropped packets are sampled
into a **ring buffer** for logging.

### Layer 2 — cgroup/socket (workloads)

Attached to each container's cgroup. Sees `connect(2)`/`sendto(2)`/`bind(2)` with the
workload's identity attached — no packet is ever parsed. Only allow-listed
containers may connect to a given network or port; no container may bind
the host's service ports.

| Rule                                          | Map                            | Notes |
|-----------------------------------------------|--------------------------------|-------|
| `connect <cgroup> <cidr> [<proto> <port>]` | LPM trie (guard) + hash (allow) | the network (IPv4 or IPv6), or one port on it, becomes guarded; only allow-listed cgroups reach it, by `connect(2)` or UDP `sendto(2)`; everything unguarded stays open |
| `bind <proto> <port>`                         | hash                           | no workload under the attach point may bind it |

`connect4/6`, `sendmsg4/6` and `bind4/6` are all hooked. IPv4 rules are
stored IPv4-mapped, so an IPv6 socket aimed at `::ffff:a.b.c.d` meets the
same rule. Raw sockets bypass these hooks: containers must run without
`CAP_NET_RAW`.

### Controller (user space, libbpf/CO-RE)

Reads a declarative rule file, populates and updates the maps without
reloading programs, pins its links (never its maps) in bpffs, and exports counters
and drop logs. Rules are loaded **before** the programs attach, so there is
no moment where the firewall is up with empty maps. Every second it
**audits** the kernel state: rules are re-applied from memory and anything
deleted, changed or injected in the maps — or any program detached — by
another `CAP_BPF` process is repaired and reported (`tamper detected`). The audit
reads at most 4096 map entries per period and resumes there the next one, so it
costs under 1% of a core at any rule count; a 100k-rule policy is fully
checked every 25 s. CO-RE (via BTF relocations resolved at load time) lets one
binary run across kernel versions.

### Evaluation (vs. nftables)

Enforcement correctness (positive/negative cases per rule class, both
layers), maximum drop rate per CPU with XDP vs. nftables applying the
same rules, CPU overhead, latency, map sizes at 1k/10k/100k rules — and a
**privilege audit**: the firewall must load and attach with only
`CAP_BPF` + `CAP_NET_ADMIN`, never `CAP_SYS_ADMIN`.

### Roadmap (weeks from 2 Nov to 6 Dec 2026)

| #  | Milestone                                                     | Week |
|----|---------------------------------------------------------------|------|
| M1 | Minimal XDP program: static CIDR drop with per-CPU counters   | 1    |
| M2 | Controller: rule file → maps; cgroup hooks; ring-buffer log    | 1--2 |
| M3 | Policy test suite (all metrics-table cases, both layers)      | 2    |
| M4 | Benchmark harness and nftables baseline                       | 3--4 |
| M5 | Threat-model validation: privilege audit + map-tamper test    | 4    |
| M6 | Reproducibility artefacts: fresh VM from the README runs it    | 4    |

## Build

Requires Linux ≥ 5.18 with BTF (`/sys/kernel/btf/vmlinux`) and cgroup v2
(5.18 for `bpf_xdp_load_bytes`, which keeps the XDP parser loadable without
`CAP_PERFMON`); developed on 6.8 (Ubuntu 24.04).

```sh
sudo apt install clang llvm libbpf-dev libelf-dev zlib1g-dev make gcc \
  linux-tools-common linux-tools-$(uname -r)                                  # Ubuntu (bpftool)
sudo dnf install clang llvm bpftool libbpf-devel elfutils-libelf-devel zlib-devel make gcc  # Fedora
make            # → build/fw
```

User code uses five small libraries of ours: `alloc` (arenas), `string8`
(`str8` strings), `vector`, `pair` and the log library
[OdenJournal](https://github.com/UShouldRun/OdenJournal). They are vendored in
`lib/vendor` and compiled into `fw`, so nothing else needs installing. To use
system-wide copies instead:

```sh
make install-libs   # clones each repo, sudo make install → /usr/local, deletes lib/vendor
make                # now links -llogger -lstring8 -lalloc
```

`install-libs` installs what GitHub has (see `lib/vendor/README.md` for local
patches not yet upstream). `git checkout lib/vendor` brings the vendored copies back.

Build on the machine that runs it: `build/vmlinux.h` comes from the running
kernel's BTF.

The makefile runs the eBPF pipeline:

1. `bpftool btf dump` → `build/vmlinux.h` (CO-RE types of the running kernel)
2. `clang -target bpf` → one object per `lib/*/src/*.bpf.c`
3. `bpftool gen object` → `build/fw.bpf.o` (links both layers; shared maps merge)
4. `bpftool gen skeleton` → `build/fw.skel.h` (typed API used by `lib/firewall`)
5. `gcc` → `build/fw`, linked with `-lbpf -lelf -lz`

User-side code is built with `-ffunction-sections -fdata-sections` and
linked with `--gc-sections`, so only the vendored library functions that
are actually called end up in the binary.

### Layout

| Path              | Side   | Role                                                      |
|-------------------|--------|-----------------------------------------------------------|
| `lib/maps`        | both   | shared map types, map definitions, error codes            |
| `lib/xdp`         | kernel | layer 1: XDP ingress program                              |
| `lib/cgroup`      | kernel | layer 2: `cgroup/connect4/6`, `cgroup/bind4/6`            |
| `lib/firewall`    | user   | skeleton lifecycle: open, load, attach, pin               |
| `lib/controller`  | user   | rule file → maps, counters, drop log                      |
| `lib/journal`     | user   | process-wide OdenJournal logger; libbpf and verifier output routed into it |
| `lib/vendor`      | user   | `string8`, `alloc`, `vector`, `pair` ([UShouldRun](https://github.com/UShouldRun)) |
| `src/main.c`      | user   | CLI entry point                                           |

### Run

```sh
sudo build/fw -i <ifname> -r rules.conf [-c /sys/fs/cgroup/<slice>] [-p <pin-dir>] [-k] [-g] [-n <s_cidr>] [-t <secs>] [-v]
```

**Fail-closed.** `fw` pins its links in `/sys/fs/bpf/fw/<ifname>` (or `-p`),
so if it crashes or is killed the firewall keeps enforcing the last policy.
The next `fw` on that interface takes the pinned links over in place
(`bpf_link_update`, no gap), and a lock refuses a second `fw` while one runs.
`SIGINT`/`SIGTERM` is a deliberate stop and removes the firewall; `-k` keeps
it attached. Maps are never pinned: a pinned map is writable by any root-uid
process holding `CAP_BPF`, an unpinned one only by `CAP_SYS_ADMIN`. A user
that cannot write to bpffs gets a warning and a firewall that fails open.
Without `-g` the XDP program attaches in native (driver) mode or fails;
`-g` selects generic (SKB) mode for drivers without native XDP. Without
`-c` only layer 1 runs. `kill -HUP` reloads the rule file (added and
removed rules apply without reloading programs; a bad file keeps the old
policy), `kill -USR1` prints the counters and the number of drop-log
events lost to a full ring buffer. `-t` sets the tamper-audit period
(default 1 s; `-t 0` turns it off). Rule file syntax is documented in
`lib/controller/include/controller.h`.

Messages (start-up, reloads, rule-file errors with their line number, the
drop log) go to stderr through the journal. `-v` adds debug messages,
libbpf's own output and each message's source location. libbpf warnings,
including the verifier log of a failed load, are always shown; a log over
32 KB keeps only its tail, where the verifier states the reason.

### Test (M3)

```sh
sudo tests/run.sh        # add -g if native XDP fails on veth
```

One machine, root, no extra packages beyond `python3`, `iproute` and
`iputils`. It builds a network namespace and veth pair as the attacker
(layer 1) and two cgroups as an allowed and a denied container
(layer 2), runs every positive and negative case of the metrics table,
then reloads the rules and checks removals, the rate limit and a bad
rule file. It exits with the number of failed checks and cleans up
after itself (logs stay in the printed temp directory).

`make check` runs the rule-parser self-check (no root needed).

### Containers (use case B)

Two real podman containers on the firewall VM: only `fw-fetcher` may
reach the registry host (another VM), no container may bind 9100, and
neither can open a raw socket (`--cap-drop=NET_RAW`).

```sh
python3 tests/net.py serve 9200 9201       # on the registry VM (open the ports there); not needed if <registry-ip> is this VM
sudo tests/containers.sh <iface> <registry-ip> [-g]   # on the firewall VM
```

A `connect` rule names the container's scope
(`/sys/fs/cgroup/machine.slice/libpod-<id>.scope`) and covers its whole
subtree, so the workload and every `podman exec` match it. The hooks attach
to `machine.slice`. A restarted container gets a new cgroup: regenerate the
rule file and reload.

### Exploits (M5)

`tests/exploits.sh` runs each attack against a fresh firewall and prints
`BLOCKED` or `OPEN`. Running it on the build before the fixes gives the
other column of the comparison:

```sh
sudo tests/exploits.sh                                  # after
git worktree add /tmp/fw-old 9f98810 && make -C /tmp/fw-old
sudo FW=/tmp/fw-old/build/fw tests/exploits.sh          # before
```

| # | Attack | Fix |
|---|--------|-----|
| 1 | IPv6: denied port reached over IPv6; ports hidden behind extension headers; IPv6 services unguardable | IPv6 parser with bounded extension walk, IPv6 CIDR/rate maps, one dual-family destination trie |
| 2 | UDP `sendto()` without `connect()` skips the connect hooks | `cgroup/sendmsg4/6` apply the same policy |
| 3 | Spoofed sources each get a fresh per-source bucket | `rate-global` bucket over all sources |
| 4 | A `CAP_BPF` process deletes rules or detaches programs (He et al.) | 1 s audit re-applies rules and re-attaches programs; maps are no longer pinned, so a root-uid `CAP_BPF` process cannot reach them |
| 5 | Programs attached before the rules: firewall "up" but empty | rules load first, attach second |
| 6 | A blocked source hidden behind 1, 2 or 3 VLAN tags | parse up to two tags; a deeper stack is dropped as evasive |
| 7 | One source flooding from 4 CPUs gets 4 bursts (per-CPU buckets) | GCRA state shared by all CPUs, compare-and-swap |
| 8 | `kill -9` of `fw` detaches the firewall (fail-open) | links always pinned; a restart takes them over in place |

Exploits 1–5 compare against v0.6.0 (`9f98810`), 6–8 against v1.0.7 (`bc556d7`).

### Privilege audit and map tamper (M5)

```sh
sudo tests/privs.sh      # add -g if native XDP fails on veth
```

Needs `setpriv`, `capsh` and `bpftool` as well. It runs `fw` with one
capability set per case and checks the effective set and live enforcement,
then has a second process try to delete a rule from the CIDR map (by id:
`fw` pins no maps) and to detach the XDP program through its pinned link:

| `fw` runs as                               | result                         |
|--------------------------------------------|--------------------------------|
| root, or `CAP_SYS_ADMIN` alone             | enforces both layers           |
| `CAP_BPF` + `CAP_NET_ADMIN` (root or nobody) | enforces both layers         |
| `CAP_BPF` or `CAP_NET_ADMIN` alone, or none | refused at load               |

| tampering process                          | result                         |
|--------------------------------------------|--------------------------------|
| nobody, with or without `CAP_BPF`          | blocked: map by id needs `CAP_SYS_ADMIN`; `/sys/fs/bpf` is 1700 |
| root uid + `CAP_BPF`, delete a rule        | blocked: no map pin, and by id needs `CAP_SYS_ADMIN` |
| root, all capabilities, delete a rule      | rule deleted; a reload (or the self-audit) restores it |
| root uid + `CAP_BPF`, detach via the link pin | detached; the self-audit re-attaches it within 1 s (exploit 4c) |

The XDP parser reads everything at a variable offset (L4 ports after IPv4
options, IPv6 extension headers) with `bpf_xdp_load_bytes`: a packet pointer
plus a variable is refused by the verifier without `CAP_PERFMON`. The tamper
case runs `fw` with `-t 0`, so it measures who *can* tamper, not the repair.

### Benchmark (M4)

```sh
sudo bench/run.sh            # ~15 min; -r runs, -d secs, -n "sizes", -h for all options
sudo bench/run.sh -a         # ~4 min: only fw's own CPU with the 1 s self-audit off and on
```

Needs `nft`, `bpftool`, `ethtool` and the `pktgen` module. `pktgen` floods
60-byte UDP from a blocked source over a veth pair; the receive path runs in a
threaded-NAPI kthread pinned to its own CPU, and its exact run time is the
receive cost. Modes: no filter, nftables (netdev ingress hook, interval set)
and `fw`, each at 1k, 10k and 100k CIDR rules, then `fw` idle with its self-audit off and on. Output: `results.csv`,
`summary.md` and `env.txt` under `build/bench-<time>/`.

The final build on the host is kept in `results/m4-v108/`. Per receive core,
`fw` drops 2.51 Mpps against nftables' 1.92–2.01 Mpps (1.25–1.31×) at 398–399 ns
against 498–522 ns per packet. The two rounds of exploit fixes cost XDP about 9%
per packet: 366–369 ns before them (`results/m4-20261205/`), 375–383 ns after
the first (`results/m4-20261206-host/`). A veth pair hands XDP an `sk_buff`
anyway, so on a real NIC the gap is larger. On a 6-vCPU KVM guest
(`results/m4-kvm-v110/`), the final build keeps XDP flat at ~416 ns per packet from 1k to 100k
rules while nftables grows from 569 to 741 ns (1.37–1.78×), the same as v1.0.5 there.

On a real NIC, `bench/nic.sh` repeats the comparison with an external flood.
Native XDP needs a NIC that supports it (`virtio_net` under QEMU/KVM; not
VirtualBox's adapters). From the traffic generator, flood the firewall VM
from a spoofed source, then on the firewall VM:

```sh
sudo hping3 --flood --udp -p 9001 -a <flood-src> <firewall-ip>   # generator
sudo bench/nic.sh <iface> <flood-src> <generator-ip> [-g]       # firewall VM
```

No filter, nftables (prerouting, priority -300) and XDP in turn, 3 runs of
10 s each (`DUR`, `REPS`): offered and dropped rate, CPU and softirq, ping
RTT and loss to the generator, drop-log loss. Then load/reload time and
map memory for 1k, 10k and 100k CIDR rules. Stop the flood when the
second table starts.

Result on the final build (`results/nic-v110.txt`, 6-vCPU KVM guest, three floods,
~700 kpps): both filters drop everything; XDP uses 8.3% CPU against nftables' 16.3%
(49% less) and no filter's 27.5%.

### Reproducibility on a fresh VM (M6)

```sh
sudo apt install qemu-system-x86 qemu-utils xorriso   # host, once
vm/run.sh                                             # not root; needs /dev/kvm
```

Boots the official Ubuntu 24.04 cloud image with `git archive HEAD` on a
cloud-init seed; inside, `vm/guest.sh` installs only what this README lists,
runs `make`, M3, M5 and a short M4 (one run), writes the results to a second
disk and powers off. Output: `build/vm/m6-<time>/results/` (a log and exit
status per step, `environment.log`, the benchmark). Uncommitted changes are
not part of the run.

Result on v1.0.10 (commit `6142b3f`, `results/m6-v110/`, Ubuntu 24.04.5, Linux 6.8,
6 vCPUs): every step exited 0, M3 48/48, M5 38/38. An earlier run (v1.0.3,
`results/m6-20261206/` holds the v1.0.4 re-run) caught a verifier rejection on
Linux 6.8 without `CAP_PERFMON` (the cgroup ancestor loop), fixed by unrolling it.

The tests also need `iproute2`, `iputils-ping`, `python3`, `nftables`,
`ethtool` and `libcap2-bin` (`capsh`), and the benchmark the `pktgen`
module (`linux-modules-extra-$(uname -r)` on kernels that do not ship it).

## Known issues

Found by code review after the test suites passed; the exploits of
`tests/exploits.sh` turned them into tests.

| # | Issue | Status |
|---|-------|--------|
| 1 | Tiny-fragment bypass of `port` rules (first fragment cut before the ports) | fixed: unreadable TCP/UDP ports are dropped as evasive after the CIDR check |
| 2 | UDP `sendto()` without `connect()` reaches a guarded network | fixed: `cgroup/sendmsg4/6` (exploit 2); raw sockets still bypass every socket hook, so workloads must lack `CAP_NET_RAW` |
| 3 | IPv6 and VLAN-tagged frames pass layer 1 | fixed (exploits 1, 6): IPv6 parsed, up to two VLAN tags parsed, deeper stacks dropped |
| 4 | Rate limit per source and per CPU | fixed: `rate-global` against spoofing (exploit 3), buckets shared by all CPUs (exploit 7) |
| 5 | Fails open: every program detaches when `fw` exits or crashes | fixed: links always pinned, taken over on restart (exploit 8); a deliberate stop still removes them |
| 6 | Map tamper by a root-uid process with `CAP_BPF` through the pinned maps | fixed: maps not pinned. Left: that process can still detach a program through its link pin, which the audit repairs within 1 s |
| 7 | The self-audit read every policy entry each second: 18% of a core at 100k rules | fixed: at most 4096 entries per period, 0.84% at 100k rules (`results/audit-v108/`); a full check of 100k rules now takes 25 s |
| 8 | Adding one rule reloads the whole file: 0.6 s at 100k rules | open: future work (incremental reload) |
| 9 | A root-uid process with `CAP_BPF` detaches a program through its pinned link | deployment requirement below; repaired within 1 s by the audit |

### Deployment requirements

The remaining tamper route (a root-uid process with `CAP_BPF` detaching a
program through its pinned link) is closed by deployment, not code:

- run `fw` as a dedicated non-root user with `CAP_BPF` + `CAP_NET_ADMIN` as
  ambient capabilities, and give it a pin directory it owns, e.g.
  `sudo install -d -o fw -m 0700 /sys/fs/bpf/fw` then `-p /sys/fs/bpf/fw/<ifname>`;
- give workloads neither `CAP_BPF` nor `CAP_SYS_ADMIN`, nor `CAP_NET_RAW`.

### Future work

- A BPF LSM program on `bpf()` that lets only `fw` and named tools use it
  (needs the `bpf` LSM at boot and `CAP_PERFMON`: loses least privilege).
- XDP attached through netlink instead of a pinned link: detach would need
  `CAP_NET_ADMIN`. Not possible for the cgroup layer, where a restarted `fw`
  could not remove a dead run's programs.
- A `cgroup/sock_create` program refusing raw sockets to workloads.
- Incremental reloads, so adding a rule costs the change, not the policy.
- Re-resolving cgroup ids when containers restart.

## More on eBPF

A longer technical introduction — verifier internals, hook-by-hook
comparison, production (Cilium, Tetragon) vs. research (bpfbox,
BPFContain) systems, and a threat model for eBPF itself — is in the
Assignment #1 report (`report/report.pdf`) and notes in
[`refs/ebpf.md`](refs/ebpf.md). Sources and reading plan:
[`refs/README.md`](refs/README.md).
