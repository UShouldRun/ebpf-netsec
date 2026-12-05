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

| Rule class       | Map type      | Notes                              |
|------------------|---------------|-------------------------------------|
| CIDR blocklist   | LPM trie      | longest-prefix match on source IP   |
| Port/protocol    | hash map      | denylist keyed by port + protocol   |
| Rate limit       | per-CPU hash  | per-source counters, no locks in hot path |

Every verdict increments per-rule counters; dropped packets are sampled
into a **ring buffer** for logging.

### Layer 2 — cgroup/socket (workloads)

Attached to each container's cgroup. Sees `connect(2)`/`bind(2)` with the
workload's identity attached — no packet is ever parsed. Only allow-listed
containers may connect to a given network or port; no container may bind
the host's service ports.

| Rule                                          | Map                            | Notes |
|-----------------------------------------------|--------------------------------|-------|
| `connect <cgroup> <a.b.c.d/len> [<proto> <port>]` | LPM trie (guard) + hash (allow) | the network, or one port on it, becomes guarded; only allow-listed cgroups reach it, everything unguarded stays open |
| `bind <proto> <port>`                         | hash                           | no workload under the attach point may bind it |

`connect4`/`connect6`/`bind4`/`bind6` are all hooked, so an IPv6 socket
(including a `::ffff:a.b.c.d` address) cannot walk around an IPv4 rule.
Native IPv6 destinations are not guarded yet.

### Controller (user space, libbpf/CO-RE)

Reads a declarative rule file, populates and updates the maps without
reloading programs, pins programs and maps in bpffs, and exports counters
and drop logs. CO-RE (via BTF relocations resolved at load time) lets one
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
sudo build/fw -i <ifname> -r rules.conf [-c /sys/fs/cgroup/<slice>] [-p /sys/fs/bpf/fw] [-g] [-n <s_cidr>] [-v]
```

`-p` pins the maps and links under that bpffs directory; a pinned link keeps
its program attached after `fw` exits, and the directory must not hold a
previous run's pins (`fw` refuses rather than leave them pointing at old
maps). Without `-g` the XDP program attaches in native (driver) mode or fails;
`-g` selects generic (SKB) mode for drivers without native XDP. Without
`-c` only layer 1 runs. `kill -HUP` reloads the rule file (added and
removed rules apply without reloading programs; a bad file keeps the old
policy), `kill -USR1` prints the counters and the number of drop-log
events lost to a full ring buffer. Rule file syntax is documented in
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

### Privilege audit and map tamper (M5)

```sh
sudo tests/privs.sh      # add -g if native XDP fails on veth
```

Needs `setpriv`, `capsh` and `bpftool` as well. It runs `fw` with one
capability set per case and checks the effective set and live enforcement,
then has a second process try to delete a rule from the pinned CIDR map:

| `fw` runs as                               | result                         |
|--------------------------------------------|--------------------------------|
| root, or `CAP_SYS_ADMIN` alone             | enforces both layers           |
| `CAP_BPF` + `CAP_NET_ADMIN` (root or nobody) | enforces both layers         |
| `CAP_BPF` or `CAP_NET_ADMIN` alone, or none | refused at load               |

| tampering process                          | result                         |
|--------------------------------------------|--------------------------------|
| nobody, with or without `CAP_BPF`          | blocked: `/sys/fs/bpf` is 1700 |
| root uid + `CAP_BPF`, by map id            | blocked: needs `CAP_SYS_ADMIN` |
| root uid + `CAP_BPF`, by pin path          | rule deleted; a reload restores it |

The XDP parser reads the L4 ports with `bpf_xdp_load_bytes`: `ip + ihl`
(a packet pointer plus a variable) is refused by the verifier without
`CAP_PERFMON`.

### Benchmark (M4)

```sh
sudo bench/run.sh            # ~15 min; -r runs, -d secs, -n "sizes", -h for all options
```

Needs `nft`, `bpftool`, `ethtool` and the `pktgen` module. `pktgen` floods
60-byte UDP from a blocked source over a veth pair; the receive path runs in a
threaded-NAPI kthread pinned to its own CPU, and its exact run time is the
receive cost. Modes: no filter, nftables (netdev ingress hook, interval set)
and `fw`, each at 1k, 10k and 100k CIDR rules. Output: `results.csv`,
`summary.md` and `env.txt` under `build/bench-<time>/`.

The run used in the report is kept in `results/m4-20261205/`. Per receive
core, `fw` drops 2.71–2.73 Mpps against nftables' 2.19–2.02 Mpps (1.24–1.35×,
widening with the rule count) at ~366 ns against 458–496 ns per packet. A veth
pair hands XDP an `sk_buff` anyway, so on a real NIC the gap is larger.

### Reproducibility on a fresh VM (M6)

> **TODO:** this harness has not been run end to end yet.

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

The tests also need `iproute2`, `iputils-ping`, `python3`, `nftables`,
`ethtool` and `libcap2-bin` (`capsh`), and the benchmark the `pktgen`
module (`linux-modules-extra-$(uname -r)` on kernels that do not ship it).

## Known issues (TODO)

Found by code review after the test suites passed: the suites check that each
rule works (conformance), not that it cannot be evaded. None is fixed yet;
each should get an evasion test in `tests/run.sh` that fails before its fix.

| # | Issue | Where | Severity |
|---|-------|-------|----------|
| 1 | Tiny-fragment bypass of `port` rules: a first fragment cut before the ports is passed (no CIDR check either); its later fragments only meet the CIDR check, and reassembly delivers the packet to the denied port | `lib/xdp/src/xdp.bpf.c`, `fw_xdp` | high |
| 2 | UDP egress bypass at layer 2: only `connect`/`bind` are hooked, so `sendto()` on an unconnected UDP socket reaches a guarded network; raw sockets bypass all socket hooks | `lib/cgroup/src/cgroup.bpf.c` | high |
| 3 | IPv6 and VLAN-tagged frames pass layer 1 unfiltered | `__xdp_parse` | high where the host has IPv6 |
| 4 | The rate limit is per source and per CPU: spoofed sources each get a full burst, N CPUs allow N× the rate | `__xdp_over_rate` | medium |
| 5 | Fails open: without `-p`, every program detaches when `fw` exits or crashes | `src/main.c` | medium |
| 6 | Map tamper: a root-uid process with only `CAP_BPF` can edit the pinned maps (M5) | deployment | medium |

## More on eBPF

A longer technical introduction — verifier internals, hook-by-hook
comparison, production (Cilium, Tetragon) vs. research (bpfbox,
BPFContain) systems, and a threat model for eBPF itself — is in the
Assignment #1 report (`report/report.pdf`) and notes in
[`refs/ebpf.md`](refs/ebpf.md). Sources and reading plan:
[`refs/README.md`](refs/README.md).
