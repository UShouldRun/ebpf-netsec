# eBPF presentation guide: Assignment #2

- **Deck:** `report/slides2.pdf` (source `report/slides2.typ`), 17 slides.
- **Timing:** no time limit found in the course materials, so timings assume 15 minutes. Scale them if yours differs.
- **Speakers:** A, B and C are only a suggestion: A opens and closes, B covers design and the cost results, C covers privilege and attacks.
- **Sources:** every number comes from `report/report2.typ` and `results/`. `(our reasoning)` marks an explanation the report does not make; present it as yours.

## What RQ1 and RQ2 mean

RQ stands for "research question". The slides keep the report's labels, RQ1 and RQ2, and say in plain words next to them what each asks (**RQ1, cost** and **RQ2, privilege**). Say the plain question aloud the first time, because the label alone means nothing to the audience.

| Label | Question in plain words | Short answer |
|---|---|---|
| RQ1 | Is blocking packets at XDP, in the driver, cheaper than nftables with the same rules, and does it stay cheap as rules grow? Can container rules, which no packet field expresses, be enforced at the cgroup socket hooks? | Yes: 20–44% less CPU per packet, flat from 1k to 100k rules, 49% less CPU on a real NIC. Yes, on real podman containers. |
| RQ2 | Can it run with only the permissions it needs, and what can an attacker with some of those permissions do to it? | It runs with `CAP_BPF` + `CAP_NET_ADMIN`, even without root. But an attacker with less than that could rewrite the rules until we stopped pinning the maps. |

## The whole talk in three sentences

1. **RQ1:** dropping at XDP costs a fifth to two fifths less CPU than nftables, and the cost does not grow with the number of rules.
2. **RQ2:** the firewall runs with two capabilities and no root, but needing few permissions did not protect its rules; we had to change how it stores them.
3. **Attacks:** all eight attacks on our own firewall used a path the rules did not cover yet, and each is now a test.

## Never say

| Don't say | Say instead |
|---|---|
| XDP is 49% faster | 49% *less CPU* at one flood rate (700 kpps) that neither filter found hard. It is not a top-speed comparison. |
| 20–44% on a real network card | 20–44% is per packet on veth (the virtual cable). On the NIC we only compared CPU at one rate. |
| All eight attacks are blocked now | All are stopped or undone. Attack 4 (deleting rules, detaching programs) still works and is repaired within seconds. |
| The self-check prevents tampering | It *repairs* within a second for attachments, within 25 s for a 100k-rule map. Detection bounds the exposure. |
| The maps are pinned | Only the links are pinned. The maps are reachable only by id, which needs `CAP_SYS_ADMIN`. |
| Least privilege protects the policy | It didn't: a root-uid process with only `CAP_BPF` rewrote it through pinned maps (v1.0.7). |
| The firewall blocks raw sockets | Raw sockets skip every socket hook. Deployment closes that gap: containers without `CAP_NET_RAW`. |
| We gave it `CAP_PERFMON` | We avoided `CAP_PERFMON` by rewriting the parser, because it would also let programs leak kernel pointers. |
| It's a verifier bug | It's Spectre v1 hardening, working as designed. |
| The drop log records every drop | It samples 1 in 1024 drops; lost events are counted. |
| It always fails closed | Only when it can pin to `/sys/fs/bpf`. Otherwise it warns and fails open. `SIGTERM` removes it on purpose. |
| XDP's cost never depends on the rules | Flat from 1k to 100k *single-address (/32)* rules. Mixed prefix lengths weren't measured. |
| nftables is slow | nftables is also 3–4× cheaper than no filter. The gap to XDP is about 100 ns per packet on the host. |
| We tested multi-core receive | One flow, received on one core. |

## Slide by slide

### 1. Title (A, 15 s)

"Last time we surveyed eBPF for network security. This time we built a firewall with it and measured it."

### 2. What we built, and the two questions (A, 1 min)

**Say:** "Our prototype is a firewall written in eBPF with two layers. The first drops attack packets as soon as the network card hands them to the kernel. The second limits which containers may open connections. It answers two questions from our first report. RQ1, research question 1, is about cost: is blocking that early cheaper than nftables, the standard Linux firewall, with the same rules? RQ2 is about privilege: can it run without full root, and what can an attacker with some of those permissions do to it?"

Say "RQ means research question" once here; after that, "RQ1" and "RQ2" are enough.

### 3. Terms (A, 30 s)

Don't read the table. **Say:** "These are the terms we'll use. The ones that matter most: XDP is the earliest hook, in the driver. A map is a table in the kernel where our rules live. A capability is one slice of root's power."

### 4. How the firewall is put together (A, 1 min)

Point at the diagram from bottom left: packets come from the traffic VM into the NIC driver and meet the XDP program. Then point at the top right: container calls go down into the cgroup hooks.

**Say:** "Both layers read the same maps, which the controller fills from a rule file. The controller can change the rules without reloading any program. The dashed box at the bottom right is the pinned links. They keep the firewall attached if the controller crashes. The maps are *not* pinned, and slide 13 explains why."

### 5. Layer 1 (A, 1 min)

**Say:** "Four rule types. `cidr` blocks an address range, `port` closes a port, `rate` limits each sender, and `rate-global` limits all senders together, which stops floods from fake addresses. The parser reads IPv4, IPv6 and VLAN-tagged packets. A packet built to hide its port, for example behind seven IPv6 option headers, is dropped as evasive: normal traffic never does that."

| Term | Plain meaning |
|---|---|
| LPM trie | The map type for address ranges: finds the longest matching prefix |
| Per /64 | IPv6 senders are rate-limited per /64, because one host controls a whole /64 |
| Evasive | Dropped because the firewall can't find the port within its bounded parse |

### 6. Layer 2 and the controller (B, 1 min)

**Say:** "Layer 2 never sees packets. It sees the system call, `connect`, `sendto` or `bind`, together with the container that made it. A `connect` rule makes a network guarded: only the named container may reach it, and every other container gets `EPERM`. The controller keeps that policy in force. It writes the rules before attaching, so there is no unprotected moment. A reload is all-or-nothing, the firewall survives a crash, and every second it checks that nothing changed and repairs what did."

**Why the ancestor walk?** podman runs each `podman exec` in a sub-cgroup of the container's scope, so the rule must also match the scope's children. Without it the allowed container was denied too.

### 7. In the code (B, 45 s)

**Left:** "This is the real rule file from our test suite: one rule per line, and `kill -HUP` reloads it."

**Right:** "This is the rate limiter. Each sender has one timestamp, `tat`, the earliest time its next packet is allowed. Every CPU updates it with one atomic compare-and-swap, so no lock is needed. A flood spread over four CPUs used to get four times the limit. Now it gets one." (That was attack 7.)

The algorithm is GCRA (generic cell rate algorithm), from ATM traffic shaping. Name it only if asked.

### 8. How we measured (B, 1 min)

**Say:** "We flood the machine from a blocked address and measure how much CPU time the receiving core spends on each packet it drops. We use the same rules three ways: no filter, nftables, and our firewall. We gave nftables its best case, its earliest hook (`netdev` ingress) and its set type for address ranges. We tested with one thousand to one hundred thousand rules, and repeated every run five times."

**The yellow box matters:** on the virtual cable, the kernel has already built its packet structure before XDP runs, so XDP pays for it too. On a real card it doesn't, which is why the NIC gap is wider.

| Term | Plain meaning |
|---|---|
| veth | A virtual Ethernet cable between two network namespaces on one machine |
| `sk_buff` | The kernel's structure for one packet. XDP on a real NIC runs before it is allocated. |
| `pktgen` | The kernel's own packet generator, used for the flood |

### 9. Correctness (B, 30 s)

**Say:** "Before measuring cost, we checked that it enforces the rules. All 48 tests pass, both what must pass and what must be blocked. On two real podman containers all 13 checks pass: only the fetcher reaches the registry."

### 10. RQ1 answer (B, 1.5 min)

Point at the two veth charts first: the amber nftables bars grow with the rules, the blue XDP bars don't. Then the network-card chart on the right, then the bullets.

**Say:** "On the laptop, XDP needs 20 to 24 percent less CPU per dropped packet than nftables. In the VM it needs 27 to 44 percent less. On the VM's network card, at the same flood, it used half the CPU. More importantly, XDP's cost is flat: one hundred thousand rules cost the same as one thousand, while nftables gets slower as rules grow. Neither filter slowed normal traffic or dropped legitimate pings."

**Why is XDP flat?** The trie lookup walks the address bits, so its cost depends on the address length, not on the number of rules (our reasoning). We only measured /32 rules.

**Why is the VM gap wider than the laptop's?** nftables' cost grew 30% with the rules on Linux 7.2 (VM) but only 3% on Linux 6.8 (laptop). We didn't isolate why.

### 11. What the protection costs (B, 1 min)

Point at the 100k row of the chart: the long amber bar is checking everything every second, the short blue one is the current check.

**Say:** "The self-check isn't free. Checking every rule every second took 18 percent of a core at one hundred thousand rules, more than XDP saved. We now check at most 4096 entries a second and continue there the next second. That's under 1 percent of a core, and a changed rule is found within 25 seconds instead of one. Attachments are still checked every second. Fixing the eight attacks made XDP about 9 percent slower, and it's still 20 to 24 percent cheaper than nftables."

If asked why the slower map check is acceptable: changing the maps now needs `CAP_SYS_ADMIN`, so an attacker who can do it already holds more than the firewall does.

### 12. RQ2: two capabilities (C, 1 min)

**Say:** "RQ2. The firewall runs with exactly two capabilities, `CAP_BPF` and `CAP_NET_ADMIN`, even as the unprivileged user `nobody`. Either one alone is refused. The warning is in the yellow box: `CAP_SYS_ADMIN` alone is also enough, because it includes them. So a container given `CAP_SYS_ADMIN` for any unrelated reason could load this firewall, or one that undoes it."

### 13. RQ2: few permissions do not protect the rules (C, 1 min)

**This is the key slide for RQ2.**

**Say:** "Running with few permissions is not the same as being safe. An earlier version saved the rule tables as files under `/sys/fs/bpf`. A process running as the root user, holding only `CAP_BPF`, owned those files, opened them and deleted our rules. That's less than the firewall itself holds. It's the map-tamper attack from He et al., which we covered last time, applied to our own firewall. The fix: save only the attachments, so the firewall survives a crash, and never the tables. Without a file, the tables can only be opened by id, which needs `CAP_SYS_ADMIN`."

**What's left open:** that same process can still detach the XDP program through its pinned link. The self-check re-attaches it within a second, but can't stop it happening.

### 14. Attacking our own firewall (C, 1.5 min)

Don't read every row. Pick three:

- **2:** "UDP can send without `connect()`, so the `connect` hook never saw it. We added the `sendmsg` hooks."
- **5:** "The first version attached the programs, then loaded the rules. During a 100k-rule load, 59 of 300 probes got through. Now the rules are written first, and none get through."
- **8:** "Killing the process removed the firewall. Now the links are pinned and it keeps enforcing."

**Say:** "None of these was exotic: another address family, another frame format, another system call, more CPUs, the order of two lines in `main()`. Each was fixed by applying the same rule to the path it missed, and each attack is now a test that shows it before and after." Before = the build each attack was found on (v0.6.0 for 1–5, v1.0.7 for 6–8).

**Attack 4 is repaired, not prevented. Say so:** "Deleting rules or detaching programs still works for an attacker with enough privilege. The firewall notices and undoes it, within a second for programs and within about 2.5 seconds in our test for rules. That's why the title says *stopped or undone*." This matches slide 13, where a root-uid process with `CAP_BPF` can still detach the XDP program. Attack 3 is limited, not stopped entirely: 1899 of 2000 spoofed packets were dropped, and the rest are what the global rate allows.

### 15. The kernel's checker forced a rewrite (C, 1 min)

**Say:** "This error is from the verifier. Our parser computed where the port sits by adding a variable to a packet pointer. As root that loads. With only our two capabilities it's refused, because that kind of arithmetic is a Spectre risk. Only `CAP_PERFMON` lifts the check, and `CAP_PERFMON` also lets a program leak kernel addresses. So we didn't grant it: we read the packet with a kernel helper that checks bounds itself. The problem came back twice, and an older kernel refused a loop the newer one accepted. The lesson is that needing few permissions isn't permanent, so the permission test runs on every build, on the oldest kernel we support."

Requires Linux ≥ 5.18 for `bpf_xdp_load_bytes`.

### 16. Deploy and limits (C, 45 s)

**Say:** "To deploy it, run it as its own non-root user with the two capabilities, and give containers no `CAP_BPF`, no `CAP_SYS_ADMIN` and no raw sockets. Our limits: top speed was measured only on the virtual cable, with one flow on one core. A detached program is repaired, not prevented. A restarted container gets a new cgroup, so its rules need a reload. Finally, a fresh Ubuntu VM following only our README builds it and passes all the tests."

### 17. Conclusion (A, 45 s)

Read the four bullets, then: "Questions?"

## Likely questions

### RQ1, cost

- **Why not tc?** tc runs after the kernel has allocated the `sk_buff`, so every dropped packet has already paid for it. XDP runs before that on a real NIC.
- **Is the nftables comparison fair?** It's nftables' best case: the `netdev` ingress hook, before the IP stack, with an interval set for address ranges. On the NIC run it used a prerouting chain at priority -300.
- **Why not measure top speed on the NIC?** At 700 kpps XDP used about half a vCPU and nftables about one. A generator that could saturate them was beyond our host.
- **What about latency?** Ping round trips were 4.8–5.6 µs on the host with any mode, within run-to-run noise.
- **Memory?** 52 bytes per rule on Linux 6.8 (36 on 7.2), 5.2 MB at 100k rules.
- **Loading rules?** 100k rules load in 0.55 s, against 0.74 s for nftables. Adding one rule reloads the whole file (0.66 s at 100k), while nftables adds the single element (0.51 s). Incremental updates are future work.
- **Does the global rate limit hurt real clients?** Yes, during a spoofed flood legitimate clients share the global budget. It protects the host, not the clients.

### RQ2, privilege

- **Why not use a BPF LSM program to stop the detach?** It would need the `bpf` LSM enabled at boot (it isn't on stock Ubuntu 24.04) and `CAP_PERFMON` or more to load, so we'd lose the least-privilege result. It's listed as future work.
- **Why not attach XDP through netlink, without a link?** For XDP that works: no file to open, and detaching needs `CAP_NET_ADMIN`. For cgroup programs, a restarted controller couldn't remove the dead run's programs. Fail-closed and tamper-proof pull against each other there.
- **Can full root defeat it?** Yes. Full root is out of scope for any firewall on the same host.
- **What does `/sys/fs/bpf` mode 1700 do?** Only its owner (root) can open entries, so `nobody` with `CAP_BPF` is refused. A root-uid process isn't.
- **What about BPF tokens?** The emerging way to delegate exactly the rights a program needs to a container. We didn't use them.

### Design

- **Is layer 1 stateful?** No: it filters on source, port and rate. There's no connection tracking (from the rule list).
- **Fragments?** Non-first fragments carry no ports, so only the CIDR rule applies to them. A first fragment too short to hold the ports is dropped as evasive.
- **Why 4096 entries per check?** It caps one check at about 7 ms and under 1% of a core. A 100k-rule policy is fully checked every 25 s.
- **How do you know which container made the call?** The cgroup id of the calling process, plus its ancestors (`bpf_get_current_ancestor_cgroup_id`).
- **Why did it work on Linux 7.2 but fail on 6.8?** Without `CAP_PERFMON`, 6.8's verifier also explores the speculative path of each loop exit and gave up after 8193 jumps. 7.2 places a speculation barrier instead. We unrolled the loop.

## Known differences between deck and report

- **Slide 4's diagram** (`report/figures/architecture2.svg`) shows the final build: maps not pinned, pinned links, `sendmsg` hooks, and shared rate buckets. The report's figure (`architecture.svg`) is still the Assignment #1 design, with "BPF maps (pinned)". If asked, say the report figure shows the original proposal and the slide shows the final build.
- The slides round some numbers: 547 ms → 0.55 s, 660 ms → 0.66 s, 506 ms → 0.51 s.

## If you don't know an answer

"We didn't measure that, so I don't want to guess. What we did measure is..." Then go back to the nearest number on slide 10, 11 or 13.
