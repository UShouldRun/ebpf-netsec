# eBPF presentation guide

- **Timing:** no time limit found in the course materials, so timings assume 15 minutes. Scale them if yours differs.
- **Speakers:** A, B and C are only a suggestion, based on the reading split in `refs/README.md`.
- **Sources:** `[memory]` means no source confirmed the point. Don't present those points as certain.

## Before you present: slide edits (5 min)

| Slide | Replace | With |
|---|---|---|
| 4 | `Observe only` | `Mainly observe` |
| 5 | `≈8.4% web throughput` | `≈8.4% web throughput (worst case)` |
| 5 | `Under 16%, on par w/ AppArmor` | `≈17% at most, comparable to AppArmor` |
| 5 | `None published` (twice) | `None comparable found` |
| 6 | `2.5% of Docker Hub images` | `≈2.5% of active Docker Hub repos, per their docs` |
| 6 | `22 CVEs in two years` | `22 bugs in two years` |
| 6 | `; the the verifier` | `: the verifier` |
| 6 | `as kfuncs multiply` | `as helpers multiply` |
| 7 | `(the gap no surveyed system publishes)` | `(a gap we found in the surveyed systems)` |
| 8 | `35 days from today; 5 working weeks; M6 leaves the final week free for the report and packaging` | `5 calendar weeks, ending the week of 30 Nov; week 5 covers artefacts, the report and packaging` |

## The whole talk in three sentences

1. **The hook is the security decision:** attach where the information you need comes into existence.
2. **The systems share the same parts:** what separates them is who writes the policy and defines identity, not capability.
3. **The substrate is itself attack surface:** the verifier is trusted rather than proven, and some attacks need no bug at all.

## Never say

| Don't say | Say instead |
|---|---|
| The verifier re-checks maps or runs at runtime | It checks code once, at load, and never checks later map data |
| TCB means proven correct | "Components we will have to *assume* work as expected" (Week 3, p. 5) |
| Trusting the verifier is unjustified | TCB "does not mean trust is unwarranted" (Week 3, p. 7); the concern is its size and growth |
| XDP can only drop | XDP can drop, pass, bounce out the same NIC (TX) or redirect |
| Counters live in the `sk_buff` | They live in a map; an `sk_buff` belongs to one packet, and XDP runs before it exists |
| Production systems use a hardened verifier | All four systems pass the same in-kernel verifier |
| Our prototype blocks attacks | It only detects: a user-space detector raises a flag |
| Same bytecode at any hook | Same machinery; programs are built for a specific hook type |
| LSM is the only hook with a verdict | XDP, tc and socket hooks also return verdicts |
| He et al. propose bpfbox-style LSM tools | They propose **CapBits** and argue it improves on LSM approaches |
| Jia et al. discuss `bpf_probe_write_user` or kfuncs | They use neither term; that helper example comes from He et al. |

## Slide by slide

### 1. Title (A, 15 s)

"We surveyed how eBPF can improve network security, and whether eBPF itself can be trusted."

### 2. The problem (A, 1 min)

**Say:** "Extending the kernel used to force a choice. A kernel module can do anything, but runs with full privilege and must match the exact kernel. Fixed subsystems are safer, but only implement the policies their authors anticipated. eBPF lets you add new logic, but it must be proven safe before it runs. It's a substrate rather than a product: defenses are built on top of it, and it can also be attacked."

**Why prove it first?** Kernel code has nothing beneath it to catch errors, and testing only covers the inputs someone thought of.

### 3. Execution and safety model (A, 2 min)

**Say:** "A program is compiled to bytecode and loaded through the `bpf()` syscall. The verifier checks it once, then it's JIT-compiled and attached to a hook, where it runs as an event handler. The program keeps nothing between runs, so durable state lives in maps. The verifier checks termination, memory safety and types. It does not check intent or authorization."

**The required distinction (brief, p. 33):**

- **Verifier:** is this program safe to run in the kernel?
- **Privileges:** who may load and attach it?
- A program can pass the verifier and still be malicious.

| Term | Meaning |
|---|---|
| Memory check | Every access must be provably in bounds, so `if (ptr + n > data_end)` is how the programmer gives the verifier its proof |
| Type check | For example, a map lookup result must be NULL-checked before use |
| `CAP_BPF` | Narrower than `CAP_SYS_ADMIN`; paired with `CAP_PERFMON` for tracing or `CAP_NET_ADMIN` for networking |
| `unprivileged_bpf_disabled` | Gates unprivileged use of the `bpf()` syscall `[memory]` |
| BPF token | A privileged manager delegates limited BPF rights to a container through a bpffs mount `[memory]` |

### 4. Hook points (B, 3 min)

**Draw or say the path:**

`driver: XDP → sk_buff allocated → tc ingress → Netfilter (Lab 3 hooks) → socket`

Each later step knows more about the packet and has already spent more on it.

**Say:** "An `sk_buff` is the kernel's metadata structure for one packet. The rule is to attach where the information you need comes into existence."

- **Use case A, DDoS:** "Junk can be identified from header bytes, and cost per packet decides the outcome. XDP drops before the `sk_buff` is allocated, while tc pays for it first."
- **Use case B, container control:** "'Which container did this?' doesn't exist at XDP. XDP is also ingress-only, so an outgoing `connect` never passes through it. The socket layer has the cgroup context, so that's where the decision goes."
- **BPF LSM:** it attaches to the kernel's permission checks and returns allow or deny.
- **kprobes and tracepoints:** they sit off the packet path and mainly observe.

### 5. Security systems (B and C, 2.5 min)

| System | What it does | Identity | Key fact |
|---|---|---|---|
| Cilium | Network policy | Workload labels | XDP, tc and socket hooks |
| Tetragon | Process and kernel behavior, can enforce | Process or container from events | kprobes and tracepoints; policy is YAML |
| bpfbox | Confines one process | Process | Under 2000 lines in the kernel; −8.39% vs AppArmor −8.93% in the worst-case logging mode (pp. 10–11) |
| BPFContain | Confines containers | Container ID | 38 LSM programs plus a few other hooks (p. 8); default-deny YAML |

**Say:** "All four combine hooks, programs, maps and a user-space control plane. Production systems take identity from the orchestration model. Research systems start from the threat model and write policy against kernel boundaries. Our finding is that this difference in policy authorship separates them, not capability."

This finding is your group's own synthesis, so present it that way.

### 6. eBPF as attack surface (C, 3 min)

**The key split is what fails and what fixes it:**

| Attack | What fails | Fix |
|---|---|---|
| Over-privileged container (He et al.) | Nothing: features work as designed | Privilege layer, not a verifier patch |
| Unsafe helper | Helpers are unverified "escape hatches" (Jia, pp. 1, 3) | Restrict or wrap helpers |
| Verifier or JIT bug (CVE-2022-23222) | The analysis is wrong, so unsafe code is accepted | Patch the kernel |
| Malicious loader | Provenance: a passed program can still be harmful | Least privilege, signing, audit |
| Policy bypass | TOCTOU: state changes between check and use. Fail-open: lost events go unseen | Careful hook choice, drop monitoring |

**Say:** "Tracing hooks are kernel-wide and aren't limited by UID or PID namespaces (He, pp. 2, 4–5). So a container with these capabilities can read other containers' memory with no kernel bug. Separately, Jia et al. found 22 verifier bugs in 2021–2022 by searching commit logs. They argue that static verification is hard to scale. So the uncomfortable finding is that the verifier is trusted, not proven, and some attacks wouldn't be stopped by a perfect verifier."

**Helpers (He, p. 6):**

- `bpf_probe_write_user`: writes any process's user memory.
- `bpf_probe_read_user`: reads any process's user memory.
- `bpf_override_return`: alters a kernel function's return code.
- `bpf_send_signal`: kills any process.
- `bpf_map_get_fd_by_id`: reaches other programs' maps. Deleting tail-call map entries can paralyze Tetragon or Datadog.

### 7. Prototype (A or B, 2 min)

**Pipeline:** `perf_event samples + tracepoints → ring buffer → user-space detector → flag`

**Say:** "Stack sampling tells us what a process is doing. Exec and syscall events tell us what it became. The kernel side only collects. The decision is made in user space and only raises a flag, so a false positive means a false alarm, not a killed process."

| Term | Plain meaning |
|---|---|
| Rate threshold | Events per second per binary above a limit |
| n-gram | A sequence of n consecutive events; rare or unseen sequences are suspicious |
| z-score | z = (x − μ) / σ: how many standard deviations a value is from the clean baseline |
| FPR | How often clean behavior is wrongly flagged |

**Course wording (Lab 4, pp. 1, 12, 14):** each rule is a detection hypothesis made of a signal, a time window, a threshold and expected false positives. Thresholds must be "justified by context, not copied blindly".

### 8. Roadmap (any, 45 s)

**Say:** "The milestones follow the brief's six items, each with a validation test: minimal program, telemetry, policy tests, benchmark, threat-model validation and reproducibility."

Don't read the table aloud. Assignment 2 is due 6 December.

### 9. Conclusion (any, 30 s)

Repeat the three sentences at the top, then add: "Assignment 2 tests detection with reduced privilege and reports the false-positive rate."

## Likely questions

### Hooks

- **Why not use XDP for everything?** It's cheap partly because it skips work. It has no built-in conntrack or NAT and no process identity. The Lab 3 ESTABLISHED/RELATED rules depend on that kind of state.
- **Does XDP stop every DDoS?** No. A packet must physically arrive first (Lab 3, p. 16), so XDP can't help if the upstream link is already saturated. It protects the host's CPU, not the link (our reasoning).
- **Is XDP always before the `sk_buff`?** In native driver mode, yes. Generic mode runs later, after the `sk_buff` exists `[memory]`.
- **How does this relate to nftables?** Netfilter runs inside the stack with state available, while XDP runs earlier with only the raw frame. Use whichever fits the question being asked.
- **Observability or enforcement?** Observing is safer to deploy. Enforcing sits in the path, so false positives and bugs affect availability (brief, p. 33).

### Verifier

- **Why not use runtime checks?** That's Jia et al.'s proposal: safe Rust plus runtime mechanisms. It's a position paper with no evaluated system (p. 6).
- **What happens if a bounds check is too short?** The verifier rejects the program at load. It never runs.
- **How does a map update avoid re-verification?** Verification doesn't depend on map contents. The program must handle whatever values it reads, so policy can change without a reload.
- **What is PREVAIL?** A user-space alternative to the in-kernel verifier (Jia, pp. 1, 4). We didn't read this paper, so don't claim details. The report's "machine-checked" wording is unverified.
- **What is CO-RE?** The kernel ships BTF type descriptions and the compiler leaves field accesses as relocations. libbpf patches in the correct offsets at load, before verification.

### Systems

- **What do Cilium and Tetragon observe, and when do they enforce?** Cilium works on traffic and identity from labels, so it can decide before a packet reaches the application. Tetragon works on kernel functions and process identity, and can act during the call.
- **How does Tetragon enforce with kprobes?** Using `bpf_send_signal` and `bpf_override_return` (He, Table 9, p. 11). Its limits and LSM support are `[memory]`.
- **Does Cilium do HTTP filtering in eBPF?** It hands L7 to a proxy `[memory]`, so don't claim it's purely eBPF.
- **Is BPFContain integrated with Docker?** The abstract implies so, but the body uses its own shim and daemon and lists integration as future work (pp. 1, 8, 12).
- **How fair is the overhead comparison?** BPFContain was compared with an allow-all AppArmor profile, not a restrictive policy (pp. 10–11). bpfbox's 8.4% is its worst-case mode.

### Threat model

- **Would CapBits fix the He et al. attacks?** That's their proposal: two bitmaps in `task_struct` control what a process may use and what may act on it (p. 12). They report under 5% overhead on Cilium, against over 31% CPU for LSM approaches (pp. 12–13).
- **How solid is the 2.5%?** It's 2.56% of 343,068 active repositories, based on their documentation, not on running containers (p. 11).
- **Why isn't a verifier fix enough?** In the He et al. attack the verifier did its job correctly, so the problem lies elsewhere.

### Prototype: the hardest questions

- **Doesn't your detector hold the privileges you warn about?** Yes, partly. `CAP_BPF` + `CAP_PERFMON` is enough for reads and denial of service, but it blocks `bpf_probe_write_user` and `bpf_map_get_fd_by_id` (He, pp. 4–5). It reduces the risk without removing it.
- **How do you detect `bpf_probe_read_user`, when a helper call isn't a syscall?** The report glosses over this. Honest answer: "We'd watch the `bpf()` syscall that loads the program, not each helper call. Exactly how to do this is still a design question for Assignment 2." (our reasoning)
- **Isn't 100% detection unrealistic?** It only covers replays of known attacks, not unknown ones, which is why FPR is also reported.
- **Why a host profiler in a network security course?** A network monitor can't see encrypted content, and detection increasingly combines network and endpoint evidence (Lab 4, p. 14). Applying that to eBPF is our argument, not the lab's.
- **You mention an nftables baseline?** The report does (§3.2), but it doesn't fit a detector. Say any such comparison would need its own scope, and don't promise it.
- **What's the CPU target?** The slide says under 5% and the report says under 5–10%. Quote "under 5%" as the goal.

## Known report errors (don't repeat them)

- bpfbox "2000 kLOC" should be 2000 lines.
- The capability split appears as both 5.8 and 5.6, and He et al. say ≥5.6. Don't give a version unless asked; 5.8 is from memory `[memory]`.
- The report's claim that `unprivileged_bpf_disabled` governs classic BPF looks wrong `[memory]`.
- The privilege section has dangling citations [1]–[4].
- bpfbox's system call boundary is claimed in the abstract, but the paper lists it as future work (pp. 9, 11, inference).

## If you don't know an answer

"We didn't verify that in our sources, so I don't want to guess. What we can say is..." Then go back to the closest finding above.

