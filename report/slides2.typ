// Slides deck for the Assignment #2 report, same layout and palette as slides.typ
#set page(width: 30cm, height: 16.875cm, margin: 2cm, footer: context [Network Security 2026/27 · #counter(page).display("1")])
#set text(font: "Libertinus Serif", size: 16pt)
#set par(justify: false, leading: 0.7em)
#show raw: set text(font: "DejaVu Sans Mono", size: 11pt)

#let primary   = rgb("#1a3a5c")
#let secondary = rgb("#2e6da4")
#let accent    = rgb("#e8f0f8")
#let muted      = rgb("#667085")

#let slide(title, body) = [
  #v(0.6em)
  #text(fill: primary, size: 26pt, weight: "bold")[#title]
  #v(0.2em)
  #line(length: 100%, stroke: 1.2pt + secondary)
  #v(0.8em)
  #body
]

// compact header for full-height figure slides
#let figslide(title, body) = [
  #text(fill: primary, size: 22pt, weight: "bold")[#title]
  #v(-0.4em)
  #line(length: 100%, stroke: 1.2pt + secondary)
  #v(-0.2em)
  #body
]

#let bullet(body) = grid(columns: (auto, 1fr), column-gutter: 0.6em, text(fill: secondary)[•], body)
#let gap = v(0.55em)

#let callout(body) = block(width: 100%, fill: accent, stroke: (left: 3pt + secondary), inset: 10pt, radius: 2pt)[#body]
#let warn(body) = block(width: 100%, fill: rgb("#fff3cd"), stroke: (left: 3pt + rgb("#d4a017")), inset: 10pt, radius: 2pt)[#body]
#let alarm(body) = block(width: 100%, fill: rgb("#fdecea"), stroke: (left: 3pt + rgb("#c62828")), inset: 10pt, radius: 2pt)[#body]
#let code(body) = block(width: 100%, fill: rgb("#f3f4f6"), stroke: (left: 3pt + muted), inset: 9pt, radius: 2pt, body)

// same table style as deck 1; size 12pt header
#let th(t) = text(fill: white, weight: "bold", size: 12pt)[#t]
#let tbl(..args) = table(
  align: center + horizon,
  stroke: 0.5pt + rgb("#d1d5db"),
  fill: (_, row) => if row == 0 { secondary } else if calc.odd(row) { white } else { rgb("#f3f4f6") },
  inset: (x: 8pt, y: 6pt),
  ..args,
)
#let open = text(fill: rgb("#c62828"), weight: "bold")[OPEN]
#let blocked = text(fill: rgb("#2e7d32"), weight: "bold")[BLOCKED]

#let small(body) = text(fill: muted, size: 13pt)[#body]

// bar charts, one scale per chart: amber = nftables or the old way, blue = fw
#let amber = rgb("#c27a1a")
#let swatch(c, t) = box[#box(width: 0.4cm, height: 0.4cm, fill: c, radius: 1.5pt, baseline: 0.05cm) #h(3pt) #text(size: 13pt, t)]
#let bars(rows, max, label-width: 1.7cm) = {
  set text(size: 13pt)
  grid(columns: (label-width, 1fr), row-gutter: 0.45em, column-gutter: 0.3em, align: (right + horizon, left + horizon),
    ..rows.map(((lab, series)) => (
      text(fill: muted, lab),
      stack(spacing: 2pt, ..series.map(((v, c, shown)) => box(height: 0.42cm, {
        box(width: 75% * (v / max), height: 0.42cm, fill: c, radius: (right: 2pt))
        h(4pt)
        box(height: 0.42cm, align(horizon, shown))
      }))),
    )).flatten(),
  )
}
#let charttitle(t, unit) = [#text(weight: "bold", fill: primary, size: 14pt)[#t] \ #small[#unit] #v(0.2em)]

// ══ 1. Title ══
#v(2.5em)
#align(center)[
  #text(fill: primary, size: 40pt, weight: "bold")[Increasing Network Security with eBPF]
  #v(0.4em)
  #text(fill: muted, size: 20pt)[Assignment \#2: a two-layer eBPF firewall, built and measured]
  #v(1.5em)
  #line(length: 40%, stroke: 1.5pt + secondary)
  #v(0.8em)
  #text(size: 14pt)[
    António Lanção (up202205416) \
    David Sá (up202303580) \
    Henrique Teixeira (up202306640)
  ]
  #v(0.8em)
  #text(fill: muted, size: 13pt)[Network Security 2026/27 · Faculty of Sciences, University of Porto]
]

#pagebreak()

// ══ 2. Goal ══
#slide[What we built, and the two questions it answers][
  #callout[
    #text(weight: "bold", fill: primary)[The prototype:] a Linux firewall written in eBPF. It drops attack packets as soon as the network card hands them over, and it limits which containers may open connections.
  ]
  #v(0.7em)
  #grid(columns: (1fr, 1fr), gutter: 1.5em,
    [
      #text(weight: "bold", fill: secondary)[RQ1, cost: is the early hook cheaper?]
      #gap
      #bullet[Does blocking at XDP (in the driver) use less CPU than nftables, the standard Linux firewall, with the *same* rules?]
      #gap
      #bullet[Does it stay cheap as rules grow from 1,000 to 100,000?]
    ],
    [
      #text(weight: "bold", fill: secondary)[RQ2, privilege: is it safe to run?]
      #gap
      #bullet[Can it run with only the permissions it needs, not as full root?]
      #gap
      #bullet[Can an attacker with *some* of those permissions switch it off or rewrite its rules?]
    ]
  )
  #v(0.5em)
  #small[RQ = research question. Both were raised in our Assignment \#1 survey.]
]

#pagebreak()

// ══ 3. Terms ══
#slide[Terms used in this talk][
  #text(size: 14pt)[#tbl(
    columns: (auto, 1fr),
    align: (left + horizon, left + horizon),
    inset: (x: 8pt, y: 5pt),
    table.header(th[Term], th[Meaning]),
    [*XDP*], [eBPF hook in the network driver: sees each received packet before the kernel spends anything on it],
    [*nftables*], [Linux's standard firewall, our baseline, tested at its earliest hook],
    [*cgroup*], [a kernel group of processes; every container is one, so it tells us _who_ made a call],
    [*map*], [a table in the kernel shared by eBPF programs and user space; our rules live here],
    [*verifier*], [the kernel checker that proves an eBPF program safe before it may load],
    [*capability*], [one slice of root's power: `CAP_BPF` (use eBPF), `CAP_NET_ADMIN` (network), `CAP_SYS_ADMIN` (most of root)],
    [*link, pin*], [a link attaches a program to a hook; pinning it to a file keeps it alive after our process exits],
    [*veth, NIC*], [veth: virtual cable between two network namespaces; NIC: a network card (here a VM's)],
    [*ns/packet, kpps*], [CPU time spent per packet (lower is better); thousands of packets per second],
  )]
]

#pagebreak()

// ══ 4. Architecture ══
#figslide[How the firewall is put together][
  #grid(columns: (1.6fr, 1fr), gutter: 1.2em, align: horizon,
    image("figures/architecture2.svg", height: 10.6cm),
    [
      #bullet[*Layer 1 (XDP):* filters incoming packets in the driver]
      #gap
      #bullet[*Layer 2 (cgroup):* checks each container's `connect`, `send` and `bind` calls]
      #gap
      #bullet[*Controller:* a user-space program that writes the rules into maps, and can change them without restarting anything]
      #gap
      #bullet[One binary, `fw`; ≈3,200 lines of C; IPv4 and IPv6]
    ],
  )
]

#pagebreak()

// ══ 5. Layer 1 ══
#slide[Layer 1 drops bad packets in the driver][
  #tbl(
    columns: (auto, 1fr, auto),
    table.header(th[Rule], th[What it blocks], th[Example]),
    [`cidr`], [packets from a blocked address range], [`cidr 10.200.0.0/16`],
    [`port`], [packets to a closed port], [`port tcp 9001`],
    [`rate`], [any one sender above N packets / s], [`rate 20 20`],
    [`rate-global`], [all senders together above N / s (spoofed floods)], [`rate-global 100 100`],
  )
  #v(0.6em)
  #bullet[Reads plain, VLAN-tagged and IPv6 packets, including IPv6 option headers]
  #bullet[A packet built to hide its port (too many tags or headers) is dropped as *evasive*]
  #bullet[Every rule counts its drops; a sample of drops is logged]
]

#pagebreak()

// ══ 6. Layer 2 + controller ══
#slide[Layer 2 controls containers; the controller guards the rules][
  #grid(columns: (1fr, 1fr), gutter: 1.5em,
    [
      #text(weight: "bold", fill: secondary)[Layer 2: per-container rules]
      #gap
      #bullet[`connect <container> <network>`: only that container may reach the network]
      #gap
      #bullet[`bind tcp 9100`: no container may open that port on the host]
      #gap
      #bullet[Catches TCP connect, UDP send and IPv6 tricks]
      #gap
      #bullet[A refused call fails with `EPERM`, no packet is ever sent]
    ],
    [
      #text(weight: "bold", fill: secondary)[Controller: keeps the policy in force]
      #gap
      #bullet[Writes rules *before* attaching, so there is no unprotected moment]
      #gap
      #bullet[Reload is all-or-nothing: a bad rule file changes nothing]
      #gap
      #bullet[If it crashes, the firewall *stays up* (fails closed)]
      #gap
      #bullet[Every second it checks rules and hooks, and repairs any change]
    ]
  )
]

#pagebreak()

// ══ 7. Code ══
#slide[In the code][
  #grid(columns: (1fr, 1.25fr), gutter: 1.2em,
    [
      #text(weight: "bold", fill: secondary)[A rule file (from `tests/run.sh`)]
      #code[```
# layer 1: packets
cidr    $BAD/32
cidr    $BAD6/128
port    tcp 9001
# layer 2: containers
connect $CG/allowed 127.0.0.1/32 tcp 9200
bind    tcp 9100
connect $CG/allowed ::1/128 tcp 9200
connect $CG/allowed 127.0.0.1/32 udp 9300
```]
      #small[One rule per line; `kill -HUP` reloads it.]
    ],
    [
      #text(weight: "bold", fill: secondary)[Rate limit shared by all CPUs (`xdp.bpf.c`)]
      #code[```c
for (i32 i = 0; i < FW_RATE_CAS_TRIES; i++) {
  const u64 tat  = *(volatile u64*)&state->tat;
  const u64 base = tat > now ? tat : now;
  if (base - now > limit)
    return true;               /* over the rate */
  if (__sync_val_compare_and_swap(&state->tat,
        tat, base + interval) == tat)
    return false;
}
return true;   /* too contended: a flood */
```]
      #small[`tat` = when the sender's next packet is allowed. Each CPU updates it atomically, so a flood split across CPUs gets no extra quota.]
    ],
  )
]

#pagebreak()

// ══ 8. Method ══
#slide[How we measured][
  #grid(columns: (1fr, 1fr), gutter: 1.5em,
    [
      #text(weight: "bold", fill: secondary)[The experiment]
      #bullet[Flood the machine from a blocked address]
      #bullet[Measure the CPU time the receiving core spends on each dropped packet]
      #bullet[Same rules three ways: no filter, nftables, our XDP firewall]
      #bullet[1k, 10k and 100k rules; every run repeated 5 times]
    ],
    [
      #text(weight: "bold", fill: secondary)[Three setups]
      #bullet[Laptop host, virtual cable (veth)]
      #bullet[KVM virtual machine, virtual cable]
      #bullet[The same VM's network card, flooded from outside at ≈700k packets / s]
      #bullet[All traffic stayed on our own machines]
    ]
  )
  #v(0.6em)
  #warn[
    #text(weight: "bold")[The virtual cable understates XDP's advantage:] there the kernel has already built its packet structure before XDP runs. On a real network card it has not, so the gap is larger.
  ]
]

#pagebreak()

// ══ 9. Correctness ══
#slide[It does what the rules say: every test passes][
  #tbl(
    columns: (auto, auto, 1fr),
    table.header(th[What we tested], th[Tests], th[Examples]),
    [Layer 1, IPv4], [5], [blocked range and closed port dropped; other traffic passes],
    [Layer 1, IPv6], [6], [same over IPv6; port found behind 3 option headers],
    [Layer 2], [16], [allowed container connects; others get `EPERM`],
    [Counters, log], [10], [every rule counts its hits; refusals are logged],
    [Reload], [11], [removed rules stop, kept rules keep working, bad file rejected],
  )
  #v(0.6em)
  #grid(columns: (1fr, 1fr), gutter: 1.5em,
    [#callout[#text(weight: "bold", fill: primary)[48 of 48 pass] on the laptop, the KVM VM and VirtualBox.]],
    [#callout[#text(weight: "bold", fill: primary)[13 of 13 pass on real containers:] only the "fetcher" container reaches the registry.]],
  )
]

#pagebreak()

// ══ 10. RQ1 ══
#slide[RQ1 answer: yes, XDP is cheaper, and stays cheap][
  #grid(columns: (1fr, 1fr, 1fr), gutter: 1.1em,
    [
      #charttitle[Laptop, veth][ns per dropped packet (lower is better)]
      #bars((
        ([1k rules], ((506, amber, [506]), (399, secondary, [399]))),
        ([10k], ((498, amber, [498]), (398, secondary, [398]))),
        ([100k], ((522, amber, [522]), (399, secondary, [399]))),
      ), 760)
    ],
    [
      #charttitle[VM, veth][ns per dropped packet (lower is better)]
      #bars((
        ([1k rules], ((569, amber, [569]), (416, secondary, [416]))),
        ([10k], ((722, amber, [722]), (438, secondary, [438]))),
        ([100k], ((741, amber, [741]), (416, secondary, [416]))),
      ), 760)
    ],
    [
      #charttitle[VM, network card][CPU used at 700 kpps (% of 6 vCPUs)]
      #bars((
        ([no filter], ((27.5, muted.lighten(40%), [27.5%]),)),
        ([nftables], ((16.3, amber, [16.3%]),)),
        ([our XDP], ((8.3, secondary, [8.3%]),)),
      ), 30, label-width: 2cm)
    ],
  )
  #v(0.2em)
  #swatch(amber)[nftables] #h(1em) #swatch(secondary)[our XDP] #h(1em) #small[No filter on veth: 1587 ns (laptop), 1676 ns (VM)]
  #v(0.5em)
  #bullet[XDP saves 20–24% per packet on the laptop, 27–44% in the VM, and 49% of the CPU on the network card]
  #bullet[XDP's cost is *flat*: 100k rules cost the same as 1k. nftables gets slower as rules grow.]
  #bullet[Neither filter slows normal traffic or drops legitimate packets during a flood]
]

#pagebreak()

// ══ 11. Costs ══
#slide[What the protection itself costs][
  #grid(columns: (1fr, 1fr), gutter: 1.5em,
    [
      #charttitle[The once-a-second self-check][% of one CPU core, no traffic]
      #bars((
        ([1k rules], ((0.26, amber, [0.26%]), (0.26, secondary, [0.26%]))),
        ([10k], ((1.8, amber, [1.8%]), (0.66, secondary, [0.66%]))),
        ([100k], ((18.0, amber, [18.0%]), (0.84, secondary, [0.84%]))),
      ), 18)
      #v(0.2em)
      #swatch(amber)[check everything] #h(0.8em) #swatch(secondary)[check 4096 / s]
      #v(0.3em)
      #small[Checking all 100k rules every second cost more than XDP saved, so we spread the check: a changed rule is now found within 25 s at 100k.]
    ],
    [
      #text(weight: "bold", fill: secondary)[Other costs]
      #gap
      #bullet[Load 100k rules: 0.55 s (nftables: 0.74 s)]
      #gap
      #bullet[Add one rule: reloads the whole file, 0.66 s at 100k (nftables adds it alone: 0.51 s)]
      #gap
      #bullet[Memory: 52 bytes per rule]
      #gap
      #bullet[Fixing the 8 exploits made XDP ≈9% slower; still 20–24% cheaper than nftables]
    ],
  )
]

#pagebreak()

// ══ 12. RQ2 privileges ══
#slide[RQ2: it runs with two capabilities, without root][
  #grid(columns: (1.15fr, 1fr), gutter: 1.2em,
    [
      #tbl(
        columns: (auto, auto, auto),
        table.header(th[User], th[Capabilities given], th[Firewall works?]),
        [root], [all], [yes],
        [root], [`CAP_BPF` + `CAP_NET_ADMIN`], [yes],
        [nobody], [`CAP_BPF` + `CAP_NET_ADMIN`], [*yes*],
        [root], [`CAP_SYS_ADMIN` only], [*yes*],
        [root], [`CAP_NET_ADMIN` only], [no],
        [root], [`CAP_BPF` only], [no],
        [nobody], [none], [no],
      )
    ],
    [
      #bullet[Goal met: just `CAP_BPF` + `CAP_NET_ADMIN`, even as the unprivileged user `nobody`]
      #gap
      #bullet[Either one alone is not enough]
      #gap
      #warn[
        #text(weight: "bold")[Warning for containers:] `CAP_SYS_ADMIN` alone also works, because it includes both. A container given it for any reason could load this firewall, or one that undoes it.
      ]
    ],
  )
]

#pagebreak()

// ══ 13. Tamper ══
#slide[RQ2: but few permissions do not protect the rules][
  #tbl(
    columns: (auto, 1fr, 1fr),
    table.header(th[Attacker holds], th[Tries to], th[Result (final version)]),
    [`CAP_BPF`, not root], [delete a rule / detach a program], [blocked],
    [`CAP_BPF`, root user], [delete a rule], [blocked; *an earlier version let it*],
    [`CAP_BPF`, root user], [detach the XDP program], [*succeeds*; re-attached within 1 s],
    [full root], [delete a rule], [succeeds; restored within seconds],
  )
  #v(0.6em)
  #alarm[
    #text(weight: "bold")[Key finding:] an attacker with *less* power than the firewall itself could edit its rules, because the rule tables were saved as files it could open. We stopped saving them; only the attachments are saved, so the firewall survives a crash.
  ]
]

#pagebreak()

// ══ 14. Exploits ══
#slide[8 attacks on our own firewall: all stopped or undone][
  #text(size: 15pt)[#tbl(
    columns: (auto, 1fr, auto, auto),
    inset: (x: 7pt, y: 4pt),
    table.header(th[\#], th[Attack], th[Before fix], th[After fix]),
    [1], [use IPv6 instead of IPv4], [#open], [#blocked],
    [2], [send UDP without calling `connect()`], [#open], [#blocked],
    [3], [flood from 2000 fake source addresses], [0 dropped], [1899 dropped],
    [4], [delete rules or detach programs with `bpftool`], [#open], [repaired],
    [5], [send while the rules are still loading], [59 / 300 in], [0 / 300],
    [6], [wrap packets in 1–3 VLAN tags], [#open], [#blocked],
    [7], [flood one rate limit from 4 CPUs], [4× limit], [1× limit],
    [8], [kill the firewall process (`kill -9`)], [#open], [#blocked],
  )]
  #v(0.4em)
  #callout[
    #text(weight: "bold", fill: primary)[None was exotic:] each used a path the rules did not cover yet. Each fix applied the same rule to that path, and each attack is now a test.
  ]
]

#pagebreak()

// ══ 15. Verifier ══
#slide[The kernel's checker forced a rewrite][
  #code[```
19: (0f) r4 += r3
R4 has pointer with unsupported alu operation, pointer arithmetic with it prohibited for !root
```]
  #grid(columns: (1fr, 1fr), gutter: 1.5em,
    [
      #bullet[*Refused with only `CAP_BPF` + `CAP_NET_ADMIN`:* computing a packet address from a variable is blocked (a Spectre defence) unless you hold `CAP_PERFMON`, which also leaks kernel addresses]
      #bullet[*Fix:* read the packet with a kernel helper that checks bounds itself; no extra permission needed]
    ],
    [
      #bullet[It came back twice: in the IPv6 parser, and in a `memcpy` the compiler turned into pointer maths]
      #bullet[An older kernel (Linux 6.8) also refused a loop that a newer one (7.2) accepted]
    ],
  )
  #v(0.4em)
  #warn[
    #text(weight: "bold")[Lesson:] needing few permissions is not permanent. Any code change can lose it, so the permission test runs with every build, on the oldest supported kernel.
  ]
]

#pagebreak()

// ══ 16. Countermeasures ══
#slide[How to deploy it, and what it does not cover][
  #grid(columns: (1fr, 1fr), gutter: 1.5em,
    [
      #text(weight: "bold", fill: secondary)[Deploy it like this]
      #bullet[Run it as its own non-root user with the two capabilities]
      #bullet[Give containers no `CAP_BPF`, `CAP_SYS_ADMIN` or raw sockets]
      #bullet[Future: a kernel security hook so only the firewall may use eBPF]
    ],
    [
      #text(weight: "bold", fill: secondary)[Limits]
      #bullet[Top speed measured on the virtual cable only]
      #bullet[One flow on one CPU core; single-address rules]
      #bullet[A detached program is repaired, not prevented]
      #bullet[A restarted container needs a rule reload]
    ],
  )
  #v(0.6em)
  #callout[
    #text(weight: "bold", fill: primary)[Reproducible:] a fresh Ubuntu VM following only our README builds it and passes all tests (48/48 and 38/38).
  ]
]

#pagebreak()

// ══ 17. Conclusion ══
#slide[Conclusion][
  #bullet[*RQ1, cost:* blocking at XDP costs 20–44% less CPU per packet than nftables, and 49% less on a real network card. It stays flat as rules grow.]
  #gap
  #bullet[The container layer enforces rules no packet can express, as long as every way to send is covered]
  #gap
  #bullet[*RQ2, privilege:* it runs with two capabilities, without root, after rewriting code the verifier refused]
  #gap
  #bullet[Few permissions ≠ safe rules: do not save the rule tables as files, and check them every second (under 1% of a core)]
  #v(0.8em)
  #align(center)[#text(fill: primary, size: 18pt)[Questions?]]
]
