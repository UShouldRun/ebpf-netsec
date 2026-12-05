"""Rule sets for bench/run.sh: the same n CIDR rules as an fw rule file and as an nftables script.

  rules.py <n> <blocked-ip> <ifname> <fw-out> <nft-out>

The blocked source is rule 0 (its counter is fw_counters[0]); the other n - 1 are distinct /32s
from 198.18.0.0/15 (RFC 2544, reserved for benchmarking), so no two overlap: an nftables interval
set refuses overlapping elements. The set depends only on n, so every run of a size sees the same.

nftables gets its best case: the netdev ingress hook (the earliest it can run, before the IP
stack) and an interval set, the nftables structure for CIDR matching, against fw's LPM trie.
"""

import ipaddress
import random
import sys

BENCH_NET = int(ipaddress.IPv4Address("198.18.0.0"))
BENCH_SIZE = 1 << 17  # 198.18.0.0/15
NFT_CHUNK = 5000      # elements per `add element` line


def addresses(n, blocked):
    rng = random.Random(n)
    picks = rng.sample(range(BENCH_SIZE), n - 1)
    return [blocked] + [str(ipaddress.IPv4Address(BENCH_NET + p)) for p in picks]


def write_fw(path, addrs):
    with open(path, "w") as f:
        for a in addrs:
            f.write(f"cidr {a}/32\n")


def write_nft(path, addrs, ifname):
    with open(path, "w") as f:
        f.write("table netdev fwbench {\n")
        f.write("  counter dropped {}\n")
        f.write("  set block { type ipv4_addr; flags interval; }\n")
        f.write(f'  chain ingress {{ type filter hook ingress device "{ifname}" priority -500; ')
        f.write('ip saddr @block counter name "dropped" drop; }\n')
        f.write("}\n")
        for i in range(0, len(addrs), NFT_CHUNK):
            chunk = ", ".join(addrs[i:i + NFT_CHUNK])
            f.write(f"add element netdev fwbench block {{ {chunk} }}\n")


def main():
    if len(sys.argv) != 6:
        sys.exit(__doc__)

    n = int(sys.argv[1])
    if not 1 <= n <= BENCH_SIZE:
        sys.exit(f"n must be in 1..{BENCH_SIZE}")

    addrs = addresses(n, sys.argv[2])
    write_fw(sys.argv[4], addrs)
    write_nft(sys.argv[5], addrs, sys.argv[3])


if __name__ == "__main__":
    main()
