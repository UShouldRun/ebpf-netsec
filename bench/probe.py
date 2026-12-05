"""Small readers for bench/run.sh. Each prints one number.

  probe.py sum <key>      JSON on stdin: the sum of every numeric value named <key>, at any depth
                          (bpftool per-CPU dumps and nft counters both nest it differently)
  probe.py snmp <proto> <field>
                          /proc/net/snmp: e.g. "snmp Udp NoPorts"
  probe.py runtime <pid>...
                          total CPU time, in ns, the threads have run (/proc/<pid>/schedstat;
                          exact, unlike /proc/stat, which samples softirq time at ticks)
"""

import json
import sys


def walk_sum(node, key):
    if isinstance(node, dict):
        total = 0
        for k, v in node.items():
            if k == key and isinstance(v, (int, float)):
                total += v
            else:
                total += walk_sum(v, key)
        return total

    if isinstance(node, list):
        return sum(walk_sum(v, key) for v in node)

    return 0


def snmp(proto, field):
    with open("/proc/net/snmp") as f:
        rows = [line.split() for line in f if line.startswith(proto + ":")]
    names, values = rows[0], rows[1]
    return values[names.index(field)]


def runtime(pids):
    total = 0
    for pid in pids:
        with open(f"/proc/{pid}/schedstat") as f:
            total += int(f.read().split()[0])
    return total


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "sum" and len(sys.argv) == 3:
        print(walk_sum(json.load(sys.stdin), sys.argv[2]))
    elif cmd == "snmp" and len(sys.argv) == 4:
        print(snmp(sys.argv[2], sys.argv[3]))
    elif cmd == "runtime" and len(sys.argv) >= 3:
        print(runtime(sys.argv[2:]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
