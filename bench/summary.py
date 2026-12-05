"""Summarise bench/run.sh results: mean, sample standard deviation, min and max over the runs.

  summary.py <results.csv>    writes summary.csv next to it and prints a Markdown table
"""

import csv
import os
import statistics
import sys
from collections import defaultdict

MODE_ORDER = {"none": 0, "nft": 1, "xdp": 2}


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)

    groups = defaultdict(list)
    units = {}
    with open(sys.argv[1]) as f:
        for row in csv.DictReader(f):
            key = (row["metric"], row["mode"], int(row["rules"]))
            groups[key].append(float(row["value"]))
            units[row["metric"]] = row["unit"]

    rows = []
    for (metric, mode, rules), values in sorted(
        groups.items(), key=lambda kv: (kv[0][0], MODE_ORDER.get(kv[0][1], 9), kv[0][2])
    ):
        sd = statistics.stdev(values) if len(values) > 1 else 0.0
        rows.append([metric, units[metric], mode, rules, len(values),
                     statistics.mean(values), sd, min(values), max(values)])

    out = os.path.join(os.path.dirname(sys.argv[1]), "summary.csv")
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["metric", "unit", "mode", "rules", "n", "mean", "sd", "min", "max"])
        w.writerows(rows)

    print("| metric | unit | mode | rules | n | mean | sd | min | max |")
    print("|---|---|---|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        print("| " + " | ".join([r[0], r[1], r[2], str(r[3]), str(r[4])]
                                + [f"{x:.4g}" for x in r[5:]]) + " |")


if __name__ == "__main__":
    main()
