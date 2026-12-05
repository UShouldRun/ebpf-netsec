#!/usr/bin/env bash
# Runs inside the M6 VM, as root, from the cloud-init seed: the README's steps on a fresh
# Ubuntu, then every test. Results go to /root/results and, as a tar, to the raw disk
# /dev/vdb, where vm/run.sh picks them up. Keep the install line in step with the README.

set -uo pipefail # not -e: a failing step is recorded and the rest still run
IFS=$'\n\t'

seed=/mnt/seed
results=/root/results
mkdir -p "$results"

# Whatever happens, hand back what there is.
deliver() {
  tar cf /dev/vdb -C /root results
  sync
  echo "== done"
}
trap deliver EXIT

step() { # name command...: run one step, log it, record its exit status
  local name="$1" status
  shift
  echo "== $name"
  "$@" > "$results/$name.log" 2>&1
  status=$?
  echo "$name: $status" >> "$results/status"
  echo "   exit $status"
}

install_readme() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get install -y -q clang llvm libbpf-dev libelf-dev zlib1g-dev make gcc \
    linux-tools-common "linux-tools-$(uname -r)" \
    iproute2 iputils-ping python3 nftables ethtool libcap2-bin
}

pktgen() { # the benchmark's packet generator; some kernel flavours ship it in -extra
  modprobe pktgen || { apt-get install -y -q "linux-modules-extra-$(uname -r)" && modprobe pktgen; }
}

unpack() {
  mkdir -p /src
  tar xf "$seed/src.tar" -C /src
}

environment() {
  echo "commit:   $(cat "$seed/commit")"
  echo "kernel:   $(uname -r)"
  echo "os:       $(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "cpus:     $(nproc), $(sed -n 's/^model name *: //p' /proc/cpuinfo | head -1)"
  echo "clang:    $(clang --version | head -1)"
  echo "bpftool:  $(bpftool version | head -1)"
  echo "libbpf:   $(dpkg-query -W -f='${Version}' libbpf-dev)"
  echo "nftables: $(nft --version)"
  echo "btf:      $(test -e /sys/kernel/btf/vmlinux && echo yes || echo no)"
}

step install install_readme
step pktgen pktgen
step unpack unpack
cd /src || exit 1

step environment environment
step make make
step m3 tests/run.sh
step m5 tests/privs.sh
step m4 bench/run.sh -r 1 -d 2 -o "$results/bench"

cp /src/build/fw "$results/fw" 2>/dev/null || true
