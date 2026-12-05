#!/usr/bin/env bash
# M6 reproducibility: a fresh Ubuntu 24.04 cloud VM builds and tests the committed tree,
# following only the README (vm/guest.sh), with nothing from this machine but the source.
#
#   source:  `git archive HEAD`, so uncommitted changes are not part of the run
#   seed:    a cloud-init NoCloud ISO (label cidata) holding the source and vm/guest.sh
#   results: the guest writes a tar to a raw second disk and powers off; no SSH, no shares
#
# usage: vm/run.sh [-c cpus] [-m MiB] [-t minutes]      (needs /dev/kvm access, not root)
#   -c  vCPUs (6: the benchmark uses CPUs 2 and 4)   -m  memory (4096)   -t  timeout (60)
#
# Needs qemu-system-x86_64, qemu-img, xorriso, curl, git. Output: build/vm/m6-<time>/.

set -euo pipefail
IFS=$'\n\t'
cd "$(dirname "$0")/.."

cpus=6
mem=4096
timeout_min=60

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c) cpus="$2"; shift 2 ;;
    -m) mem="$2"; shift 2 ;;
    -t) timeout_min="$2"; shift 2 ;;
    -h) sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
done

image_url=https://cloud-images.ubuntu.com/noble/current
image_name=noble-server-cloudimg-amd64.img
cache=$PWD/build/vm
out=$cache/m6-$(date +%Y%m%d-%H%M%S)

for tool in qemu-system-x86_64 qemu-img xorriso curl git; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing $tool (Ubuntu: sudo apt install qemu-system-x86 qemu-utils xorriso)" >&2
    exit 1
  fi
done

if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
  echo "no access to /dev/kvm (add yourself to the kvm group)" >&2
  exit 1
fi

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
  echo "note: uncommitted changes are not part of this run (it uses HEAD)" >&2
fi

mkdir -p "$cache" "$out/seed"

# ================# IMAGE #================

if [[ ! -f "$cache/$image_name" ]]; then
  echo "downloading $image_name"
  curl -fL --progress-bar -o "$cache/$image_name.part" "$image_url/$image_name"
  curl -fsSL -o "$cache/SHA256SUMS" "$image_url/SHA256SUMS"
  want=$(awk -v f="*$image_name" '$2 == f { print $1 }' "$cache/SHA256SUMS")
  have=$(sha256sum "$cache/$image_name.part" | awk '{ print $1 }')
  if [[ -z "$want" || "$want" != "$have" ]]; then
    echo "checksum mismatch for $image_name" >&2
    exit 1
  fi

  mv "$cache/$image_name.part" "$cache/$image_name"
fi

# ================# SEED #================

git archive --format=tar HEAD > "$out/seed/src.tar"
git rev-parse HEAD > "$out/seed/commit"
cp vm/guest.sh "$out/seed/guest.sh"

cat > "$out/seed/meta-data" <<EOF
instance-id: fw-m6-$(date +%s)
local-hostname: fw-m6
EOF

cat > "$out/seed/user-data" <<'EOF'
#cloud-config
runcmd:
  - [bash, -c, "mkdir -p /mnt/seed && mount -o ro /dev/disk/by-label/cidata /mnt/seed && bash /mnt/seed/guest.sh > /dev/ttyS0 2>&1; poweroff"]
EOF

xorriso -as mkisofs -quiet -V cidata -J -r -o "$out/seed.iso" "$out/seed"

# ================# BOOT #================

# A copy-on-write overlay keeps the downloaded image clean for the next run.
qemu-img create -q -f qcow2 -b "$cache/$image_name" -F qcow2 "$out/disk.qcow2" 20G
truncate -s 1G "$out/results.img"

echo "booting the VM (${cpus} vCPUs, ${mem} MiB); progress: tail -f $out/console.log"
status=0
timeout "$(( timeout_min * 60 ))" qemu-system-x86_64 \
  -enable-kvm -cpu host -smp "$cpus" -m "$mem" \
  -drive "file=$out/disk.qcow2,if=virtio" \
  -drive "file=$out/results.img,if=virtio,format=raw" \
  -drive "file=$out/seed.iso,media=cdrom" \
  -nic user,model=virtio-net-pci \
  -display none -serial "file:$out/console.log" -no-reboot || status=$?

if [[ "$status" -ne 0 ]]; then
  echo "qemu exited with $status (124: timed out after ${timeout_min} min)" >&2
fi

# ================# RESULTS #================

if ! tar xf "$out/results.img" -C "$out" 2>/dev/null; then
  echo "no results on the results disk; see $out/console.log" >&2
  exit 1
fi

rm -f "$out/disk.qcow2" "$out/results.img"
echo
cat "$out/results/environment.log"
echo
cat "$out/results/status"
grep -h "passed, .* failed" "$out/results/m3.log" "$out/results/m5.log" || true
echo "results in $out/results"
