#!/usr/bin/env bash
# Use case B on real containers (rootful podman): two containers on the firewall VM,
# only "fetcher" may reach the registry host; no container may bind 9100.
#
#   on the registry VM:   python3 tests/net.py serve 9200 9201     (open the ports in its firewall)
#   on the firewall VM:   sudo tests/containers.sh <iface> <registry-ip> [-g]
#
# exit status = number of failed checks.

. "$(dirname "$0")/lib.sh"

HOST_IF=${1:?usage: containers.sh <iface> <registry-ip> [-g]}
REG=${2:?usage: containers.sh <iface> <registry-ip> [-g]}
[ "${3:-}" = "-g" ] && GFLAG=-g
IMAGE=${IMAGE:-docker.io/library/python:3-alpine}
CTRS="fw-fetcher fw-app"

[ "$(id -u)" = 0 ] || { echo "run as root (rootful podman)"; exit 1; }
[ -x "$FW" ] || { echo "no binary at $FW: make"; exit 1; }
command -v podman >/dev/null || { echo "no podman: dnf install podman"; exit 1; }

cleanup() {
  stop_fw
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
  podman rm -f -t 0 $CTRS > /dev/null 2>&1
  echo "logs kept in $WORK"
}
trap cleanup EXIT

ctr() { local c=$1; shift; podman exec "$c" python3 /t/net.py "$@"; }

# The scope podman made for the container (the workload may sit in a sub-cgroup of it;
# connect rules cover the subtree).
scope() {
  local pid; pid=$(podman inspect -f '{{.State.Pid}}' "$1")
  echo "/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/$pid/cgroup | sed 's#\(/libpod-[^/]*\).*#\1#')"
}

# ================# CONTAINERS #================

podman rm -f -t 0 $CTRS > /dev/null 2>&1

# Registry on this VM (one-VM run): serve its ports here, or "ok" becomes "refused".
if ip -br addr | grep -qw "$REG"; then
  $NET serve 9200 9201 > "$WORK/serve" 2>&1 &
  SRV_PID=$!
  for _ in $(seq 50); do grep -q ready "$WORK/serve" && break; sleep 0.1; done
fi

for c in $CTRS; do
  # NET_RAW dropped: raw sockets would skip the cgroup socket hooks (cgroup.h)
  podman run -d --name $c --cap-drop=NET_RAW -v "$PWD/tests:/t:ro,z" "$IMAGE" sleep infinity > /dev/null \
    || { echo "podman run $c failed"; exit 1; }
done

FETCHER=$(scope fw-fetcher)
APP=$(scope fw-app)
CG=$(dirname "$FETCHER") # attach point: the slice holding the containers (machine.slice)
[ -d "$FETCHER" ] && [ -d "$APP" ] || { echo "cgroup not found: $FETCHER $APP"; exit 1; }
echo "fetcher: $FETCHER (id $(stat -c %i "$FETCHER"))"
echo "app:     $APP (id $(stat -c %i "$APP"))"
echo "hooks:   $CG"

cat > "$WORK/rules.containers" <<EOF
connect $FETCHER $REG/32    # rule 0: only fetcher reaches the registry, any port or protocol
bind    tcp 9100            # rule 1: no container binds 9100
EOF

if ! start_fw "$WORK/rules.containers"; then
  echo "fw did not start:"; cat "$WORK/err"; exit 1
fi
head -1 "$WORK/err"

# ================# CHECKS #================

echo "egress to the registry ($REG)"
check "fetcher connects (tcp 9200)"          ok    "$(ctr fw-fetcher connect $REG 9200)"
check "fetcher connects (tcp 9201)"          ok    "$(ctr fw-fetcher connect $REG 9201)"
check "app is denied (tcp 9200)"             eperm "$(ctr fw-app connect $REG 9200)"
check "app is denied on every port (9201)"   eperm "$(ctr fw-app connect $REG 9201)"
check "fetcher sends udp without connect"    ok    "$(ctr fw-fetcher sendto $REG 9300)"
check "app udp sendto is denied"             eperm "$(ctr fw-app sendto $REG 9300)"
check "app denied via v4-mapped IPv6"        eperm "$(ctr fw-app connect ::ffff:$REG 9200)"

echo "bind"
check "app cannot bind tcp 9100"             eperm "$(ctr fw-app bind tcp 9100)"
check "fetcher cannot bind tcp 9100 either"  eperm "$(ctr fw-fetcher bind tcp 9100)"
check "app binds another port"               ok    "$(ctr fw-app bind tcp 9101)"

echo "raw sockets (the hooks' blind spot)"
raw=$(podman exec fw-app python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)' \
      > /dev/null 2>&1 && echo allowed || echo refused)
check "app cannot open a raw socket"         refused "$raw"

echo "counters and log"
dump
check "rule 0 counted" yes "$(yes_if [ "$(counter 0)" -gt 0 ])"
check "rule 1 counted" yes "$(yes_if [ "$(counter 1)" -gt 0 ])"
grep 'deny' "$WORK/err" | head -4 | sed 's/^/  /'

echo
echo "$PASS passed, $FAIL failed"
exit $FAIL
