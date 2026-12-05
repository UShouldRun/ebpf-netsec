#!/usr/bin/env bash
# M3 policy test suite: every positive and negative case of the metrics table,
# both layers, plus runtime reload. Needs root and one machine:
#
#   layer 1: netns "fwt" (10.200.0.2 good, 10.200.0.3 bad) --veth--> fwt0 (10.200.0.1, XDP)
#   layer 2: cgroups fwtest/allowed and fwtest/denied, hooks attached to fwtest
#
# usage: sudo tests/run.sh [-g]     (-g: generic XDP, if native fails on veth)
# exit status = number of failed checks.

set -u
cd "$(dirname "$0")/.."

FW=build/fw
NET="python3 $PWD/tests/net.py"
NS=fwt
HOST_IF=fwt0
PEER_IF=fwt1
HOST=10.200.0.1
GOOD=10.200.0.2
BAD=10.200.0.3
CG=/sys/fs/cgroup/fwtest
WORK=$(mktemp -d)
GFLAG=${1:-}

PASS=0
FAIL=0
FW_PID=""
SRV_PID=""
FIREWALLD_ZONE=""

# ================# HELPERS #================

check() { # name expected actual
  if [ "$2" = "$3" ]; then
    PASS=$((PASS + 1)); printf '  ok    %s\n' "$1"
  else
    FAIL=$((FAIL + 1)); printf '  FAIL  %s (expected %s, got %s)\n' "$1" "$2" "$3"
  fi
}

# Run a command as a process of cgroup $1 (a stand-in for a container).
incg() {
  local cg="$CG/$1"; shift
  sh -c 'echo $$ > "$0/cgroup.procs" && exec "$@"' "$cg" "$@"
}

# From the attacker namespace: TCP connect to the host from source address $1.
peer_connect() { ip netns exec $NS $NET connect $HOST "$2" "$1" 1; }

peer_ping() { # src count interval → packets received
  ip netns exec $NS ping -q -n -I "$1" -c "$2" -i "$3" -W 1 $HOST 2>/dev/null \
    | sed -n 's/.* \([0-9]*\) received.*/\1/p'
}

wait_for() { # file pattern [count]: wait until pattern appears count times (5 s)
  for _ in $(seq 50); do
    [ "$(grep -c "$2" "$1" 2>/dev/null)" -ge "${3:-1}" ] && return 0
    kill -0 "$FW_PID" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}

reload() { # rules-file → waits for the controller to report the reload
  local n; n=$(grep -c 'reload:' "$WORK/err")
  cp "$1" "$WORK/rules.conf"
  kill -HUP "$FW_PID"
  wait_for "$WORK/err" 'reload:' $((n + 1))
}

dump() { # prints counters (SIGUSR1) into $WORK/out, waits for them
  local n; n=$(grep -c 'drop log:' "$WORK/out")
  kill -USR1 "$FW_PID"
  wait_for "$WORK/out" 'drop log:' $((n + 1))
}

counter() { # rule id → packets in the last dump (each dump ends with "drop log:")
  awk -v id="$1" '$1 == "rule" && $2 == id":" { cur = $3 }
                  /drop log:/ { last = cur + 0; cur = 0 }
                  END { print last + 0 }' "$WORK/out"
}

last_reload() { grep 'reload:' "$WORK/err" | tail -1; }

cleanup() {
  [ -n "$FW_PID" ]  && kill "$FW_PID" 2>/dev/null && wait "$FW_PID" 2>/dev/null
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
  [ -n "$FIREWALLD_ZONE" ] && firewall-cmd -q --zone=trusted --remove-interface=$HOST_IF 2>/dev/null
  ip netns del $NS 2>/dev/null
  ip link del $HOST_IF 2>/dev/null
  for d in allowed denied; do rmdir "$CG/$d" 2>/dev/null; done
  rmdir "$CG" 2>/dev/null
  echo "logs kept in $WORK"
}
trap cleanup EXIT

# ================# SETUP #================

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -x "$FW" ] || { echo "build first: make"; exit 1; }

ip netns add $NS
ip link add $HOST_IF type veth peer name $PEER_IF
ip link set $PEER_IF netns $NS
ip addr add $HOST/24 dev $HOST_IF
ip link set $HOST_IF up
ip netns exec $NS ip addr add $GOOD/24 dev $PEER_IF
ip netns exec $NS ip addr add $BAD/24 dev $PEER_IF
ip netns exec $NS ip link set $PEER_IF up
ip netns exec $NS ip link set lo up

# Fedora: firewalld would reject the test ports on the new interface.
if command -v firewall-cmd >/dev/null && firewall-cmd -q --state 2>/dev/null; then
  firewall-cmd -q --zone=trusted --add-interface=$HOST_IF && FIREWALLD_ZONE=trusted
fi

mkdir -p "$CG/allowed" "$CG/denied"

$NET serve 9001 9002 9200 9201 > "$WORK/serve" 2>&1 &
SRV_PID=$!

# Phase A rules: rule ids are line positions (comments don't count).
cat > "$WORK/rules.a" <<EOF
# layer 1
cidr    $BAD/32                   # rule 0
port    tcp 9001                  # rule 1
# layer 2
connect $CG/allowed 127.0.0.1/32 tcp 9200   # rule 2: only "allowed" may reach this service
bind    tcp 9100                            # rule 3: nobody may bind 9100
connect $CG/allowed 127.0.0.2/32            # rule 4: only "allowed" may reach this network, any port
EOF
cp "$WORK/rules.a" "$WORK/rules.conf"

$FW -i $HOST_IF -r "$WORK/rules.conf" -c "$CG" $GFLAG > "$WORK/out" 2> "$WORK/err" &
FW_PID=$!

if ! wait_for "$WORK/err" 'rules loaded' || ! wait_for "$WORK/serve" ready; then
  echo "fw did not start:"; cat "$WORK/err"; exit 1
fi
head -1 "$WORK/err"

# ================# LAYER 1: XDP #================

echo "layer 1 (xdp)"
check "ping from allowed source passes"      2       "$(peer_ping $GOOD 2 0.2)"
check "ping from blocked CIDR is dropped"    0       "$(peer_ping $BAD 2 0.2)"
check "tcp to blocked CIDR is dropped"       timeout "$(peer_connect $BAD 9002)"
check "tcp to denied port is dropped"        timeout "$(peer_connect $GOOD 9001)"
check "tcp to other port passes"             ok      "$(peer_connect $GOOD 9002)"

# ================# LAYER 2: CGROUP #================

echo "layer 2 (cgroup)"
check "allow-listed cgroup connects (port)"  ok      "$(incg allowed $NET connect 127.0.0.1 9200)"
check "other cgroup is denied (port)"        eperm   "$(incg denied  $NET connect 127.0.0.1 9200)"
check "denied via v4-mapped IPv6 too"        eperm   "$(incg denied  $NET connect ::ffff:127.0.0.1 9200)"
check "unguarded port stays open"            ok      "$(incg denied  $NET connect 127.0.0.1 9201)"
check "guarded port on other network open"   ok      "$(incg denied  $NET connect 127.0.0.3 9200)"
check "allow-listed cgroup reaches network"  ok      "$(incg allowed $NET connect 127.0.0.2 9201)"
check "other cgroup denied whole network"    eperm   "$(incg denied  $NET connect 127.0.0.2 9201)"
check "  ...on every port of it"             eperm   "$(incg denied  $NET connect 127.0.0.2 9001)"
check "native IPv6 not guarded (known limit)" ok     "$(incg denied  $NET connect ::1 9200)"
check "host port bind is denied (v4)"        eperm   "$(incg denied  $NET bind tcp 9100)"
check "host port bind is denied (v6)"        eperm   "$(incg denied  $NET bind tcp 9100 6)"
check "other port bind is allowed"           ok      "$(incg denied  $NET bind tcp 9101)"
check "udp bind on a tcp rule is allowed"    ok      "$(incg denied  $NET bind udp 9100)"

# ================# COUNTERS AND DROP LOG #================

echo "counters and log"
dump
for id in 0 1 2 3 4; do
  check "rule $id counted" yes "$([ "$(counter $id)" -gt 0 ] && echo yes || echo no)"
done
check "connect deny logged" yes "$(grep -q 'deny rule=2 reason=connect' "$WORK/err" && echo yes || echo no)"
check "bind deny logged"    yes "$(grep -q 'deny rule=3 reason=bind' "$WORK/err" && echo yes || echo no)"

# ================# RELOAD #================

echo "reload"
cat > "$WORK/rules.b" <<EOF
port    tcp 9001
rate    20 20
EOF
reload "$WORK/rules.b"
check "reload reports ok"                    yes     "$(last_reload | grep -q 'reload: ok (2 rules)' && echo yes || echo no)"
check "removed CIDR rule stops dropping"     2       "$(peer_ping $BAD 2 0.2)"
check "kept port rule still drops"           timeout "$(peer_connect $GOOD 9001)"
check "removed connect rule stops denying"   ok      "$(incg denied $NET connect 127.0.0.1 9200)"
check "removed bind rule stops denying"      ok      "$(incg denied $NET bind tcp 9100)"

received=$(peer_ping $GOOD 200 0.002)
check "rate limit drops a 500 pps flood (got $received/200)" yes "$([ "${received:-200}" -lt 100 ] && echo yes || echo no)"

printf 'port tcp 9001\nbogus line\n' > "$WORK/rules.bad"
reload "$WORK/rules.bad"
check "bad file is rejected"                 yes     "$(last_reload | grep -q 'reload: rule syntax error' && echo yes || echo no)"
check "old policy survives a bad file"       timeout "$(peer_connect $GOOD 9001)"

check "fw is still running" yes "$(kill -0 $FW_PID 2>/dev/null && echo yes || echo no)"

echo
echo "$PASS passed, $FAIL failed"
exit $FAIL
