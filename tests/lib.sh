# Shared test environment, sourced by tests/run.sh and tests/exploits.sh. Needs root.
#
#   layer 1: netns "fwt" --veth--> fwt0 (XDP)
#            IPv4: host 10.200.0.1, peer 10.200.0.2 (good) and 10.200.0.3 (bad)
#            IPv6: host fd00:200::1, peer fd00:200::2 (good) and fd00:200::3 (bad)
#   layer 2: cgroups fwtest/allowed and fwtest/denied (stand-ins for two containers),
#            hooks attached to fwtest
#
# FW=<path> picks the binary (default build/fw), so the same checks can run
# against an older build: that is how the exploits are shown before/after.

set -u
cd "$(dirname "$0")/.."

FW=${FW:-build/fw}
NET="python3 $PWD/tests/net.py"
NS=fwt
HOST_IF=fwt0
PEER_IF=fwt1
HOST=10.200.0.1
GOOD=10.200.0.2
BAD=10.200.0.3
HOST6=fd00:200::1
GOOD6=fd00:200::2
BAD6=fd00:200::3
CG=/sys/fs/cgroup/fwtest
WORK=$(mktemp -d)
GFLAG=""

PASS=0
FAIL=0
FW_PID=""
SRV_PID=""
FIREWALLD_ZONE=""

# ================# CHECKS #================

check() { # name expected actual
  if [ "$2" = "$3" ]; then
    PASS=$((PASS + 1)); printf '  ok    %s\n' "$1"
  else
    FAIL=$((FAIL + 1)); printf '  FAIL  %s (expected %s, got %s)\n' "$1" "$2" "$3"
  fi
}

yes_if() { "$@" && echo yes || echo no; } # check "x" yes "$(yes_if <test>)"

# ================# PROBES #================

# Run a command as a process of cgroup $1 (a stand-in for a container).
incg() {
  local cg="$CG/$1"; shift
  sh -c 'echo $$ > "$0/cgroup.procs" && exec "$@"' "$cg" "$@"
}

peer() { ip netns exec $NS "$@"; }

# From the attacker namespace: TCP connect to the host from source $1 (v4 or v6).
peer_connect() {
  case "$1" in *:*) peer $NET connect $HOST6 "$2" "$1" 1 ;; *) peer $NET connect $HOST "$2" "$1" 1 ;; esac
}

peer_ping() { # src count interval → packets received
  local dst=$HOST; case "$1" in *:*) dst=$HOST6 ;; esac
  peer ping -q -n -I "$1" -c "$2" -i "$3" -W 1 "$dst" 2>/dev/null \
    | sed -n 's/.* \([0-9]*\) received.*/\1/p'
}

# ================# FIREWALL #================

wait_for() { # file pattern [count]: wait until pattern appears count times (WAIT_TICKS x 0.1 s)
  for _ in $(seq ${WAIT_TICKS:-100}); do
    [ "$(grep -c "$2" "$1" 2>/dev/null)" -ge "${3:-1}" ] && return 0
    kill -0 "$FW_PID" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}

start_fw() { # rules-file [extra fw args...] → 0 if the firewall came up with these rules
  cp "$1" "$WORK/rules.conf"; shift
  : > "$WORK/out"; : > "$WORK/err"
  $FW -i $HOST_IF -r "$WORK/rules.conf" -c "$CG" $GFLAG "$@" > "$WORK/out" 2> "$WORK/err" &
  FW_PID=$!
  wait_for "$WORK/err" 'rules loaded'
}

stop_fw() {
  [ -n "$FW_PID" ] && kill "$FW_PID" 2>/dev/null && wait "$FW_PID" 2>/dev/null
  FW_PID=""
}

reload() { # rules-file → waits for the controller to report the reload
  local n; n=$(grep -c 'reload:' "$WORK/err")
  cp "$1" "$WORK/rules.conf"
  kill -HUP "$FW_PID"
  wait_for "$WORK/err" 'reload:' $((n + 1))
}

dump() { # counters (SIGUSR1) into $WORK/out, waits for them
  local n; n=$(grep -c 'drop log:' "$WORK/out")
  kill -USR1 "$FW_PID"
  wait_for "$WORK/out" 'drop log:' $((n + 1))
}

counter() { # rule id → packets in the last dump (each dump ends with "drop log:")
  awk -v id="$1" '$1 == "rule" && $2 == id":" { cur = $3 }
                  /drop log:/ { last = cur + 0; cur = 0 }
                  END { print last + 0 }' "$WORK/out"
}

evasive() { # packets dropped as evasive (headers past the parser's reach), in the last dump
  awk '/^evasive:/ { cur = $2 } /drop log:/ { last = cur + 0; cur = 0 } END { print last + 0 }' "$WORK/out"
}

last_reload() { grep 'reload:' "$WORK/err" | tail -1; }

# ================# SETUP / CLEANUP #================

cleanup() {
  stop_fw
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
  [ -n "$FIREWALLD_ZONE" ] && firewall-cmd -q --zone=trusted --remove-interface=$HOST_IF 2>/dev/null
  ip netns del $NS 2>/dev/null
  ip link del $HOST_IF 2>/dev/null
  for d in allowed denied; do rmdir "$CG/$d" 2>/dev/null; done
  rm -rf "/sys/fs/bpf/fw/$HOST_IF" # links a killed fw left pinned (exploit 8)
  rmdir "$CG" 2>/dev/null
  echo "logs kept in $WORK"
}

setup_env() { # [-g]
  [ "${1:-}" = "-g" ] && GFLAG=-g
  [ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
  [ -x "$FW" ] || { echo "no binary at $FW: make"; exit 1; }
  trap cleanup EXIT

  ip netns add $NS
  # 4 queues each way: senders on different CPUs reach XDP on different CPUs (exploit 7).
  ip link add $HOST_IF numtxqueues 4 numrxqueues 4 type veth peer name $PEER_IF numtxqueues 4 numrxqueues 4
  ip link set $PEER_IF netns $NS
  ip addr add $HOST/24 dev $HOST_IF
  ip addr add $HOST6/64 dev $HOST_IF nodad
  ip link set $HOST_IF up
  peer ip addr add $GOOD/24 dev $PEER_IF
  peer ip addr add $BAD/24 dev $PEER_IF
  peer ip addr add $GOOD6/64 dev $PEER_IF nodad
  peer ip addr add $BAD6/64 dev $PEER_IF nodad
  peer ip link set $PEER_IF up
  peer ip link set lo up

  # Spoofed sources (exploit 3) must reach the UDP socket, not die in rp_filter.
  sysctl -qw net.ipv4.conf.$HOST_IF.rp_filter=0

  # Fedora: firewalld would reject the test ports on the new interface.
  if command -v firewall-cmd >/dev/null && firewall-cmd -q --state 2>/dev/null; then
    firewall-cmd -q --zone=trusted --add-interface=$HOST_IF && FIREWALLD_ZONE=trusted
  fi

  mkdir -p "$CG/allowed" "$CG/denied"

  $NET serve 9001 9002 9200 9201 > "$WORK/serve" 2>&1 &
  SRV_PID=$!
  for _ in $(seq 50); do grep -q ready "$WORK/serve" && break; sleep 0.1; done

  HOST_MAC=$(cat /sys/class/net/$HOST_IF/address)
}
