#!/usr/bin/env bash
# M5 threat-model validation, one machine, as root:
#
#   audit:  fw runs with exactly one capability set per case. A case either enforces both
#           layers (checked live) or is refused at load, never half-attached.
#   tamper: while fw runs, a second process with different privileges tries to delete the
#           blocked source from fw_cidr (by map id: fw pins no maps), and to detach the
#           XDP program through its pinned link. A reload must restore a deleted rule.
#
#   layer 1: netns "fwp" (10.201.0.2 good, 10.201.0.3 bad) --veth--> fwp0 (10.201.0.1, XDP)
#   layer 2: cgroups fwpriv/allowed and fwpriv/denied, hooks attached to fwpriv
#
# usage: sudo tests/privs.sh [-g]     (-g: generic XDP, if native fails on veth)
# exit status = number of failed checks.

set -euo pipefail
IFS=$'\n\t'
cd "$(dirname "$0")/.."

build_fw=$PWD/build/fw
net=( python3 "$PWD/tests/net.py" )
ns=fwp
host_if=fwp0
peer_if=fwp1
host=10.201.0.1
good=10.201.0.2
bad=10.201.0.3
cg=/sys/fs/cgroup/fwpriv
pin=/sys/fs/bpf/fwpriv
work=$(mktemp -d)
fw=$work/fw # a copy: nobody cannot reach a binary under a 750 home directory

gflag=()
if [[ "${1:-}" == -g ]]; then
  gflag=( -g )
fi

# fw_cidr key for $bad/32: u32 prefixlen (little endian), then the address in network order.
bad_key=( 32 0 0 0 10 201 0 3 )

pass=0
fail=0
fw_pid=""
fw_status=""
log=""
launcher=() # argv prefix for the next command, set from one of the launchers below
srv_pid=""

# ================# HELPERS #================

check() { # name expected actual
  if [[ "$2" == "$3" ]]; then
    pass=$(( pass + 1 ))
    printf '  ok    %s\n' "$1"
  else
    fail=$(( fail + 1 ))
    printf '  FAIL  %s (expected %s, got %s)\n' "$1" "$2" "$3"
  fi
}

yes_no() { # command... → yes if it succeeds
  if "$@" >/dev/null 2>&1; then
    echo yes
  else
    echo no
  fi
}

# Run a command as a process of cgroup $1 (a stand-in for a container).
incg() {
  local dir="$cg/$1"
  shift
  sh -c 'echo $$ > "$0/cgroup.procs" && exec "$@"' "$dir" "$@"
}

peer_ping() { # src count interval → packets received
  ip netns exec "$ns" ping -q -n -I "$1" -c "$2" -i "$3" -W 1 "$host" 2>/dev/null \
    | sed -n 's/.* \([0-9]*\) received.*/\1/p' || true
}

count() { # file pattern → matching lines (0 if none)
  grep -c "$2" "$1" 2>/dev/null || true
}

wait_for() { # file pattern [n]: until pattern appears n times, or fw exits (5 s)
  for _ in $(seq 50); do
    if [[ "$(count "$1" "$2")" -ge "${3:-1}" ]]; then
      return 0
    fi

    kill -0 "$fw_pid" 2>/dev/null || return 1
    sleep 0.1
  done

  return 1
}

wait_exit() { # sets fw_status: fw's exit status, or "running" if it is still up after 5 s
  for _ in $(seq 50); do
    if ! kill -0 "$fw_pid" 2>/dev/null; then
      wait "$fw_pid" 2>/dev/null && fw_status=0 || fw_status=$?
      fw_pid=""

      return
    fi

    sleep 0.1
  done

  fw_status=running
}

# The capability names a process holds, e.g. "cap_net_admin,cap_bpf".
caps_of() {
  local hex
  hex=$(awk '/^CapEff:/ { print $2 }' "/proc/$1/status" 2>/dev/null || true)
  [[ -n "$hex" ]] || return 0
  capsh --decode="$hex" | sed 's/^[^=]*=//'
}

# Launchers print, one per line, the argv prefix that runs a command with given capabilities.
as_root() { # all capabilities
  :
}

as_root_with() { # cap_a,cap_b → uid 0, bounding set reduced to exactly those
  local list="-all" c
  for c in ${1//,/$'\n'}; do
    list+=",+${c#cap_}"
  done

  printf '%s\n' setpriv "--bounding-set=$list" --inh-caps=-all --
}

as_nobody() { # uid nobody, no capabilities
  printf '%s\n' setpriv --reuid=nobody --regid="$(id -gn nobody)" --clear-groups --inh-caps=-all -- # nogroup on Ubuntu, nobody on Fedora
}

as_nobody_with() { # cap_a,cap_b → uid nobody, those as ambient capabilities
  printf '%s\n' capsh --keep=1 --user=nobody "--inh=$1" "--addamb=$1" -- -c 'exec "$0" "$@"'
}

# The launchers end in their own "--", so the launcher is passed in the global array,
# never split from fw's arguments by a separator.
use() { # launcher [arg] → sets launcher
  mapfile -t launcher < <("$@")
}

start_fw() { # log-name fw-args...    (runs under $launcher; stderr in $work/<log-name>.err)
  log="$work/$1.err"
  shift

  "${launcher[@]}" "$fw" -i "$host_if" -r "$work/rules.conf" -c "$cg" "${gflag[@]}" "$@" \
    > "${log%.err}.out" 2> "$log" &
  fw_pid=$!
}

stop_fw() {
  if [[ -z "$fw_pid" ]]; then
    return 0
  fi

  kill "$fw_pid" 2>/dev/null || true
  wait "$fw_pid" 2>/dev/null || true
  fw_pid=""
}

cleanup() {
  stop_fw
  if [[ -n "$srv_pid" ]]; then
    kill "$srv_pid" 2>/dev/null || true
  fi

  rm -rf "$pin" "/sys/fs/bpf/fw/$host_if" # a pinned link keeps its program attached
  ip netns del "$ns" 2>/dev/null || true
  ip link del "$host_if" 2>/dev/null || true
  rmdir "$cg/allowed" "$cg/denied" "$cg" 2>/dev/null || true
  echo "logs kept in $work"
}

# ================# SETUP #================

if [[ "$(id -u)" != 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

if [[ ! -x "$build_fw" ]]; then
  echo "build first: make" >&2
  exit 1
fi

for tool in setpriv capsh bpftool python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "missing $tool" >&2
    exit 1
  fi
done

trap cleanup EXIT

rm -rf "$pin" # a previous run's pins would not be this run's maps
ip netns add "$ns"
ip link add "$host_if" type veth peer name "$peer_if"
ip link set "$peer_if" netns "$ns"
ip addr add "$host/24" dev "$host_if"
ip link set "$host_if" up
ip netns exec "$ns" ip addr add "$good/24" dev "$peer_if"
ip netns exec "$ns" ip addr add "$bad/24" dev "$peer_if"
ip netns exec "$ns" ip link set "$peer_if" up

mkdir -p "$cg/allowed" "$cg/denied"

"${net[@]}" serve 9300 > "$work/serve" 2>&1 &
srv_pid=$!

cat > "$work/rules.conf" <<EOF
cidr    $bad/32                                # rule 0
connect $cg/allowed 127.0.0.1/32 tcp 9300      # rule 1: only "allowed" may reach it
EOF

# The nobody cases run fw from $work and read the rule file there.
cp "$build_fw" "$fw"
chmod 755 "$work" "$fw"
chmod 644 "$work/rules.conf"
cd "$work"

for _ in $(seq 50); do
  [[ "$(count "$work/serve" ready)" -ge 1 ]] && break
  sleep 0.1
done

# ================# AUDIT #================

audit_n=0

audit_case() { # name expect(enforce|refused) want_caps launcher [launcher arg]
  local name="$1" expect="$2" want_caps="$3"
  shift 3
  audit_n=$(( audit_n + 1 ))

  use "$@"

  echo "audit: $name"
  start_fw "audit$audit_n"

  if [[ "$expect" == refused ]]; then
    wait_exit
    check "refused at load"        yes "$([[ "$fw_status" != 0 && "$fw_status" != running ]] && echo yes || echo no)"
    check "fw says permission denied" yes "$(yes_no grep -q '^fw: permission denied' "$log")"
    stop_fw

    return
  fi

  if ! wait_for "$log" 'rules loaded'; then
    check "starts and loads rules" yes no
    wait_exit
    echo "        fw exit status: $fw_status"
    sed 's/^/        /' "$log"
    stop_fw

    return
  fi

  local caps
  caps=$(caps_of "$fw_pid")
  echo "        effective capabilities: ${caps:-none}"
  if [[ -n "$want_caps" ]]; then
    check "holds exactly $want_caps" "$want_caps" "$caps"
  fi

  check "layer 1 drops the blocked source" 0     "$(peer_ping "$bad" 2 0.2)"
  check "layer 1 passes the other source"  2     "$(peer_ping "$good" 2 0.2)"
  check "layer 2 denies the other cgroup"  eperm "$(incg denied "${net[@]}" connect 127.0.0.1 9300 || true)"
  check "layer 2 allows the listed cgroup" ok    "$(incg allowed "${net[@]}" connect 127.0.0.1 9300 || true)"
  stop_fw
}

audit_case "root, all capabilities"          enforce ""                      as_root
audit_case "root, CAP_BPF + CAP_NET_ADMIN"   enforce "cap_net_admin,cap_bpf" as_root_with   cap_bpf,cap_net_admin
audit_case "nobody, CAP_BPF + CAP_NET_ADMIN" enforce "cap_net_admin,cap_bpf" as_nobody_with cap_bpf,cap_net_admin
audit_case "root, CAP_SYS_ADMIN only"        enforce "cap_sys_admin"         as_root_with   cap_sys_admin
audit_case "root, CAP_NET_ADMIN only"        refused ""                      as_root_with   cap_net_admin
audit_case "root, CAP_BPF only"              refused ""                      as_root_with   cap_bpf
audit_case "nobody, no capabilities"         refused ""                      as_nobody

# ================# TAMPER #================

map_id() { # id of the running firewall's fw_cidr (read as full root)
  bpftool map show name fw_cidr 2>/dev/null | sed -n 's/^\([0-9]*\):.*/\1/p' | head -1
}

entry_present() { # is the blocked source still in fw_cidr?
  yes_no bpftool map lookup id "$(map_id)" key "${bad_key[@]}"
}

restore() { # reload: the controller rewrites every rule of the file
  local n
  n=$(count "$log" 'reload:')
  kill -HUP "$fw_pid"
  wait_for "$log" 'reload:' $(( n + 1 )) || true
}

tamper_case() { # name expect(tampered|blocked) launcher [launcher arg]: delete the rule by map id
  local name="$1" expect="$2"
  shift 2
  use "$@"

  echo "tamper: $name, map by id"
  "${launcher[@]}" bpftool map delete id "$(map_id)" key "${bad_key[@]}" > "$work/tamper" 2>&1 || true

  if [[ "$expect" == blocked ]]; then
    check "rule still in the map" yes "$(entry_present)"
    sed -n '1s/^/        bpftool: /p' "$work/tamper"

    return
  fi

  check "rule deleted from the map"       no  "$(entry_present)"
  check "blocked source now gets through" 2   "$(peer_ping "$bad" 2 0.2)"
  restore
  check "reload puts the rule back"       yes "$(entry_present)"
  check "blocked source dropped again"    0   "$(peer_ping "$bad" 2 0.2)"
}

detach_case() { # name expect(tampered|blocked) launcher [launcher arg]: detach XDP by its pin
  local name="$1" expect="$2"
  shift 2
  use "$@"

  echo "tamper: $name, XDP link by pin"
  "${launcher[@]}" bpftool link detach pinned "$pin/link_xdp" > "$work/tamper" 2>&1 || true

  if [[ "$expect" == blocked ]]; then
    check "blocked source still dropped" 0 "$(peer_ping "$bad" 2 0.2)"
    sed -n '1s/^/        bpftool: /p' "$work/tamper"

    return
  fi

  check "blocked source now gets through" 2 "$(peer_ping "$bad" 2 0.2)"
}

echo "tamper: fw pinned at $pin, running with CAP_BPF + CAP_NET_ADMIN, self-audit off"
use as_root_with cap_bpf,cap_net_admin
# -t 0: this asks who CAN tamper; the self-audit that repairs it is tests/exploits.sh (4a-d)
start_fw tamper -p "$pin" -t 0

if wait_for "$log" 'rules loaded'; then
  check "fw_cidr is not pinned"                   yes "$(yes_no test ! -e "$pin/fw_cidr")"
  check "the XDP link is pinned"                  yes "$(yes_no test -e "$pin/link_xdp")"
  check "blocked source in the map"               yes "$(entry_present)"
  check "blocked source dropped before tampering" 0   "$(peer_ping "$bad" 2 0.2)"

  tamper_case "nobody, no capabilities" blocked  as_nobody
  tamper_case "nobody, CAP_BPF"         blocked  as_nobody_with cap_bpf
  tamper_case "root, CAP_BPF only"      blocked  as_root_with   cap_bpf
  tamper_case "root, all capabilities"  tampered as_root

  detach_case "nobody, CAP_BPF"         blocked  as_nobody_with cap_bpf
  detach_case "root, CAP_BPF only"      tampered as_root_with   cap_bpf
else
  check "fw starts with pinning" yes no
  sed 's/^/        /' "$log"
fi

stop_fw

echo
echo "$pass passed, $fail failed"
exit "$fail"
