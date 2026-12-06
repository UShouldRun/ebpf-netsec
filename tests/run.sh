#!/usr/bin/env bash
# M3 policy test suite: every positive and negative case of the metrics table,
# both layers and both address families, plus runtime reload.
#
# usage: sudo tests/run.sh [-g]     (-g: generic XDP, if native fails on veth)
# exit status = number of failed checks.

. "$(dirname "$0")/lib.sh"
setup_env "${1:-}"

# Rule ids are line positions (comments and blank lines don't count).
cat > "$WORK/rules.a" <<EOF
# layer 1
cidr    $BAD/32                             # rule 0
cidr    $BAD6/128                           # rule 1
port    tcp 9001                            # rule 2 (both families)
# layer 2
connect $CG/allowed 127.0.0.1/32 tcp 9200   # rule 3: only "allowed" may reach this service
bind    tcp 9100                            # rule 4: nobody may bind 9100
connect $CG/allowed 127.0.0.2/32            # rule 5: only "allowed" may reach this network, any port
connect $CG/allowed ::1/128 tcp 9200        # rule 6: the same service over native IPv6
connect $CG/allowed 127.0.0.1/32 udp 9300   # rule 7: UDP, so sendto() without connect() too
EOF

if ! start_fw "$WORK/rules.a"; then
  echo "fw did not start:"; cat "$WORK/err"; exit 1
fi
head -1 "$WORK/err"

# ================# LAYER 1: XDP #================

echo "layer 1 (xdp), IPv4"
check "ping from allowed source passes"      2       "$(peer_ping $GOOD 2 0.2)"
check "ping from blocked CIDR is dropped"    0       "$(peer_ping $BAD 2 0.2)"
check "tcp from blocked CIDR is dropped"     timeout "$(peer_connect $BAD 9002)"
check "tcp to denied port is dropped"        timeout "$(peer_connect $GOOD 9001)"
check "tcp to other port passes"             ok      "$(peer_connect $GOOD 9002)"

echo "layer 1 (xdp), IPv6"
check "ping6 from allowed source passes"     2       "$(peer_ping $GOOD6 2 0.2)"
check "ping6 from blocked CIDR is dropped"   0       "$(peer_ping $BAD6 2 0.2)"
check "tcp6 to denied port is dropped"       timeout "$(peer_connect $GOOD6 9001)"
check "tcp6 to other port passes"            ok      "$(peer_connect $GOOD6 9002)"

# Port hidden behind extension headers: within the walk limit the port rule still
# applies; past it the packet is dropped as evasive. Seen through the counters.
dump; before_port=$(counter 2); before_evasive=$(evasive)
peer $NET frame6 $PEER_IF "$HOST_MAC" $GOOD6 $HOST6 9001 3 5 > /dev/null
peer $NET frame6 $PEER_IF "$HOST_MAC" $GOOD6 $HOST6 9002 7 5 > /dev/null
dump
check "port rule sees through 3 ext headers" 5       "$(( $(counter 2) - before_port ))"
check "7 ext headers dropped as evasive"     5       "$(( $(evasive) - before_evasive ))"

# ================# LAYER 2: CGROUP #================

echo "layer 2 (cgroup)"
check "allow-listed cgroup connects (port)"   ok    "$(incg allowed $NET connect 127.0.0.1 9200)"
check "other cgroup is denied (port)"         eperm "$(incg denied  $NET connect 127.0.0.1 9200)"
check "denied via v4-mapped IPv6 too"         eperm "$(incg denied  $NET connect ::ffff:127.0.0.1 9200)"
check "denied over native IPv6"               eperm "$(incg denied  $NET connect ::1 9200)"
check "allowed over native IPv6"              ok    "$(incg allowed $NET connect ::1 9200)"
check "unguarded port stays open"             ok    "$(incg denied  $NET connect 127.0.0.1 9201)"
check "guarded port on other network open"    ok    "$(incg denied  $NET connect 127.0.0.3 9200)"
check "allow-listed cgroup reaches network"   ok    "$(incg allowed $NET connect 127.0.0.2 9201)"
check "other cgroup denied whole network"     eperm "$(incg denied  $NET connect 127.0.0.2 9201)"
check "  ...on every port of it"              eperm "$(incg denied  $NET connect 127.0.0.2 9001)"
check "udp sendto() without connect denied"   eperm "$(incg denied  $NET sendto 127.0.0.1 9300)"
check "udp sendto() from allowed cgroup ok"   ok    "$(incg allowed $NET sendto 127.0.0.1 9300)"
check "host port bind is denied (v4)"         eperm "$(incg denied  $NET bind tcp 9100)"
check "host port bind is denied (v6)"         eperm "$(incg denied  $NET bind tcp 9100 6)"
check "other port bind is allowed"            ok    "$(incg denied  $NET bind tcp 9101)"
check "udp bind on a tcp rule is allowed"     ok    "$(incg denied  $NET bind udp 9100)"

# ================# COUNTERS AND DROP LOG #================

echo "counters and log"
dump
for id in 0 1 2 3 4 5 6 7; do
  check "rule $id counted" yes "$(yes_if [ "$(counter $id)" -gt 0 ])"
done
check "connect deny logged" yes "$(yes_if grep -q 'deny rule=3 reason=connect' "$WORK/err")"
check "bind deny logged"    yes "$(yes_if grep -q 'deny rule=4 reason=bind' "$WORK/err")"

# ================# RELOAD #================

echo "reload"
cat > "$WORK/rules.b" <<EOF
port    tcp 9001
rate    20 20
EOF
reload "$WORK/rules.b"
check "reload reports ok"                    yes     "$(last_reload | grep -q 'reload: ok (2 rules)' && echo yes || echo no)"
check "removed CIDR rule stops dropping"     2       "$(peer_ping $BAD 2 0.2)"
check "removed CIDR6 rule stops dropping"    2       "$(peer_ping $BAD6 2 0.2)"
check "kept port rule still drops"           timeout "$(peer_connect $GOOD 9001)"
check "removed connect rule stops denying"   ok      "$(incg denied $NET connect 127.0.0.1 9200)"
check "removed bind rule stops denying"      ok      "$(incg denied $NET bind tcp 9100)"

received=$(peer_ping $GOOD 200 0.002)
check "rate limit drops a 500 pps flood (got $received/200)" yes "$(yes_if [ "${received:-200}" -lt 100 ])"
received=$(peer_ping $GOOD6 200 0.002)
check "rate limit applies to IPv6 (got $received/200)"       yes "$(yes_if [ "${received:-200}" -lt 100 ])"

printf 'port tcp 9001\nbogus line\n' > "$WORK/rules.bad"
reload "$WORK/rules.bad"
check "bad file is rejected"                 yes     "$(last_reload | grep -q 'reload: rule syntax error' && echo yes || echo no)"
check "old policy survives a bad file"       timeout "$(peer_connect $GOOD 9001)"

check "fw is still running" yes "$(yes_if kill -0 "$FW_PID")"

echo
echo "$PASS passed, $FAIL failed"
exit $FAIL
