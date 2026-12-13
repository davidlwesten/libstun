#!/bin/sh
# Runs the example programs against each other: starts stun-server on a free
# port and checks that stun-client and stun-nat can talk to it.
#
# Usage: examples.sh <stun-server> <stun-client> <stun-nat>

set -u

SERVER=$1
CLIENT=$2
NAT=$3

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

out=$(mktemp) || fail "mktemp failed"
err=$(mktemp) || fail "mktemp failed"
server_pid=
trap 'rm -f "$out" "$err"; kill $server_pid 2>/dev/null; wait $server_pid 2>/dev/null' EXIT
# dash doesn't run the EXIT trap when a signal kills the script, and the
# server ignores SIGINT, so route signals through exit to clean up
trap 'exit 1' INT TERM HUP

"$SERVER" 0 > "$out" 2> "$err" &
server_pid=$!

# wait up to 5 s for the server to print the port it listens on
port=
i=0
while [ $i -lt 50 ]; do
  if ! kill -0 $server_pid 2>/dev/null; then
    # without IPv6 the server can't open its socket at all
    if grep -qi 'address family' "$err" 2>/dev/null; then
      echo "SKIP: no IPv6: $(cat "$err")"
      exit 77
    fi
    fail "the server exited before printing its port"
  fi
  line=$(cat "$out" 2>/dev/null)
  case $line in
  "listening on port "*)
    port=${line#listening on port }
    break
    ;;
  esac
  sleep 0.1
  i=$((i + 1))
done

if [ -z "$port" ]; then
  fail "the server never printed its port"
fi

# stun-client over IPv4
output=$("$CLIENT" "127.0.0.1:$port") || fail "stun-client 127.0.0.1:$port failed"
case $output in
"127.0.0.1:"*) ;;
*) fail "stun-client printed '$output', expected the server to see us at 127.0.0.1" ;;
esac

# stun-client over IPv6
output=$("$CLIENT" "[::1]:$port") || fail "stun-client [::1]:$port failed"
case $output in
"[::1]:"*) ;;
*) fail "stun-client printed '$output', expected the server to see us at ::1" ;;
esac

# stun-nat against the server twice: one socket, so endpoint-independent
# mapping is what it should report
output=$("$NAT" "127.0.0.1:$port" "127.0.0.1:$port") || fail "stun-nat failed"
case $output in
*"endpoint-independent mapping"*) ;;
*) fail "stun-nat printed '$output', expected endpoint-independent mapping" ;;
esac

exit 0
