#!/bin/sh
# Runs the example programs against each other: starts stun-server on free
# ports and checks that the clients and stun-nat can talk to it, with and
# without short-term and long-term credentials.
#
# Usage: examples.sh <stun-server> <stun-client> <stun-short-term-client>
#                    <stun-long-term-client> <stun-nat>

set -u

SERVER=$1
CLIENT=$2
SHORT=$3
LONG=$4
NAT=$5

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

out=$(mktemp) || fail "mktemp failed"
err=$(mktemp) || fail "mktemp failed"
server_pids=
trap 'rm -f "$out" "$err"; kill $server_pids 2>/dev/null; wait $server_pids 2>/dev/null' EXIT
# dash doesn't run the EXIT trap when a signal kills the script, and the
# server ignores SIGINT, so route signals through exit to clean up
trap 'exit 1' INT TERM HUP

# starts a server with `"$@"` on a free port and waits for it to print the
# port it listens on, leaving it in $port; extra arguments go to the server
start_server() {
  # the previous server's port must not be read as this one's
  : > "$out"
  : > "$err"
  "$SERVER" "$@" > "$out" 2> "$err" &
  pid=$!
  server_pids="$server_pids $pid"

  # wait up to 5 s for the server to print the port it listens on
  port=
  i=0
  while [ $i -lt 50 ]; do
    if ! kill -0 $pid 2>/dev/null; then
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
      return 0
      ;;
    esac
    sleep 0.1
    i=$((i + 1))
  done

  fail "the server never printed its port"
}

start_server 0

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

# a server that requires short-term credentials
start_server -u user -p secret 0

output=$("$SHORT" -u user -p secret "127.0.0.1:$port") || fail "stun-short-term-client with the right credentials failed"
case $output in
"127.0.0.1:"*) ;;
*) fail "stun-short-term-client printed '$output', expected the server to see us at 127.0.0.1" ;;
esac

# signed with MESSAGE-INTEGRITY-SHA256, the server answers in kind
output=$("$SHORT" -u user -p secret -i sha256 "127.0.0.1:$port") || fail "stun-short-term-client with SHA-256 failed"
case $output in
"127.0.0.1:"*) ;;
*) fail "stun-short-term-client -i sha256 printed '$output', expected the server to see us at 127.0.0.1" ;;
esac

if "$SHORT" -u user -p wrong -i sha256 "127.0.0.1:$port" > /dev/null 2> "$err"; then
  fail "stun-short-term-client with SHA-256 and a wrong password succeeded"
fi
grep -q "credential check" "$err" || fail "stun-short-term-client -i sha256 with a wrong password didn't mention the credential check: $(cat "$err")"

# a wrong password can't check the answer: the server's unsigned 401
# fails the request, and the client says the credential check did it
if "$SHORT" -u user -p wrong "127.0.0.1:$port" > /dev/null 2> "$err"; then
  fail "stun-short-term-client with a wrong password succeeded"
fi
grep -q "credential check" "$err" || fail "stun-short-term-client with a wrong password didn't mention the credential check: $(cat "$err")"

# no credentials at all is rejected with 400
if "$CLIENT" "127.0.0.1:$port" > /dev/null 2> "$err"; then
  fail "stun-client without credentials succeeded"
fi
grep -q 400 "$err" || fail "stun-client without credentials didn't mention 400: $(cat "$err")"

# a long-term client against a server offering `$1` comes through
long_term_with() {
  start_server -u user -p secret -r example.org -k "$1" 0

  output=$("$LONG" -u user -p secret "127.0.0.1:$port") || fail "stun-long-term-client against a server offering $1 failed"
  case $output in
  "127.0.0.1:"*) ;;
  *) fail "stun-long-term-client printed '$output', expected the server to see us at 127.0.0.1" ;;
  esac
}

# the client's bare first request is challenged, and the retry under the
# learned realm and nonce is accepted, whichever algorithms the server
# offers, legacy servers that offer none included
long_term_with sha256,md5
long_term_with md5
long_term_with none

# the default server offers both
start_server -u user -p secret -r example.org 0

# a wrong password: the challenge is learned and the retry signed under
# it, but the same realm comes back refused, which is the end of the
# road, and the client says so rather than retrying forever
if "$LONG" -u user -p wrong "127.0.0.1:$port" > /dev/null 2> "$err"; then
  fail "stun-long-term-client with a wrong long-term password succeeded"
fi
grep -q refused "$err" || fail "stun-long-term-client with a wrong long-term password didn't report the refusal: $(cat "$err")"

# without credentials a long-term server just keeps challenging: the
# unsigned answer to the bare request comes back as a 401
if "$CLIENT" "127.0.0.1:$port" > /dev/null 2> "$err"; then
  fail "stun-client without credentials succeeded against a long-term server"
fi
grep -q 401 "$err" || fail "stun-client without credentials didn't mention 401: $(cat "$err")"

# a redirecting server: the client reports the alternate, signed or not,
# and doesn't follow it
start_server -a 192.0.2.1:3479 0
if "$CLIENT" "127.0.0.1:$port" > /dev/null 2> "$err"; then
  fail "stun-client succeeded against a redirecting server"
fi
grep -q "sends us to 192.0.2.1:3479" "$err" || fail "stun-client didn't report the alternate: $(cat "$err")"

start_server -u user -p secret -a '[2001:db8::1]:3479' 0
if "$SHORT" -u user -p secret "127.0.0.1:$port" > /dev/null 2> "$err"; then
  fail "stun-short-term-client succeeded against a redirecting short-term server"
fi
grep -q "sends us to \[2001:db8::1\]:3479" "$err" || fail "stun-short-term-client didn't report the signed alternate: $(cat "$err")"

exit 0
