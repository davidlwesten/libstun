# libstun

[![CI](https://github.com/davidlwesten/libstun/actions/workflows/ci.yml/badge.svg)](https://github.com/davidlwesten/libstun/actions/workflows/ci.yml)

A library for Session Traversal Utilities for NAT ([RFC 8489]), written in
C23.

STUN lets a host behind a NAT ask a server on the other side which address
and port its packets come from. Any STUN agent can be the client in one
exchange and the server in the next, and this library is meant to be either.
The agent builds requests, retransmits them and tells the application how
they were answered, and passes on the requests it receives for the
application to answer.

So far it knows Binding, over UDP.

[RFC 8489]: https://www.rfc-editor.org/rfc/rfc8489

## Sans-IO

The library never touches the network or the clock. The application owns the
socket, the time and the source of randomness, and the library is a state
machine in between:

- the application hands it received datagrams and the current time
- the library tells it what to send and how long it can sleep

That keeps the library small and deterministic. It works with any event loop
or socket API, and the tests can drive it through retransmissions without
waiting for anything.

## Usage

The application lends the agent a transaction for each message it sends,
then waits, receives datagrams and polls. Both receiving and polling give
events; handle them through one function:

```c
// fill_random writes cryptographically secure random bytes, e.g. with
// getrandom or arc4random_buf
stun_agent_t *agent =
    stun_agent_begin((stun_config_t){.rng = {.fill = fill_random}});

// the server; the transaction's ctx points here, see below
typedef struct peer {
  struct sockaddr_storage address;
  socklen_t length;
  stun_retransmit_config_t retransmit;
} peer_t;
peer_t server = {
    /* resolve the server's address into it */
    .retransmit = {.rto = STUN_RETRANSMIT_DEFAULT_RTO,
                   .attempts = STUN_RETRANSMIT_DEFAULT_ATTEMPTS,
                   .last_wait = STUN_RETRANSMIT_DEFAULT_LAST_WAIT},
};

stun_transaction_t transaction;
uint8_t buffer[256];
stun_message_builder_t body = stun_transaction_init(
    &transaction, (stun_view_t){.size = sizeof(buffer), .data = buffer},
    &server);

// with the attributes to send, in order, each written with
// stun_message_builder_write; none here, and unsigned
stun_result_t const result = stun_agent_request(
    agent, &transaction, STUN_METHOD_BINDING, &server.retransmit, NULL, &body);
if (result != STUN_RESULT_OK) {
  // STUN_RESULT_INVALID, STUN_RESULT_NO_SPACE or STUN_RESULT_CALLBACK
}

void handle_event(stun_event_t const *event) {
  switch (event->type) {
  case STUN_EVENT_SEND: {
    stun_transaction_t const *t = event->send.transaction;
    peer_t const *to = t->ctx;
    sendto(socket, t->message.data, t->message.size, 0,
           (struct sockaddr const *)&to->address, to->length);
    break;
  }
  case STUN_EVENT_RESPONSE: {
    // a success or error response to event->response.transaction
    auto const attrs = event->response.attributes;
    for (auto next = stun_attribute_next(attrs); next.has_value;
         next = stun_attribute_next(attrs)) {
      if (next.value.type == STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS) {
        // the server sees us at next.value.xor_mapped_address
      }
    }
    break;
  }
  case STUN_EVENT_FAILURE:
    // event->failure.transaction got no usable answer in time
    break;
  default:
    break;
  }
}

while (running) {
  // wait for a datagram or until the deadline, not at all if it's already past
  wait_readable(socket, stun_agent_deadline(agent));

  // drain the socket
  uint8_t data[1500];
  ssize_t size;
  while ((size = recv(socket, data, sizeof(data), MSG_DONTWAIT)) >= 0) {
    auto const received = stun_agent_receive(agent, (size_t)size, data);
    if (received.has_value) {
      handle_event(&received.value);
    }
  }

  stun_optional_event_t event;
  while ((event = stun_agent_poll(agent, now_ms())).has_value) {
    handle_event(&event.value);
  }
}

stun_agent_end(agent);
```

A request's first SEND comes from the next poll, without waiting for other
requests. It's retransmitted as its `stun_retransmit_config_t` has it
until it's answered, or fails: 39.5 s after it was first sent with the
default values. `stun_agent_indication` sends an indication the same way,
which gets one SEND and nothing else.

### Answering requests

The agent passes on the requests it receives, and the application answers
them. A server receives with `recvfrom`, which tells it where each request
came from, and the answer comes out of the next poll as a SEND like any
other message:

```c
case STUN_EVENT_REQUEST: {
  if (event->request.message.method != STUN_METHOD_BINDING) {
    break;
  }

  // client is the peer_t that recvfrom filled in
  stun_attribute_t const mapped = {
      .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
      .xor_mapped_address = {/* the client's address and port */},
  };
  stun_message_builder_t body = stun_transaction_init(
      &answer, (stun_view_t){.size = sizeof(answer_buffer),
                             .data = answer_buffer},
      &client);
  stun_message_builder_write(&body, &mapped);
  stun_result_t const answered = stun_agent_success_response(
      agent, &answer, &event->request.message, NULL, &body);
  if (answered != STUN_RESULT_OK) {
    // STUN_RESULT_INVALID or STUN_RESULT_NO_SPACE
  }
  break;
}
```

A server that polls after every datagram, as `example/server.c` does, can
use one transaction, buffer and peer for every answer. A loop like the one
above, which receives everything waiting before it polls, needs them for
each request it receives in between.

To answer later, keep the client's address and a copy of
`event->request.message`. The request's attributes can only be read until
the next receive.

The agent keeps no answers to retransmitted requests. Every copy is its own
event, and the application answers it so the client ends up in the same state
whichever answer it gets: by reprocessing an idempotent request such as Binding,
as RFC 8489 suggests, or from its own state.

A signed message comes through whether or not its HMAC matches: the
application finds MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 among the
other attributes and checks it with its key, using `stun_integrity_check` or
`stun_integrity_sha256_check`.

Which attributes are understood is the application's to say, since only
it knows which of libstun's `STUN_ATTRIBUTE_OTHER` types it handles. A
server walks a request's attributes, and answers one with
comprehension-required types it doesn't understand
(`stun_attribute_comprehension_required`) with 420 and UNKNOWN-ATTRIBUTES
listing them, each once, up to `STUN_UNKNOWN_ATTRIBUTES_MAX`.
`stun_attribute_rewind` starts the attributes over for whatever reads them
next.

A response or indication can carry unknown comprehension-required types too;
it's the application's to decide what to do with them. The example clients
treat such a response as failed, as RFC 8489 says.

An extension's attributes, such as RFC 5780's or TURN's, come as
`STUN_ATTRIBUTE_OTHER` with their wire type and a view of their value, for
the application to parse. It sends one the same way, and the builder writes
the value as given, padded to 4 bytes.

### Authentication

MESSAGE-INTEGRITY and MESSAGE-INTEGRITY-SHA256 are HMACs over the message
that show it came from someone holding the password and wasn't changed on
the way. The send calls sign with them when given a `stun_integrity_t`: the
key, and `STUN_INTEGRITY_SHA1`, `STUN_INTEGRITY_SHA256` or both. Check them with `stun_integrity_check` and
`stun_integrity_sha256_check`, using the password as the key. The library uses passwords, usernames and
realms byte for byte and doesn't normalize Unicode: ASCII needs none, and
other text must already be in the form the other side uses.

When a message has to be signed, one without MESSAGE-INTEGRITY is a failure:
there's no way to tell who sent it otherwise. And nothing a message carries
should be used before its check passes, an address or a username included.
The examples follow this: their server answers requests whose credentials
don't check out with 400 or 401, and their client prints no address from an
answer it can't authenticate.

### Transactions

Every message goes out through a `stun_transaction_t` and a buffer the
application owns. The send call builds the message into the buffer, and
every SEND of it, retransmissions included, sends those bytes. The agent
keeps the transaction until a request's RESPONSE or FAILURE, until an
indication's or answer's SEND, or until it's canceled. After that the
application initializes it again for its next message. `stun.h` has the
details.

The agent knows no addresses: a SEND names only the transaction, and the
application decides where it goes. Pointing `ctx` at the destination, as
above, is one way. Others are:

- a socket connected to the only peer, which needs no lookup at all
- the transaction embedded in the application's own struct, found from the
  transaction's address with `offsetof`
- a table keyed by the transaction's address

The agent never reads `ctx`, so it can hold anything, or nothing.

### Retransmission

Every request takes a `stun_retransmit_config_t`: the first wait, the
number of sends and the wait after the last, from the
`STUN_RETRANSMIT_DEFAULT_*` constants or the application's own values.
The agent copies it when the request is sent, so it can be changed or
reused at any time. Keeping one per server, as above, lets each server's
requests be retransmitted differently.

Keep at most ten transactions in flight to one server; the agent doesn't
enforce it.

## Examples

`example/` has programs that use the library over a UDP socket. The
client takes the server's address or hostname, with an optional port:

```sh
./build/example/stun-client stun.example.org
./build/example/stun-client 192.0.2.1:3478
```

Two more clients sign their request. The short-term one signs with `-u`
and `-p`, under MESSAGE-INTEGRITY by default, which ICE agents expect, or
MESSAGE-INTEGRITY-SHA256 with `-i sha256`. The long-term one sends its
first request bare and signs the retry under the realm, nonce and
password algorithm the server's 401 names:

```sh
./build/example/stun-short-term-client -u user -p secret stun.example.org
./build/example/stun-short-term-client -u user -p secret -i sha256 stun.example.org
./build/example/stun-long-term-client -u user -p secret stun.example.org
```

`stun-nat` classifies the NAT in front of us. With one server it reports
the mapped address, with two it asks both over the same socket and compares
what they saw, the way RFC 3489 does. `-4` and `-6` pick the address family,
without either it follows the servers:

```sh
./build/example/stun-nat stun.example.org
./build/example/stun-nat -4 stun1.example.org stun2.example.org
./build/example/stun-nat -6 '[2001:db8::1]:13478'
```

`stun-server` is a server that answers every Binding request with the address it
came from, on port 3478 by default. Port 0 picks a free one and prints it to
stdout as `listening on port N`:

```sh
./build/example/stun-server
./build/example/stun-server 34780
./build/example/stun-server 0
```

With `-u` and `-p` it requires short-term credentials, and with `-r` as
well long-term ones in that realm. A long-term server offers SHA-256 and
MD5 keys in PASSWORD-ALGORITHMS; `-k` names the algorithms it offers,
`none` serving only clients that predate them. The long-term client
follows the server:

```sh
./build/example/stun-server -u user -p secret -r example.org
./build/example/stun-server -u user -p secret -r example.org -k md5
./build/example/stun-long-term-client -u user -p secret stun.example.org
```

With `-a`, it answers every request with 300 (Try Alternate) and that
address in ALTERNATE-SERVER. The clients print where it was sent and stop:
following a redirect is the application's choice, and only one whose 300
passed its credential check should be followed.

```sh
./build/example/stun-server -a 192.0.2.1:3478
./build/example/stun-server -u user -p secret -a '[2001:db8::1]:3478'
```

## Building

libstun needs a C23 compiler and CMake 3.23 or newer to build, or CMake 3.28
with the tests. Applications only need C11 to include `byo/stun/stun.h`. CI
builds with GCC 14 and Clang 20.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build
```

The examples are built too unless libstun is part of another project, or
with `-DSTUN_BUILD_EXAMPLE=OFF`.

The tests download [Unity] and run with AddressSanitizer and
UndefinedBehaviorSanitizer. Without network access,
`-DFETCHCONTENT_TRY_FIND_PACKAGE_MODE=ALWAYS` uses an installed Unity instead.

[Unity]: https://github.com/ThrowTheSwitch/Unity

The wire format is generated from `lib/wire/stun.pkt` by [pktc], along with a
libFuzzer harness for it. To build and run the harness (clang only):

```sh
cmake -S . -B build -DCMAKE_C_COMPILER=clang -DSTUN_BUILD_FUZZER=ON
cmake --build build
./build/test/stun_fuzz -max_total_time=60
```

[pktc]: https://github.com/davidlwesten/pktc

### Using libstun

A parent project pulls libstun in with FetchContent and links the
namespaced target:

```cmake
include(FetchContent)

FetchContent_Declare(stun
  GIT_REPOSITORY https://github.com/davidlwesten/libstun.git
  GIT_TAG <commit>)
FetchContent_MakeAvailable(stun)

target_link_libraries(app PRIVATE stun::stun)
```

Pin `GIT_TAG` to a commit. The examples and tests aren't built when
libstun is part of another project, and the headers need only C11, even
though building the library needs C23.

## License

MIT, see [LICENSE](LICENSE).

`lib/wire/stun_crc32.h` comes from Stephan Brumme's CRC-32 code and keeps
its zlib license notice, which has to stay with the source.

`lib/hmac_sha1.c` comes from RFC 6234's sample SHA-1 and HMAC code and
keeps its BSD license notice, which has to be passed on with it, in
source or binary form.
