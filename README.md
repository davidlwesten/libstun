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

The application makes requests, then waits, receives datagrams and polls.
Both receiving a datagram and polling give events; handle them through one
function:

```c
// where a transaction goes: the application's own peer struct
typedef struct peer {
  struct sockaddr_storage address;
  socklen_t length;
} peer_t;

// fill_random writes cryptographically secure random bytes, e.g. with
// getrandom or arc4random_buf
stun_agent_t *agent =
    stun_agent_begin((stun_config_t){.rng = {.fill = fill_random}});

peer_t peer = {/* resolve the server's address into it */};

// initialize the transaction, binding it to a buffer and a caller context.
// Re-initialize before each reuse to get the whole buffer back.
stun_transaction_t transaction;
uint8_t buffer[256];
stun_transaction_init(&transaction,
                      (stun_view_t){.size = sizeof(buffer), .data = buffer},
                      &peer);

// with the attributes to send, in order; none here
stun_result_t const result = stun_agent_request(
    agent, &transaction, STUN_METHOD_BINDING, 0, nullptr);
if (result != STUN_RESULT_OK) {
  // handle result: STUN_RESULT_INVALID, STUN_RESULT_NO_SPACE, STUN_RESULT_CALLBACK
}

// or send an indication, which gets no answer and is never retransmitted:
// its transaction and buffer are the application's again once its SEND has
// been sent
stun_transaction_t indication_transaction;
uint8_t indication_buffer[256];
stun_transaction_init(&indication_transaction,
                      (stun_view_t){.size = sizeof(indication_buffer),
                                    .data = indication_buffer},
                      &peer);
stun_result_t const indication_result = stun_agent_indication(
    agent, &indication_transaction, STUN_METHOD_BINDING, 0, nullptr);
if (indication_result != STUN_RESULT_OK) {
  // handle result
}

void handle_event(stun_event_t const *event) {
  switch (event->type) {
  case STUN_EVENT_SEND: {
    auto *p = (peer_t *)event->send.transaction->ctx;
    auto const message = event->send.transaction->message;
    sendto(socket, message.data, message.size, 0,
           (struct sockaddr const *)&p->address, p->length);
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
    // event->failure.transaction timed out or got an unusable answer
    break;
  case STUN_EVENT_INDICATION:
    // the server sent event->indication.message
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

Requests go out right away, and each is retransmitted as RFC 8489 has it
until it's answered or fails 39.5 s after it was first sent.

`example/` has a complete client using a UDP socket and `poll`.

### Answering requests

The agent passes on the requests it receives, and the application answers
them. An answer comes out as a SEND like any other message, so its
transaction's `ctx` says where it goes:

```c
case STUN_EVENT_REQUEST: {
  // client is the peer_t that recvfrom filled in
  stun_attribute_t const mapped = {
      .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
      .xor_mapped_address = {/* the client's address and port */},
  };
  stun_transaction_init(&answer,
                        (stun_view_t){.size = sizeof(answer_buffer),
                                      .data = answer_buffer},
                        &client);
  stun_result_t const answered = stun_agent_success_response(
      agent, &answer, &event->request.message, 1, &mapped);
  if (answered != STUN_RESULT_OK) {
    // handle answered
  }
  break;
}
```

An answer's transaction, buffer and peer are in use until its SEND has
been sent. The loop above can receive several requests before it polls,
so there each answer needs its own. A server that polls after every
datagram can reuse the same ones, as `example/server.c` does.

To answer later, keep the client's address and a copy of
`event->request.message`.

## Building

libstun needs a C23 compiler and CMake 3.23 or newer to build, or CMake 3.28
with the tests. Applications only need C11 to include `byo/stun/stun.h`. CI builds with GCC 14 and Clang 20.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build
```

The tests download [Unity] and run with AddressSanitizer and
UndefinedBehaviorSanitizer. Without network access,
`-DFETCHCONTENT_TRY_FIND_PACKAGE_MODE=ALWAYS` uses an installed Unity instead.

[Unity]: https://github.com/ThrowTheSwitch/Unity

The wire format is generated from `lib/stun.pkt` by [pktc], along with a
libFuzzer harness for it. To build and run the harness (clang only):

```sh
cmake -S . -B build -DCMAKE_C_COMPILER=clang -DSTUN_BUILD_FUZZER=ON
cmake --build build
./build/test/stun_fuzz -max_total_time=60
```

[pktc]: https://github.com/davidlwesten/pktc

The example client takes the server's address or hostname, with an optional
port:

```sh
./build/example/stun-client stun.example.org
./build/example/stun-client 192.0.2.1:3478
```

The second example classifies the NAT in front of us. With one server it
reports the mapped address, with two it asks both over the same socket and
compares what they saw, the way RFC 3489 does. `-4` and `-6` pick the address
family, without either it follows the servers:

```sh
./build/example/stun-nat stun.example.org
./build/example/stun-nat -4 stun1.example.org stun2.example.org
./build/example/stun-nat -6 '[2001:db8::1]:13478'
```

The third example is a server that answers every Binding request with the
address it came from, on port 3478 by default:

```sh
./build/example/stun-server
./build/example/stun-server 34780
```

## License

MIT, see [LICENSE](LICENSE).

`lib/crc32.c` comes from RFC 1952's sample CRC code and keeps that RFC's
copyright notice, which has to be passed on with it.
