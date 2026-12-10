# libstun

[![CI](https://github.com/davidlwesten/libstun/actions/workflows/ci.yml/badge.svg)](https://github.com/davidlwesten/libstun/actions/workflows/ci.yml)

A library for Session Traversal Utilities for NAT ([RFC 8489]), written in
C23.

STUN lets a host behind a NAT ask a server on the other side which address
and port its packets come from. Any STUN agent can be the client in one
exchange and the server in the next, and this library is meant to be either.
So far it takes the client's role: it builds requests, retransmits them and
tells the application how the server answered.

It sends Binding requests over UDP and reports the mapped address.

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

The application makes requests, then receives datagrams and polls until
`STUN_EVENT_TIMEOUT`. Both receiving a datagram and polling give events;
handle them through one function:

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
// its transaction and buffer are borrowed until the poll after the one that
// returned its SEND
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

void handle_event(stun_event_t event) {
  switch (event.type) {
  case STUN_EVENT_SEND: {
    auto *p = (peer_t *)event.send.transaction->ctx;
    auto const message = event.send.transaction->message;
    sendto(socket, message.data, message.size, 0,
           (struct sockaddr const *)&p->address, p->length);
    break;
  }
  case STUN_EVENT_RESPONSE: {
    // a success or error response to event.response.transaction
    auto const message = &event.response.message;
    for (auto next = stun_attribute_next(message->attributes); next.has_value;
         next = stun_attribute_next(message->attributes)) {
      if (next.value.type == STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS) {
        // the server sees us at next.value.xor_mapped_address
      }
    }
    break;
  }
  case STUN_EVENT_FAILURE:
    // event.failure.transaction timed out or got an unusable answer
    break;
  case STUN_EVENT_INDICATION:
    // the server sent event.indication.message
  case STUN_EVENT_TIMEOUT:
    break;
  default:
    break;
  }
}

while (running) {
  // drain the socket
  uint8_t data[1500];
  ssize_t size;
  while ((size = recv(socket, data, sizeof(data), MSG_DONTWAIT)) >= 0) {
    auto const received = stun_agent_receive(agent, (size_t)size, data);
    if (received.has_value) {
      handle_event(received.value);
    }
  }

  // poll until TIMEOUT
  stun_event_t event;
  do {
    event = stun_agent_poll(agent, now_ms());
    handle_event(event);
  } while (event.type != STUN_EVENT_TIMEOUT);

  // wait for a datagram or until the deadline from the last TIMEOUT
}

stun_agent_end(agent);
```

Requests go out right away, and each is retransmitted as RFC 8489 has it
until it's answered or fails 39.5 s after it was first sent.

`example/` has a complete client using a UDP socket and `poll`.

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
./build/example/stunc stun.example.org
./build/example/stunc 192.0.2.1:3478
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

## License

MIT, see [LICENSE](LICENSE).

`lib/crc32.c` comes from RFC 1952's sample CRC code and keeps that RFC's
copyright notice, which has to be passed on with it.
