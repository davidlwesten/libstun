// Classifies the NAT in front of us:
//
//   stun-nat stun.example.org                       one server
//   stun-nat stun1.example.org stun2.example.org    two servers
//   stun-nat -4 stun1.example.org stun2.example.org IPv4 only
//   stun-nat -6 stun1.example.org                   IPv6 only
//
// With one server it can only report the address the server sees us at. With
// two, it sends a Binding request to each over the same socket through one
// agent, so the source address and port stay the same, and compares how the
// two servers saw us:
//
//   different addresses           symmetric NAT
//   same address, different ports address-dependent mapping
//   same address and port         endpoint-independent mapping (cone NAT)
//
// This is the mapping behavior of RFC 3489. Telling a full cone from a
// restricted cone needs a filtering test on top, which this doesn't do.
//
// Without -4 or -6 the address family follows the first server's first
// resolved address, and the second server has to have that family too.

#include "server.h"

#include <byo/stun/stun.h>

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <getopt.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static stun_time_ms_t now() {
  struct timespec ts = {};
  [[maybe_unused]] int const result = clock_gettime(CLOCK_MONOTONIC, &ts);
  assert(result == 0);
  return (stun_time_ms_t)ts.tv_sec * 1000 +
         (stun_time_ms_t)ts.tv_nsec / 1000000;
}

static char const *result_name(stun_result_t e) {
  switch (e) {
  case STUN_RESULT_OK:
    return "ok";
  case STUN_RESULT_INVALID:
    return "invalid";
  case STUN_RESULT_NO_SPACE:
    return "no space";
  case STUN_RESULT_CALLBACK:
    return "callback failed";
  }
  return "unknown";
}

static bool fill(void * /*ctx*/, size_t size, uint8_t data[]) {
  size_t filled = 0;
  while (filled < size) {
    ssize_t const result = getrandom(data + filled, size - filled, 0);
    if (result < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    filled += (size_t)result;
  }
  return true;
}

// one server's address to send to, copied out of getaddrinfo's list
typedef struct endpoint {
  struct sockaddr_storage address;
  socklen_t length;
} endpoint_t;

// resolve a server and return one of its addresses, the first one if the
// family isn't pinned
static endpoint_t resolve(server_t const *server, int family) {
  struct addrinfo const hints = {
      .ai_family = family,
      .ai_socktype = SOCK_DGRAM,
      .ai_flags = AI_NUMERICSERV | AI_ADDRCONFIG,
  };
  struct addrinfo *addresses = nullptr;
  int const error = getaddrinfo(server->host, server->port, &hints, &addresses);
  if (error != 0) {
    fprintf(stderr, "%s: %s\n", server->host, gai_strerror(error));
    exit(EXIT_FAILURE);
  }

  struct addrinfo *chosen = addresses;
  if (family != AF_UNSPEC) {
    for (; chosen; chosen = chosen->ai_next) {
      if (chosen->ai_family == family) {
        break;
      }
    }
    if (!chosen) {
      fprintf(stderr, "%s: no %s address\n", server->host,
              family == AF_INET ? "IPv4" : "IPv6");
      exit(EXIT_FAILURE);
    }
  }

  endpoint_t resolved = {};
  memcpy(&resolved.address, chosen->ai_addr, chosen->ai_addrlen);
  resolved.length = (socklen_t)chosen->ai_addrlen;

  freeaddrinfo(addresses);

  return resolved;
}

/// One server we asked: where its datagrams go and what it answered
typedef struct probe {
  server_t server;
  stun_transaction_t transaction;
  /// The request's bytes, borrowed by the agent until its last event
  uint8_t buffer[256];
  struct sockaddr_storage peer;
  socklen_t peer_length;
  /// True while the request is in flight
  bool running;
  /// True once a response arrived
  bool responded;
  /// True if the response was a success class
  bool success;
  /// True if the server answered with a mapped address in a success
  bool answered;
  stun_socket_address_t mapped;
  /// An ERROR-CODE, if the server answered with an error
  uint16_t error_code;
  /// True if the answer had a comprehension-required attribute we don't know
  bool has_unknown_required;
  /// Its type, if has_unknown_required
  uint16_t unknown_required_type;
} probe_t;

// what the server thinks our address is, and its error code if it has one
static void record_response(stun_message_t const *message,
                            stun_attribute_iterator_t *attributes,
                            probe_t *probe) {
  probe->running = false;
  probe->responded = true;
  probe->success = message->message_class == STUN_CLASS_SUCCESS;

  // read every attribute before deciding, since an unknown comprehension-
  // required type can come after XOR-MAPPED-ADDRESS
  for (auto next = stun_attribute_next(attributes); next.has_value;
       next = stun_attribute_next(attributes)) {
    if (next.value.type == STUN_ATTRIBUTE_UNKNOWN &&
        next.value.unknown.required) {
      probe->has_unknown_required = true;
      probe->unknown_required_type = next.value.unknown.wire_type;
    } else if (next.value.type == STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS &&
               probe->success) {
      probe->mapped = next.value.xor_mapped_address;
      probe->answered = true;
    } else if (next.value.type == STUN_ATTRIBUTE_ERROR_CODE) {
      probe->error_code = next.value.error_code;
    }
  }

  // a probe whose answer has an unknown comprehension-required type is not
  // answered, even if it also carried XOR-MAPPED-ADDRESS
  if (probe->has_unknown_required) {
    probe->answered = false;
  }
}

// handle an event from either poll or receive
static void handle_event(stun_event_t const *event, int fd) {
  switch (event->type) {
  case STUN_EVENT_SEND: {
    probe_t *const probe = (probe_t *)event->send.transaction->ctx;
    auto const message = event->send.transaction->message;
    sendto(fd, message.data, message.size, 0,
           (struct sockaddr const *)&probe->peer, probe->peer_length);
    break;
  }
  case STUN_EVENT_RESPONSE: {
    probe_t *const probe = (probe_t *)event->response.transaction->ctx;
    record_response(&event->response.message, event->response.attributes,
                    probe);
    break;
  }
  case STUN_EVENT_FAILURE: {
    probe_t *const probe = (probe_t *)event->failure.transaction->ctx;
    probe->running = false;
    break;
  }
  default:
    break;
  }
}

static void wait_readable(int fd, stun_optional_time_ms_t deadline) {
  fd_set readable;
  FD_ZERO(&readable);
  FD_SET(fd, &readable);

  struct timeval tv = {};
  struct timeval *timeout = &tv;
  if (deadline.has_value) {
    auto const current = now();
    auto const remaining =
        deadline.value > current ? deadline.value - current : 0;
    tv.tv_sec = (time_t)(remaining / 1000);
    tv.tv_usec = (suseconds_t)(remaining % 1000) * 1000;
  } else {
    timeout = nullptr;
  }

  int const ready = select(fd + 1, &readable, nullptr, nullptr, timeout);
  if (ready == -1 && errno != EINTR) {
    perror("select");
    exit(EXIT_FAILURE);
  }
}

static void print_address(stun_socket_address_t const *address) {
  static uint8_t const v4_mapped[12] = {[10] = 0xFF, 0xFF};
  char text[INET6_ADDRSTRLEN];

  if (memcmp(address->ip.addr, v4_mapped, sizeof(v4_mapped)) == 0) {
    inet_ntop(AF_INET, address->ip.addr + 12, text, sizeof(text));
    printf("%s:%u\n", text, address->port);
  } else {
    inet_ntop(AF_INET6, address->ip.addr, text, sizeof(text));
    printf("[%s]:%u\n", text, address->port);
  }
}

// what one server answered, label says which one
static void report(probe_t const *probe, char const *label) {
  if (!probe->responded) {
    fprintf(stderr, "no usable answer from %s\n", label);
  } else if (probe->has_unknown_required) {
    fprintf(stderr,
            "%s's answer has a comprehension-required attribute it doesn't "
            "know: 0x%04X\n",
            label, probe->unknown_required_type);
  } else if (probe->answered) {
    printf("%s saw us at ", label);
    print_address(&probe->mapped);
  } else if (!probe->success && probe->error_code != 0) {
    fprintf(stderr, "%s answered with error %u\n", label, probe->error_code);
  } else if (probe->success) {
    fprintf(stderr, "%s answered without an address\n", label);
  } else {
    fprintf(stderr, "%s answered without an error code\n", label);
  }
}

static void usage(char const *program) {
  fprintf(stderr, "usage: %s [-4 | -6] <server> [server]\n", program);
  fprintf(stderr, "       server is host[:port] or [host][:port], port 3478 by "
                  "default\n");
}

// what the servers' answers say about the NAT, whether we could tell
static bool verdict(size_t count, probe_t const probes[count]) {
  if (count == 1) {
    report(&probes[0], "the server");

    if (!probes[0].answered) {
      return false;
    }

    printf("give a second STUN server to classify the NAT's type\n");
    return true;
  }

  report(&probes[0], probes[0].server.host);
  report(&probes[1], probes[1].server.host);

  if (!probes[0].answered || !probes[1].answered) {
    printf("both servers have to answer to classify the NAT\n");
    return false;
  }

  stun_socket_address_t const *const one = &probes[0].mapped;
  stun_socket_address_t const *const other = &probes[1].mapped;

  if (memcmp(one->ip.addr, other->ip.addr, sizeof(one->ip.addr)) != 0) {
    printf("the servers saw different addresses: symmetric NAT\n");
  } else if (one->port != other->port) {
    printf("the servers saw the same address at different ports: "
           "address-dependent mapping\n");
  } else {
    printf("the servers saw the same address and port: "
           "endpoint-independent mapping (cone NAT)\n");
  }

  return true;
}

// ask the servers and compare what they saw
static int classify(int fd,
                    size_t count,
                    server_t const servers[],
                    endpoint_t const endpoints[]) {
  probe_t probes[2] = {};

  stun_agent_t *const agent =
      stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  if (!agent) {
    fprintf(stderr, "out of memory\n");
    exit(EXIT_FAILURE);
  }

  for (size_t i = 0; i < count; i++) {
    probes[i].server = servers[i];
    probes[i].peer = endpoints[i].address;
    probes[i].peer_length = endpoints[i].length;

    stun_transaction_init(&probes[i].transaction,
                          (stun_view_t){.size = sizeof(probes[i].buffer),
                                        .data = probes[i].buffer},
                          &probes[i]);
    auto const result =
        stun_agent_request(agent, &probes[i].transaction, STUN_METHOD_BINDING,
                           (stun_const_view_t){}, 0, nullptr);
    if (result != STUN_RESULT_OK) {
      fprintf(stderr, "stun_agent_request: %s\n", result_name(result));
      exit(EXIT_FAILURE);
    }

    probes[i].running = true;
  }

  while (probes[0].running || probes[1].running) {
    wait_readable(fd, stun_agent_deadline(agent));

    static uint8_t data[1500];
    ssize_t size;
    while ((size = recv(fd, data, sizeof(data), MSG_DONTWAIT)) >= 0) {
      auto const event = stun_agent_receive(
          agent, (stun_const_view_t){.size = (size_t)size, .data = data});
      if (event.has_value) {
        handle_event(&event.value, fd);
      }
    }

    if (size == -1 && errno != EAGAIN && errno != EWOULDBLOCK &&
        errno != EINTR) {
      perror("recv");
    }

    stun_optional_event_t event;
    while ((event = stun_agent_poll(agent, now())).has_value) {
      handle_event(&event.value, fd);
    }
  }

  int const status = verdict(count, probes) ? EXIT_SUCCESS : EXIT_FAILURE;

  stun_agent_end(agent);

  return status;
}

int main(int argc, char *argv[]) {
  char const *const program = argv[0];
  int family = AF_UNSPEC;
  int option;
  while ((option = getopt(argc, argv, "46")) != -1) {
    switch (option) {
    case '4':
      family = AF_INET;
      break;
    case '6':
      family = AF_INET6;
      break;
    default:
      usage(program);
      return EXIT_FAILURE;
    }
  }

  argc -= optind;
  argv += optind;

  if (argc < 1 || argc > 2) {
    usage(program);
    return EXIT_FAILURE;
  }

  server_t servers[2] = {};
  parse_server(argv[0], &servers[0]);

  if (argc == 2) {
    parse_server(argv[1], &servers[1]);
  }

  endpoint_t endpoints[2] = {};
  endpoints[0] = resolve(&servers[0], family);

  family = endpoints[0].address.ss_family;

  if (argc == 2) {
    endpoints[1] = resolve(&servers[1], family);
  }

  // one socket for both servers, so the requests share a source address and
  // port, which is what the comparison is about. It stays unbound until the
  // first request goes out, so the kernel picks the source address of the
  // route to the server.
  int const fd = socket(family, SOCK_DGRAM, 0);
  if (fd == -1) {
    perror("socket");
    return EXIT_FAILURE;
  }

  int const status = classify(fd, (size_t)argc, servers, endpoints);

  close(fd);

  return status;
}
