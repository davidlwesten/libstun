// Classifies the NAT in front of us:
//
//   stun-nat stun.example.org                       one server
//   stun-nat stun1.example.org stun2.example.org    two servers
//   stun-nat -4 stun1.example.org stun2.example.org IPv4 only
//   stun-nat -6 stun1.example.org                   IPv6 only
//
// With one server it can only report the address the server sees us at. With
// two, it sends a Binding request to each over the same socket, so the source
// address and port stay the same, and compares how the two servers saw us:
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

// host, host:port, [host] or [host]:port, port 3478 unless given
typedef struct server {
  char host[256];
  char port[32];
} server_t;

static void parse_server(char const *argument, server_t *server) {
  snprintf(server->port, sizeof(server->port), "3478");

  char const *host_start = argument;
  char const *host_end = argument + strlen(argument);
  if (argument[0] == '[') {
    char const *bracket = strchr(argument, ']');
    if (!bracket) {
      fprintf(stderr, "%s: unterminated '['\n", argument);
      exit(EXIT_FAILURE);
    }
    host_start++;
    host_end = bracket;
    if (bracket[1] == ':') {
      snprintf(server->port, sizeof(server->port), "%s", bracket + 2);
    }
  } else {
    char const *colon = strchr(argument, ':');
    // more than one colon: a bare IPv6 address
    if (colon && strchr(colon + 1, ':') == nullptr) {
      host_end = colon;
      snprintf(server->port, sizeof(server->port), "%s", colon + 1);
    }
  }

  snprintf(server->host, sizeof(server->host), "%.*s",
           (int)(host_end - host_start), host_start);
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

/// One server we asked: the agent talking to it, where its datagrams go and
/// what it answered
typedef struct probe {
  server_t server;
  stun_agent_t *agent;
  stun_transaction_t transaction;
  /// The request's bytes, borrowed by the agent until its last event
  uint8_t buffer[256];
  struct sockaddr_storage peer;
  socklen_t peer_length;
  /// True while the request is in flight
  bool running;
  /// True if the server answered with a mapped address
  bool answered;
  stun_socket_address_t mapped;
  /// An ERROR-CODE, if the server answered with an error
  uint16_t error_code;
} probe_t;

// what the server thinks our address is, and its error code if it has one
static void record_response(stun_message_t const *message, probe_t *probe) {
  probe->running = false;

  for (auto next = stun_attribute_next(message->attributes); next.has_value;
       next = stun_attribute_next(message->attributes)) {
    if (next.value.type == STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS) {
      probe->mapped = next.value.xor_mapped_address;
      probe->answered = true;
    } else if (next.value.type == STUN_ATTRIBUTE_ERROR_CODE) {
      probe->error_code = next.value.error_code;
    }
  }
}

// poll one agent, sending whatever it wants to send, until it has an answer,
// a failure, or a deadline to wait for; the probe has to be running
static stun_event_t drain(probe_t const *probe, int fd) {
  for (;;) {
    auto const event = stun_agent_poll(probe->agent, now());
    if (event.type != STUN_EVENT_SEND) {
      return event;
    }

    // if it doesn't go out, the retransmission is already scheduled
    sendto(fd, event.send.data, event.send.size, 0,
           (struct sockaddr const *)&probe->peer, probe->peer_length);
  }
}

// wait for a datagram until the earliest deadline and hand it to every agent
// still waiting; each one picks its own response out by transaction ID
static void
receive(int fd, size_t count, probe_t probes[count], stun_time_ms_t deadline) {
  fd_set readable;
  FD_ZERO(&readable);
  FD_SET(fd, &readable);

  // select wants a timeval, the deadline is in milliseconds
  auto const current = now();
  auto const remaining = deadline > current ? deadline - current : 0;
  struct timeval wait = {.tv_sec = (time_t)(remaining / 1000),
                         .tv_usec = (suseconds_t)(remaining % 1000) * 1000};

  int const ready = select(fd + 1, &readable, nullptr, nullptr, &wait);
  if (ready == -1) {
    perror("select");
    exit(EXIT_FAILURE);
  }
  if (ready == 0) {
    // the deadline passed
    return;
  }

  static uint8_t data[1500];
  ssize_t const size = recv(fd, data, sizeof(data), 0);
  if (size == -1) {
    perror("recv");
    return;
  }

  for (size_t i = 0; i < count; i++) {
    if (probes[i].running) {
      stun_agent_on_datagram(probes[i].agent, (size_t)size, data);
    }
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
  if (probe->answered) {
    printf("%s saw us at ", label);
    print_address(&probe->mapped);
  } else if (probe->error_code != 0) {
    fprintf(stderr, "%s answered with error %u\n", label, probe->error_code);
  } else {
    fprintf(stderr, "%s didn't answer\n", label);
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

  for (size_t i = 0; i < count; i++) {
    probes[i].server = servers[i];
    probes[i].peer = endpoints[i].address;
    probes[i].peer_length = endpoints[i].length;

    probes[i].agent = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
    if (!probes[i].agent) {
      fprintf(stderr, "out of memory\n");
      exit(EXIT_FAILURE);
    }

    stun_transaction_init(&probes[i].transaction,
                          (stun_view_t){.size = sizeof(probes[i].buffer),
                                        .data = probes[i].buffer},
                          nullptr);
    auto const result =
        stun_agent_request(probes[i].agent, &probes[i].transaction,
                           STUN_METHOD_BINDING, 0, nullptr);
    if (result != STUN_RESULT_OK) {
      fprintf(stderr, "stun_agent_request: %s\n", result_name(result));
      exit(EXIT_FAILURE);
    }

    probes[i].running = true;
  }

  // drain both agents, then wait for a datagram or the earliest deadline
  while (probes[0].running || probes[1].running) {
    stun_optional_time_ms_t deadline = {.has_value = false};

    for (size_t i = 0; i < count; i++) {
      if (!probes[i].running) {
        continue;
      }

      auto const event = drain(&probes[i], fd);
      switch (event.type) {
      case STUN_EVENT_RESPONSE:
        record_response(&event.response.message, &probes[i]);
        break;
      case STUN_EVENT_FAILURE:
        probes[i].running = false;
        break;
      case STUN_EVENT_TIMEOUT:
        if (event.timeout.deadline.has_value &&
            (!deadline.has_value ||
             event.timeout.deadline.value < deadline.value)) {
          deadline = event.timeout.deadline;
        }
        break;
      default:
        // a Binding request has no use for indications
        break;
      }
    }

    // only a probe that is still running produces a deadline, so an empty
    // one means there is nothing left to wait for
    if (deadline.has_value) {
      receive(fd, count, probes, deadline.value);
    }
  }

  int const status = verdict(count, probes) ? EXIT_SUCCESS : EXIT_FAILURE;

  for (size_t i = 0; i < count; i++) {
    stun_agent_end(probes[i].agent);
  }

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
