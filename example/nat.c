// Classifies the NAT in front of us:
//
//   stun-nat stun.example.org                       one server
//   stun-nat stun1.example.org stun2.example.org    two servers
//   stun-nat -4 stun1.example.org stun2.example.org IPv4 only
//   stun-nat -6 stun1.example.org                   IPv6 only
//
// With one server it reports the address that server sees us at. With
// two it asks both over the one socket, so the requests share a source
// address and port, and says how the two answers differ.
//
// Without -4 or -6 the address family is the first server's first
// resolved address, and the second server has to have that family too.

#include "common.h"

#include <byo/stun/stun.h>

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/// one server we asked: where its datagrams go and what it answered
typedef struct probe {
  server_t server;
  stun_transaction_t transaction;
  /// how requests to the server are retransmitted
  stun_retransmit_config_t retransmit;
  /// the request's bytes, borrowed by the agent until its last event
  uint8_t buffer[256];
  struct sockaddr_storage peer;
  socklen_t peer_length;
  /// true while the request is in flight
  bool running;
  /// true once a response arrived
  bool responded;
  /// what it said, once it arrived
  binding_answer_t answer;
} probe_t;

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
    probe->running = false;
    probe->responded = true;
    probe->answer = read_binding_answer(&event->response.message,
                                        event->response.attributes);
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

// whether a server answered with the address it sees us at
static bool answered(probe_t const *probe) {
  return probe->responded && !probe->answer.has_unknown &&
         probe->answer.has_mapped;
}

// what one server answered, label says which one
static void report(probe_t const *probe, char const *label) {
  if (!probe->responded) {
    fprintf(stderr, "no usable answer from %s\n", label);
  } else if (probe->answer.has_unknown) {
    fprintf(stderr,
            "%s's answer has a comprehension-required attribute it doesn't "
            "know: 0x%04X\n",
            label, probe->answer.unknown_type);
  } else if (answered(probe)) {
    printf("%s saw us at ", label);
    print_address(stdout, &probe->answer.mapped);
  } else if (!probe->answer.success && probe->answer.error_code != 0) {
    fprintf(stderr, "%s answered with error %u\n", label,
            probe->answer.error_code);
  } else if (probe->answer.success) {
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

    if (!answered(&probes[0])) {
      return false;
    }

    printf("give a second STUN server to classify the NAT's type\n");
    return true;
  }

  report(&probes[0], probes[0].server.host);
  report(&probes[1], probes[1].server.host);

  if (!answered(&probes[0]) || !answered(&probes[1])) {
    printf("both servers have to answer to classify the NAT\n");
    return false;
  }

  stun_socket_address_t const *const one = &probes[0].answer.mapped;
  stun_socket_address_t const *const other = &probes[1].answer.mapped;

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
    probes[i].retransmit = (stun_retransmit_config_t){
        .rto = STUN_RETRANSMIT_DEFAULT_RTO,
        .attempts = STUN_RETRANSMIT_DEFAULT_ATTEMPTS,
        .last_wait = STUN_RETRANSMIT_DEFAULT_LAST_WAIT,
    };

    auto const body =
        stun_transaction_init(&probes[i].transaction,
                              (stun_view_t){.size = sizeof(probes[i].buffer),
                                            .data = probes[i].buffer},
                              &probes[i]);
    auto const result =
        stun_agent_request(agent, &probes[i].transaction, STUN_METHOD_BINDING,
                           &probes[i].retransmit, (stun_const_view_t){}, &body);
    if (result != STUN_RESULT_OK) {
      fprintf(stderr, "stun_agent_request: %s\n", result_name(result));
      exit(EXIT_FAILURE);
    }

    probes[i].running = true;
  }

  while (probes[0].running || probes[1].running) {
    static uint8_t data[MAX_DATAGRAM_SIZE];
    size_t size;
    if (wait_readable(fd, stun_agent_deadline(agent)) &&
        read_datagram(fd, sizeof(data), data, &size)) {
      auto const event = stun_agent_receive(
          agent, (stun_const_view_t){.size = size, .data = data});
      if (event.has_value) {
        handle_event(&event.value, fd);
      }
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
  endpoints[0] = resolve(&servers[0], family, true);

  family = endpoints[0].address.ss_family;

  if (argc == 2) {
    endpoints[1] = resolve(&servers[1], family, true);
  }

  // both requests go over this one socket, and it stays unbound until
  // the first goes out: the kernel picks the source address and port
  // of the route to the server
  int const fd = udp_socket(family);

  int const status = classify(fd, (size_t)argc, servers, endpoints);

  close(fd);

  return status;
}
