// Answers every Binding request with the address it came from. With
// credentials, a request only gets an answer once its MESSAGE-INTEGRITY
// checks:
//
//   stun-server
//   stun-server 34780
//   stun-server -u user -p password

#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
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

typedef struct app {
  stun_agent_t *agent;
  /// the server role, once its key function is set: without credentials
  /// there is none, and requests come and are answered unsigned
  stun_auth_server_t server;
  /// the last checked request, kept to answer it from
  stun_auth_check_t check;
  int socket;
  /// the peer a received datagram came from, for its answer's ctx
  struct sockaddr_in6 peer;
  /// the one transaction and its buffer, enough since each answer is sent
  /// before the next datagram is received
  stun_transaction_t transaction;
  uint8_t buffer[256];
  /// the username requests have to carry, null without credentials
  char const *username;
  /// the password requests are checked with and answers signed by, null
  /// without credentials
  char const *password;
} app_t;

static void usage(char const *program) {
  fprintf(stderr, "usage: %s [-u user -p password] [port]\n", program);
  fprintf(stderr,
          "       the password is used as given, so it must already be\n"
          "       OpaqueString-prepared, which ASCII passwords are\n");
}

// the server role: requests have to carry the username given on the
// command line, checked and answered with that password; any other
// username gets an empty key, which means none
static stun_const_view_t server_key(void *ctx, stun_const_view_t name) {
  app_t const *app = ctx;
  if (name.size == strlen(app->username) &&
      memcmp(name.data, app->username, name.size) == 0) {
    return (stun_const_view_t){.size = strlen(app->password),
                               .data = (uint8_t const *)app->password};
  }

  return (stun_const_view_t){};
}

// handle an event from either poll or receive
static void handle_event(stun_event_t const *event, app_t *app) {
  switch (event->type) {
  case STUN_EVENT_REQUEST: {
    // RFC 8489 drops a request for a method this server doesn't do,
    // rejected or not
    if (event->request.message.method != STUN_METHOD_BINDING) {
      break;
    }

    // with credentials the request has to pass the checks: the filter's
    // answer needs the key that checked it, and a rejected request gets
    // the error it was rejected for, unsigned
    stun_auth_request_t request = {
        .message = event->request.message,
        .attributes = event->request.attributes,
    };
    if (app->server.key) {
      app->check = stun_auth_server_check(&app->server, &event->request.message,
                                          event->request.attributes);
      if (!app->check.accepted) {
        stun_transaction_init(
            &app->transaction,
            (stun_view_t){.size = sizeof(app->buffer), .data = app->buffer},
            &app->peer);

        auto const result = stun_auth_server_reject(
            app->agent, &app->transaction, &app->check.reject);
        if (result != STUN_RESULT_OK) {
          fprintf(stderr, "stun_auth_server_reject: %s\n", result_name(result));
        }
        break;
      }

      request = app->check.request;
    }

    stun_transaction_init(
        &app->transaction,
        (stun_view_t){.size = sizeof(app->buffer), .data = app->buffer},
        &app->peer);

    stun_result_t result;
    char const *call;
    if (event->request.message.unknown.count > 0) {
      stun_attribute_t const attrs[] = {
          {
              .type = STUN_ATTRIBUTE_ERROR_CODE,
              .error_code = STUN_ERROR_CODE_UNKNOWN_ATTRIBUTE,
          },
          {
              .type = STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES,
              .unknown_attributes = event->request.message.unknown,
          },
      };
      call = "stun_auth_server_error_response";
      result = stun_auth_server_error_response(app->agent, &app->transaction,
                                               &request, 2, attrs);
    } else {
      stun_attribute_t attribute = {
          .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
          .xor_mapped_address = {.port = ntohs(app->peer.sin6_port)},
      };
      memcpy(attribute.xor_mapped_address.ip.addr, app->peer.sin6_addr.s6_addr,
             sizeof(attribute.xor_mapped_address.ip.addr));
      call = "stun_auth_server_success_response";
      result = stun_auth_server_success_response(app->agent, &app->transaction,
                                                 &request, 1, &attribute);
    }

    if (result != STUN_RESULT_OK) {
      fprintf(stderr, "%s: %s\n", call, result_name(result));
    }
    break;
  }
  case STUN_EVENT_SEND: {
    struct sockaddr_in6 const *peer = event->send.transaction->ctx;
    if (sendto(app->socket, event->send.transaction->message.data,
               event->send.transaction->message.size, 0,
               (struct sockaddr const *)peer, sizeof(*peer)) == -1) {
      perror("sendto");
    }
    break;
  }
  default:
    break;
  }
}

int main(int argc, char *argv[]) {
  char const *user = nullptr;
  char const *password = nullptr;
  int opt;
  while ((opt = getopt(argc, argv, "u:p:")) != -1) {
    switch (opt) {
    case 'u':
      user = optarg;
      break;
    case 'p':
      password = optarg;
      break;
    default:
      usage(argv[0]);
      return EXIT_FAILURE;
    }
  }

  if ((user == nullptr) != (password == nullptr)) {
    usage(argv[0]);
    return EXIT_FAILURE;
  }

  if (argc - optind > 1) {
    usage(argv[0]);
    return EXIT_FAILURE;
  }

  char const *service = optind < argc ? argv[optind] : "3478";
  struct addrinfo const hints = {
      .ai_family = AF_INET6,
      .ai_socktype = SOCK_DGRAM,
      .ai_flags = AI_PASSIVE | AI_NUMERICSERV,
  };
  struct addrinfo *addresses = nullptr;
  int const error = getaddrinfo(nullptr, service, &hints, &addresses);
  if (error != 0) {
    fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(error));
    return EXIT_FAILURE;
  }

  int const fd = socket(addresses->ai_family, addresses->ai_socktype,
                        addresses->ai_protocol);
  if (fd == -1) {
    perror("socket");
    freeaddrinfo(addresses);
    return EXIT_FAILURE;
  }

  // serve both families on the one IPv6 socket
  int const v6only = 0;
  if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) ==
      -1) {
    perror("IPV6_V6ONLY");
    close(fd);
    freeaddrinfo(addresses);
    return EXIT_FAILURE;
  }

  if (bind(fd, addresses->ai_addr, addresses->ai_addrlen) == -1) {
    perror("bind");
    close(fd);
    freeaddrinfo(addresses);
    return EXIT_FAILURE;
  }
  freeaddrinfo(addresses);

  // tell the caller which port we got, so port 0 picks a free one
  struct sockaddr_in6 bound = {};
  socklen_t bound_length = sizeof(bound);
  if (getsockname(fd, (struct sockaddr *)&bound, &bound_length) == -1) {
    perror("getsockname");
    close(fd);
    return EXIT_FAILURE;
  }
  printf("listening on port %u\n", ntohs(bound.sin6_port));
  fflush(stdout);

  stun_agent_t *const agent =
      stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  if (!agent) {
    fprintf(stderr, "out of memory\n");
    close(fd);
    return EXIT_FAILURE;
  }

  app_t app = {
      .agent = agent,
      .socket = fd,
      .username = user,
      .password = password,
  };

  // without a password there's no server role, and requests are answered
  // as they come
  if (password != nullptr) {
    app.server = (stun_auth_server_t){.ctx = &app, .key = server_key};
  }

  for (;;) {
    socklen_t peer_length = sizeof(app.peer);
    uint8_t data[1500];
    ssize_t const size = recvfrom(fd, data, sizeof(data), 0,
                                  (struct sockaddr *)&app.peer, &peer_length);
    if (size == -1) {
      if (errno == EINTR) {
        continue;
      }
      perror("recvfrom");
      stun_agent_end(agent);
      close(fd);
      return EXIT_FAILURE;
    }

    auto const received = stun_agent_receive(
        agent, (stun_const_view_t){.size = (size_t)size, .data = data});
    if (received.has_value) {
      handle_event(&received.value, &app);
    }

    stun_optional_event_t event;
    while ((event = stun_agent_poll(agent, now())).has_value) {
      handle_event(&event.value, &app);
    }
  }
}
