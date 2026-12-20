// Answers every Binding request with the address it came from. With
// credentials, a request only gets an answer once its MESSAGE-INTEGRITY
// checks:
//
//   stun-server
//   stun-server 34780
//   stun-server -u user -p password
//   stun-server -u user -p password -r example.org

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

static stun_const_view_t view_of(char const *text) {
  return (stun_const_view_t){
      .size = strlen(text),
      .data = (uint8_t const *)text,
  };
}

typedef struct app {
  stun_agent_t *agent;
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
  /// the REALM to challenge under, which switches the credentials from
  /// short-term to long-term; null without
  char const *realm;
  /// the random bytes the challenge nonces are keyed with, drawn at
  /// startup, unused without a realm
  uint8_t nonce_secret[32];
  /// the long-term key derived for the username, kept while its answer
  /// is built
  uint8_t long_term_key[STUN_LONG_TERM_KEY_SIZE];
} app_t;

static void usage(char const *program) {
  fprintf(stderr, "usage: %s [-u user -p password [-r realm]] [port]\n",
          program);
  fprintf(stderr,
          "       the password is used as given, so it must already be\n"
          "       OpaqueString-prepared, which ASCII passwords are\n"
          "       with a realm, credentials are long-term: requests get\n"
          "       challenged until they carry the realm, a nonce of\n"
          "       this server's, and a signature under all three\n");
}

// the key for a username: the password given on the command line, for
// that username alone
static stun_const_view_t key_for(app_t const *app, stun_const_view_t name) {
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
    if (event->request.message.method != STUN_METHOD_BINDING) {
      break;
    }

    stun_transaction_init(
        &app->transaction,
        (stun_view_t){.size = sizeof(app->buffer), .data = app->buffer},
        &app->peer);

    // with credentials this is the server role, long-term under a realm
    // and short-term without: a request answers only once it checks, and
    // one that doesn't gets an unsigned answer of its own
    stun_const_view_t key = {};
    if (app->password != nullptr && app->realm != nullptr) {
      stun_auth_long_term_server_t const long_term = {
          .realm = view_of(app->realm),
          .secret = (stun_const_view_t){.size = sizeof(app->nonce_secret),
                                        .data = app->nonce_secret},
          .lifetime = 60000,
      };

      stun_time_ms_t const current = now();
      stun_const_view_t name = {};
      if (stun_auth_long_term_username(event->request.attributes, &name) &&
          name.size == strlen(app->username) &&
          memcmp(name.data, app->username, name.size) == 0) {
        // an empty password gives no key: leaving it empty lets the
        // check answer for one that matches nothing
        if (stun_long_term_key(name, long_term.realm, view_of(app->password),
                               app->long_term_key) == STUN_RESULT_OK) {
          key = (stun_const_view_t){.size = sizeof(app->long_term_key),
                                    .data = app->long_term_key};
        }
      }

      stun_auth_verdict_t const verdict =
          stun_auth_long_term_check(&long_term, event->request.message,
                                    event->request.attributes, key, current);
      if (verdict != STUN_AUTH_ACCEPTED) {
        auto const result = stun_auth_long_term_reject(
            &long_term, app->agent, &app->transaction, &event->request.message,
            verdict, current);
        if (result != STUN_RESULT_OK) {
          fprintf(stderr, "stun_auth_long_term_reject: %s\n",
                  result_name(result));
        }
        break;
      }
    } else if (app->password != nullptr) {
      stun_const_view_t name = {};
      bool known = stun_auth_request_username(event->request.message,
                                              event->request.attributes, &name);
      if (known) {
        key = key_for(app, name);
      }

      if (!known || !stun_auth_request_check(event->request.message,
                                             event->request.attributes, key)) {
        uint16_t code = STUN_ERROR_CODE_BAD_REQUEST;
        if (known) {
          code = STUN_ERROR_CODE_UNAUTHENTICATED;
        }

        auto const result = stun_auth_server_reject(
            app->agent, &app->transaction, &event->request.message, code);
        if (result != STUN_RESULT_OK) {
          fprintf(stderr, "stun_auth_server_reject: %s\n", result_name(result));
        }
        break;
      }
    }

    stun_result_t result;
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
      result =
          stun_agent_error_response(app->agent, &app->transaction,
                                    &event->request.message, key, 2, attrs);
    } else {
      stun_attribute_t attribute = {
          .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
          .xor_mapped_address = {.port = ntohs(app->peer.sin6_port)},
      };
      memcpy(attribute.xor_mapped_address.ip.addr, app->peer.sin6_addr.s6_addr,
             sizeof(attribute.xor_mapped_address.ip.addr));
      result = stun_agent_success_response(app->agent, &app->transaction,
                                           &event->request.message, key, 1,
                                           &attribute);
    }

    if (result != STUN_RESULT_OK) {
      fprintf(stderr, "%s: %s\n",
              event->request.message.unknown.count > 0
                  ? "stun_agent_error_response"
                  : "stun_agent_success_response",
              result_name(result));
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
  char const *realm = nullptr;
  int opt;
  while ((opt = getopt(argc, argv, "u:p:r:")) != -1) {
    switch (opt) {
    case 'u':
      user = optarg;
      break;
    case 'p':
      password = optarg;
      break;
    case 'r':
      realm = optarg;
      break;
    default:
      usage(argv[0]);
      return EXIT_FAILURE;
    }
  }

  if ((user == nullptr) != (password == nullptr) ||
      (realm != nullptr && password == nullptr)) {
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
      .realm = realm,
  };

  // the challenge nonces are keyed with random bytes of their own, never
  // with the password: every 401 hands out an HMAC under the secret to
  // anyone who asks. Drawing them fresh each start costs the nonces the
  // old process handed out, and their bearers just get challenged again
  if (realm != nullptr &&
      !fill(nullptr, sizeof(app.nonce_secret), app.nonce_secret)) {
    fprintf(stderr, "getrandom: %s\n", strerror(errno));
    return EXIT_FAILURE;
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
