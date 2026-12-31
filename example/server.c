// Answers every Binding request with the address it came from. With
// credentials, a request only gets an answer once its MESSAGE-INTEGRITY
// checks. With -a, every request is answered 300 (Try Alternate), sending
// the client to that address instead:
//
//   stun-server
//   stun-server 34780
//   stun-server -u user -p password
//   stun-server -u user -p password -r example.org
//   stun-server -a 192.0.2.1:3478

#include "common.h"

#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct app app_t;
typedef struct exchange exchange_t;

// what to do with a Binding request: answer it or reject it
typedef void (*request_handler_fn)(stun_event_t const *event,
                                   app_t *app,
                                   exchange_t *exchange,
                                   void *ctx);

typedef struct request_handler {
  request_handler_fn fn;
  /// the mode's own state
  void *ctx;
} request_handler_t;

// what an accepted request gets back, built into the exchange's body and
// sent signed as `integrity` says
typedef stun_result_t (*reply_handler_fn)(stun_event_t const *event,
                                          app_t *app,
                                          exchange_t *exchange,
                                          stun_integrity_t integrity,
                                          void *ctx);

typedef struct reply_handler {
  reply_handler_fn fn;
  /// the reply's own state
  void *ctx;
} reply_handler_t;

// a received datagram and the answer to it: who sent it, and where the
// answer is built. It lives until the answer's SEND, the agent's last use
// of the transaction, so the transaction's ctx points back at it.
typedef struct exchange {
  struct sockaddr_in6 peer;
  stun_transaction_t transaction;
  /// the body of the answer, from stun_transaction_init
  stun_message_builder_t body;
  uint8_t buffer[256];
} exchange_t;

// the one account the credential modes answer for
typedef struct user {
  stun_const_view_t username;
  stun_const_view_t password;
} user_t;

// the account, the long-term server, and the secret its nonces are keyed
// with
typedef struct long_term {
  user_t user;
  stun_auth_long_term_server_t server;
  uint8_t secret[32];
} long_term_t;

typedef struct app {
  stun_agent_t *agent;
  int socket;
  /// how requests are checked, picked by the mode
  request_handler_t on_request;
  /// what accepted requests get back
  reply_handler_t reply;
} app_t;

// an AF_INET or AF_INET6 address, IPv4 as IPv4-mapped
static stun_socket_address_t
socket_address_of(struct sockaddr_storage const *address) {
  stun_socket_address_t socket = {};
  if (address->ss_family == AF_INET) {
    auto const v4 = (struct sockaddr_in const *)address;
    socket.port = ntohs(v4->sin_port);
    socket.ip.addr[10] = 0xFF;
    socket.ip.addr[11] = 0xFF;
    memcpy(socket.ip.addr + 12, &v4->sin_addr, 4);
  } else {
    auto const v6 = (struct sockaddr_in6 const *)address;
    socket.port = ntohs(v6->sin6_port);
    memcpy(socket.ip.addr, v6->sin6_addr.s6_addr, sizeof(socket.ip.addr));
  }
  return socket;
}

// a success with the address the request came from
static stun_result_t reflect(stun_event_t const *event,
                             app_t *app,
                             exchange_t *exchange,
                             stun_integrity_t integrity,
                             void *) {
  stun_socket_address_t source = {
      .port = ntohs(exchange->peer.sin6_port),
  };
  memcpy(source.ip.addr, exchange->peer.sin6_addr.s6_addr,
         sizeof(source.ip.addr));

  stun_attribute_t const mapped = {
      .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
      .xor_mapped_address = stun_xor_address_encode(
          source, event->request.message.transaction_id),
  };
  auto const result = stun_message_builder_write(&exchange->body, &mapped);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  return stun_agent_success_response(app->agent, &exchange->transaction,
                                     &event->request.message, integrity,
                                     &exchange->body);
}

// a 300 (Try Alternate) sending the client to the `ctx` address
static stun_result_t redirect(stun_event_t const *event,
                              app_t *app,
                              exchange_t *exchange,
                              stun_integrity_t integrity,
                              void *ctx) {
  stun_socket_address_t const *const alternate =
      (stun_socket_address_t const *)ctx;

  stun_attribute_t const error_code = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = STUN_ERROR_CODE_TRY_ALTERNATE,
  };
  stun_attribute_t const alternate_server = {
      .type = STUN_ATTRIBUTE_ALTERNATE_SERVER,
      .alternate_server = *alternate,
  };
  auto result = stun_message_builder_write(&exchange->body, &error_code);
  if (result == STUN_RESULT_OK) {
    result = stun_message_builder_write(&exchange->body, &alternate_server);
  }

  if (result == STUN_RESULT_OK) {
    result = stun_agent_error_response(app->agent, &exchange->transaction,
                                       &event->request.message, integrity,
                                       &exchange->body);
  }

  return result;
}

// the request's comprehension-required types, each once, up to what a 420
// lists: this server understands none that libstun doesn't
static stun_unknown_attributes_t
unknown_types(stun_attribute_iterator_t *attributes) {
  stun_unknown_attributes_t unknown = {};
  for (auto next = stun_attribute_next(attributes); next.has_value;
       next = stun_attribute_next(attributes)) {
    if (next.value.type != STUN_ATTRIBUTE_OTHER ||
        !stun_attribute_comprehension_required(next.value.other.wire_type)) {
      continue;
    }

    bool listed = false;
    for (size_t i = 0; i < unknown.count; i++) {
      listed = listed || unknown.types[i] == next.value.other.wire_type;
    }

    if (!listed && unknown.count < STUN_UNKNOWN_ATTRIBUTES_MAX) {
      unknown.types[unknown.count++] = next.value.other.wire_type;
    }
  }

  return unknown;
}

// answer a request that passed its checks, signed as `integrity` says: a 420
// for comprehension-required attributes we don't know, else the reply
static void answer(stun_event_t const *event,
                   app_t *app,
                   exchange_t *exchange,
                   stun_integrity_t integrity) {
  stun_result_t result;

  auto const unknown = unknown_types(event->request.attributes);
  // the reply reads the attributes from the first
  stun_attribute_rewind(event->request.attributes);
  if (unknown.count > 0) {
    stun_attribute_t const error_code = {
        .type = STUN_ATTRIBUTE_ERROR_CODE,
        .error_code = STUN_ERROR_CODE_UNKNOWN_ATTRIBUTE,
    };
    stun_attribute_t const unknown_attributes = {
        .type = STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES,
        .unknown_attributes = unknown,
    };
    result = stun_message_builder_write(&exchange->body, &error_code);
    if (result == STUN_RESULT_OK) {
      result = stun_message_builder_write(&exchange->body, &unknown_attributes);
    }

    if (result == STUN_RESULT_OK) {
      result = stun_agent_error_response(app->agent, &exchange->transaction,
                                         &event->request.message, integrity,
                                         &exchange->body);
    }
  } else {
    result = app->reply.fn(event, app, exchange, integrity, app->reply.ctx);
  }

  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "response: %s\n", result_name(result));
  }
}

static void plain_request(stun_event_t const *event,
                          app_t *app,
                          exchange_t *exchange,
                          void *) {
  answer(event, app, exchange, (stun_integrity_t){});
}

// whether a request's username is the one given on the command line
static bool is_user(user_t const *user, stun_const_view_t name) {
  return name.size == user->username.size &&
         memcmp(name.data, user->username.data, name.size) == 0;
}

static void short_term_request(stun_event_t const *event,
                               app_t *app,
                               exchange_t *exchange,
                               void *ctx) {
  user_t const *const user = (user_t const *)ctx;
  stun_const_view_t username = {};
  stun_const_view_t key = {};
  if (stun_auth_username(event->request.attributes, &username) &&
      is_user(user, username)) {
    key = user->password;
  }

  // answered with the algorithm the request was checked with
  stun_integrity_t integrity;
  auto const verdict = stun_auth_short_term_server_check(
      event->request.attributes, key, &integrity);
  if (verdict == STUN_AUTH_VERIFIED) {
    answer(event, app, exchange, integrity);
    return;
  }

  auto const result = stun_auth_short_term_server_reject(
      app->agent, &exchange->transaction, &exchange->body,
      &event->request.message, verdict);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "stun_auth_short_term_server_reject: %s\n",
            result_name(result));
  }
}

// the one user's key under `algorithm`
static bool lookup_key(void *ctx,
                       stun_const_view_t username,
                       stun_password_algorithm_t algorithm,
                       uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE],
                       size_t *size) {
  long_term_t const *const long_term = (long_term_t const *)ctx;
  if (!is_user(&long_term->user, username)) {
    return false;
  }

  // an empty password derives no key, and so checks nothing
  return stun_long_term_key(algorithm, username, long_term->server.realm,
                            long_term->user.password, key,
                            size) == STUN_RESULT_OK;
}

static void long_term_request(stun_event_t const *event,
                              app_t *app,
                              exchange_t *exchange,
                              void *ctx) {
  long_term_t *const long_term = (long_term_t *)ctx;
  stun_time_ms_t const current = now();
  uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE];
  stun_integrity_t integrity;
  auto const verdict = stun_auth_long_term_server_check(
      &long_term->server, event->request.attributes,
      (stun_auth_key_lookup_t){.fn = lookup_key, .ctx = long_term}, current,
      key, &integrity);

  if (verdict == STUN_AUTH_VERIFIED) {
    answer(event, app, exchange, integrity);
    return;
  }

  auto const result = stun_auth_long_term_server_reject(
      &long_term->server, app->agent, &exchange->transaction, &exchange->body,
      &event->request.message, verdict, current);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "stun_auth_long_term_server_reject: %s\n",
            result_name(result));
  }
}

// answer a Binding request from the exchange's peer
static void
handle_request(stun_event_t const *event, app_t *app, exchange_t *exchange) {
  if (event->request.message.method != STUN_METHOD_BINDING) {
    return;
  }

  exchange->body = stun_transaction_init(
      &exchange->transaction,
      (stun_view_t){.size = sizeof(exchange->buffer), .data = exchange->buffer},
      exchange);
  app->on_request.fn(event, app, exchange, app->on_request.ctx);
}

// send whatever the agent has ready to the peer of its exchange
static void poll_events(app_t *app) {
  stun_optional_event_t event;
  while ((event = stun_agent_poll(app->agent, now())).has_value) {
    if (event.value.type != STUN_EVENT_SEND) {
      continue;
    }

    stun_transaction_t const *const transaction = event.value.send.transaction;
    exchange_t const *const exchange = (exchange_t const *)transaction->ctx;
    if (sendto(app->socket, transaction->message.data,
               transaction->message.size, 0,
               (struct sockaddr const *)&exchange->peer,
               sizeof(exchange->peer)) == -1) {
      perror("sendto");
    }
  }
}

static void usage(char const *program) {
  fprintf(stderr,
          "usage: %s [-u user -p password [-r realm [-k algorithms]]]\n"
          "       [-a alternate] [port]\n",
          program);
  fprintf(stderr,
          "       the password is used byte for byte, with no Unicode\n"
          "       normalization; ASCII passwords need none\n"
          "       with a realm, credentials are long-term: requests get\n"
          "       challenged until they carry the realm, a nonce of\n"
          "       this server's, and a signature under all three\n"
          "       the algorithms it offers to derive long-term keys with:\n"
          "       sha256, md5, or sha256,md5, the default; none serves\n"
          "       only clients that predate them\n"
          "       with an alternate, host:port, requests are answered 300\n"
          "       (Try Alternate), sending clients there\n");
}

// a UDP socket bound to `service` that takes both families, or -1
static int listen_socket(char const *service) {
  struct addrinfo const hints = {
      .ai_family = AF_INET6,
      .ai_socktype = SOCK_DGRAM,
      .ai_flags = AI_PASSIVE | AI_NUMERICSERV,
  };
  struct addrinfo *addresses = nullptr;
  int const error = getaddrinfo(nullptr, service, &hints, &addresses);
  if (error != 0) {
    fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(error));
    return -1;
  }

  int fd = socket(addresses->ai_family, addresses->ai_socktype,
                  addresses->ai_protocol);
  if (fd == -1) {
    perror("socket");
  } else {
    int const v6only = 0;
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) ==
        -1) {
      perror("IPV6_V6ONLY");
      close(fd);
      fd = -1;
    } else if (bind(fd, addresses->ai_addr, addresses->ai_addrlen) == -1) {
      perror("bind");
      close(fd);
      fd = -1;
    }
  }

  freeaddrinfo(addresses);
  return fd;
}

// answer requests until the socket fails
static void serve(app_t *app) {
  static uint8_t data[MAX_DATAGRAM_SIZE];
  while (true) {
    exchange_t exchange;
    socklen_t peer_length = sizeof(exchange.peer);
    ssize_t const size =
        recvfrom(app->socket, data, sizeof(data), 0,
                 (struct sockaddr *)&exchange.peer, &peer_length);
    if (size == -1) {
      if (errno == EINTR) {
        continue;
      }

      perror("recvfrom");
      return;
    }

    auto const received = stun_agent_receive(
        app->agent, (stun_const_view_t){.size = (size_t)size, .data = data});
    if (received.has_value && received.value.type == STUN_EVENT_REQUEST) {
      handle_request(&received.value, app, &exchange);
    }

    // the answer's SEND, before the exchange goes out of scope
    poll_events(app);
  }
}

static void plain_mode(app_t *app) {
  app->on_request = (request_handler_t){.fn = plain_request};
  serve(app);
}

static void short_term_mode(app_t *app, credentials_t const *credentials) {
  user_t user = {
      .username = view_of(credentials->user),
      .password = view_of(credentials->password),
  };

  app->on_request = (request_handler_t){.fn = short_term_request, .ctx = &user};
  serve(app);
}

static void long_term_mode(app_t *app,
                           credentials_t const *credentials,
                           char const *realm,
                           uint8_t algorithms) {
  long_term_t long_term = {
      .user =
          {
              .username = view_of(credentials->user),
              .password = view_of(credentials->password),
          },
      .server =
          {
              .realm = view_of(realm),
              .secret = {.size = sizeof(long_term.secret),
                         .data = long_term.secret},
              .lifetime = 60000,
              .algorithms = algorithms,
          },
  };

  // random bytes to key the challenge nonces with, drawn fresh each start
  if (!fill(nullptr, sizeof(long_term.secret), long_term.secret)) {
    fprintf(stderr, "getrandom: %s\n", strerror(errno));
    return;
  }

  app->on_request =
      (request_handler_t){.fn = long_term_request, .ctx = &long_term};
  serve(app);
}

// the set `list` names, sha256 and md5 comma-separated, or none; false
// for anything else
static bool parse_algorithms(char const *list, uint8_t *algorithms) {
  if (strcmp(list, "none") == 0) {
    *algorithms = 0;
    return true;
  }

  struct {
    char const *name;
    uint8_t bit;
  } const names[] = {
      {"sha256", STUN_AUTH_ALGORITHM_SHA256},
      {"md5", STUN_AUTH_ALGORITHM_MD5},
  };
  uint8_t set = 0;
  char const *rest = list;
  while (true) {
    size_t const length = strcspn(rest, ",");
    bool known = false;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
      if (length == strlen(names[i].name) &&
          strncmp(rest, names[i].name, length) == 0) {
        set |= names[i].bit;
        known = true;
      }
    }

    if (!known) {
      return false;
    }

    if (rest[length] == '\0') {
      break;
    }

    rest += length + 1;
  }

  *algorithms = set;
  return true;
}

int main(int argc, char *argv[]) {
  credentials_t credentials = {};
  char const *realm = nullptr;
  char const *algorithm_list = nullptr;
  char const *alternate = nullptr;
  int opt;
  while ((opt = getopt(argc, argv, "u:p:r:k:a:")) != -1) {
    switch (opt) {
    case 'u':
      credentials.user = optarg;
      break;
    case 'p':
      credentials.password = optarg;
      break;
    case 'r':
      realm = optarg;
      break;
    case 'k':
      algorithm_list = optarg;
      break;
    case 'a':
      alternate = optarg;
      break;
    default:
      usage(argv[0]);
      return EXIT_FAILURE;
    }
  }

  // the user and password come together, a realm only with them, and
  // algorithms only with a realm
  uint8_t algorithms = STUN_AUTH_ALGORITHM_SHA256 | STUN_AUTH_ALGORITHM_MD5;
  bool const complete =
      (credentials.user == nullptr) == (credentials.password == nullptr) &&
      (realm == nullptr || credentials.password != nullptr) &&
      (algorithm_list == nullptr ||
       (realm != nullptr && parse_algorithms(algorithm_list, &algorithms)));
  if (!complete || argc - optind > 1) {
    usage(argv[0]);
    return EXIT_FAILURE;
  }

  app_t app = {.reply = {.fn = reflect}};
  stun_socket_address_t alternate_address;
  if (alternate != nullptr) {
    server_t server;
    parse_server(alternate, &server);
    auto const endpoint = resolve(&server, AF_UNSPEC, false);
    alternate_address = socket_address_of(&endpoint.address);
    app.reply = (reply_handler_t){.fn = redirect, .ctx = &alternate_address};
  }

  int const fd = listen_socket(optind < argc ? argv[optind] : "3478");
  if (fd == -1) {
    return EXIT_FAILURE;
  }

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

  app.agent = agent;
  app.socket = fd;

  // each mode serves until the socket fails
  if (realm != nullptr) {
    long_term_mode(&app, &credentials, realm, algorithms);
  } else if (credentials.password != nullptr) {
    short_term_mode(&app, &credentials);
  } else {
    plain_mode(&app);
  }

  stun_agent_end(agent);
  close(fd);
  return EXIT_FAILURE;
}
