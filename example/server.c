// Answers every Binding request with the address it came from. With
// credentials, a request only gets an answer once its MESSAGE-INTEGRITY
// checks:
//
//   stun-server
//   stun-server 34780
//   stun-server -u user -p password
//   stun-server -u user -p password -r example.org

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

/// what to do with a Binding request: answer it or reject it
typedef void (*request_handler)(stun_event_t const *event,
                                app_t *app,
                                exchange_t *exchange);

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
  request_handler on_request;
  /// the mode's own state, for on_request
  void *ctx;
} app_t;

// answer a request that passed its checks, signed with `key`
static void answer(stun_event_t const *event,
                   app_t *app,
                   exchange_t *exchange,
                   stun_const_view_t key) {
  auto body = exchange->body;
  stun_result_t result;

  if (event->request.message.unknown.count > 0) {
    stun_attribute_t const error_code = {
        .type = STUN_ATTRIBUTE_ERROR_CODE,
        .error_code = STUN_ERROR_CODE_UNKNOWN_ATTRIBUTE,
    };
    stun_attribute_t const unknown_attributes = {
        .type = STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES,
        .unknown_attributes = event->request.message.unknown,
    };
    result = stun_message_builder_write(&body, &error_code);
    if (result == STUN_RESULT_OK) {
      result = stun_message_builder_write(&body, &unknown_attributes);
    }
    if (result == STUN_RESULT_OK) {
      result = stun_agent_error_response(app->agent, &exchange->transaction,
                                         &event->request.message, key, &body);
    }
  } else {
    stun_socket_address_t source = {
        .port = ntohs(exchange->peer.sin6_port),
    };
    memcpy(source.ip.addr, exchange->peer.sin6_addr.s6_addr,
           sizeof(source.ip.addr));

    stun_attribute_t const attribute = {
        .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
        .xor_mapped_address = stun_xor_address_encode(
            source, event->request.message.transaction_id),
    };
    result = stun_message_builder_write(&body, &attribute);
    if (result == STUN_RESULT_OK) {
      result = stun_agent_success_response(app->agent, &exchange->transaction,
                                           &event->request.message, key, &body);
    }
  }

  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "response: %s\n", result_name(result));
  }
}

static void
plain_request(stun_event_t const *event, app_t *app, exchange_t *exchange) {
  answer(event, app, exchange, (stun_const_view_t){});
}

// whether a request's username is the one given on the command line
static bool is_user(user_t const *user, stun_const_view_t name) {
  return name.size == user->username.size &&
         memcmp(name.data, user->username.data, name.size) == 0;
}

static void short_term_request(stun_event_t const *event,
                               app_t *app,
                               exchange_t *exchange) {
  user_t const *const user = (user_t const *)app->ctx;
  stun_const_view_t username = {};
  stun_const_view_t key = {};
  if (stun_auth_username(event->request.attributes, &username) &&
      is_user(user, username)) {
    key = user->password;
  }

  auto const verdict =
      stun_auth_short_term_server_check(event->request.attributes, key);
  if (verdict == STUN_AUTH_VERIFIED) {
    answer(event, app, exchange, key);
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

static void
long_term_request(stun_event_t const *event, app_t *app, exchange_t *exchange) {
  long_term_t const *const long_term = (long_term_t const *)app->ctx;
  stun_const_view_t username = {};
  uint8_t derived_key[STUN_LONG_TERM_KEY_SIZE];
  stun_const_view_t key = {};
  if (stun_auth_username(event->request.attributes, &username) &&
      is_user(&long_term->user, username)) {
    // an empty password derives no key, and an empty key checks nothing
    auto const derived =
        stun_long_term_key(username, long_term->server.realm,
                           long_term->user.password, derived_key);
    if (derived == STUN_RESULT_OK) {
      key = (stun_const_view_t){
          .size = sizeof(derived_key),
          .data = derived_key,
      };
    }
  }

  stun_time_ms_t const current = now();
  auto const verdict = stun_auth_long_term_server_check(
      &long_term->server, event->request.attributes, key, current);

  if (verdict == STUN_AUTH_VERIFIED) {
    answer(event, app, exchange, key);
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
  app->on_request(event, app, exchange);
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
  fprintf(stderr, "usage: %s [-u user -p password [-r realm]] [port]\n",
          program);
  fprintf(stderr,
          "       the password is used byte for byte, with no Unicode\n"
          "       normalization; ASCII passwords need none\n"
          "       with a realm, credentials are long-term: requests get\n"
          "       challenged until they carry the realm, a nonce of\n"
          "       this server's, and a signature under all three\n");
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
  app->on_request = plain_request;
  serve(app);
}

static void short_term_mode(app_t *app, credentials_t const *credentials) {
  user_t user = {
      .username = view_of(credentials->user),
      .password = view_of(credentials->password),
  };

  app->on_request = short_term_request;
  app->ctx = &user;
  serve(app);
}

static void long_term_mode(app_t *app, credentials_t const *credentials) {
  long_term_t long_term = {
      .user =
          {
              .username = view_of(credentials->user),
              .password = view_of(credentials->password),
          },
      .server =
          {
              .realm = view_of(credentials->realm),
              .secret = {.size = sizeof(long_term.secret),
                         .data = long_term.secret},
              .lifetime = 60000,
          },
  };

  // random bytes to key the challenge nonces with, drawn fresh each start
  if (!fill(nullptr, sizeof(long_term.secret), long_term.secret)) {
    fprintf(stderr, "getrandom: %s\n", strerror(errno));
    return;
  }

  app->on_request = long_term_request;
  app->ctx = &long_term;
  serve(app);
}

int main(int argc, char *argv[]) {
  credentials_t credentials;
  if (!parse_credentials(argc, argv, &credentials) || argc - optind > 1) {
    usage(argv[0]);
    return EXIT_FAILURE;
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

  app_t app = {
      .agent = agent,
      .socket = fd,
  };

  // each mode serves until the socket fails
  if (credentials.realm != nullptr) {
    long_term_mode(&app, &credentials);
  } else if (credentials.password != nullptr) {
    short_term_mode(&app, &credentials);
  } else {
    plain_mode(&app);
  }

  stun_agent_end(agent);
  close(fd);
  return EXIT_FAILURE;
}
