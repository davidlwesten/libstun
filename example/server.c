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

/// what to do with a Binding request: answer it or reject it
typedef void (*request_handler)(stun_event_t const *event, app_t *app);

// the request being answered: who sent it, and where its answer is built;
// one is enough since each answer is sent before the next datagram is
// received
typedef struct exchange {
  struct sockaddr_in6 peer;
  stun_transaction_t transaction;
  /// the body of the answer, from stun_transaction_init
  stun_message_builder_t body;
  uint8_t buffer[256];
} exchange_t;

// the long-term server and the secret its nonces are keyed with
typedef struct long_term {
  stun_auth_long_term_server_t server;
  uint8_t secret[32];
} long_term_t;

typedef struct app {
  stun_agent_t *agent;
  int socket;
  exchange_t exchange;
  /// how requests are checked, picked at startup
  request_handler on_request;
  /// empty without credentials
  stun_const_view_t username;
  stun_const_view_t password;
  long_term_t long_term;
} app_t;

// answer a request that passed its checks, signed with `key`
static void
answer(stun_event_t const *event, app_t *app, stun_const_view_t key) {
  auto body = app->exchange.body;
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
      result = stun_agent_error_response(app->agent, &app->exchange.transaction,
                                         &event->request.message, key, &body);
    }
  } else {
    stun_socket_address_t source = {
        .port = ntohs(app->exchange.peer.sin6_port),
    };
    memcpy(source.ip.addr, app->exchange.peer.sin6_addr.s6_addr,
           sizeof(source.ip.addr));

    stun_attribute_t const attribute = {
        .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
        .xor_mapped_address = stun_xor_address_encode(
            source, event->request.message.transaction_id),
    };
    result = stun_message_builder_write(&body, &attribute);
    if (result == STUN_RESULT_OK) {
      result =
          stun_agent_success_response(app->agent, &app->exchange.transaction,
                                      &event->request.message, key, &body);
    }
  }

  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "response: %s\n", result_name(result));
  }
}

static void plain_request(stun_event_t const *event, app_t *app) {
  answer(event, app, (stun_const_view_t){});
}

// whether a request's username is the one given on the command line
static bool is_user(app_t const *app, stun_const_view_t name) {
  return name.size == app->username.size &&
         memcmp(name.data, app->username.data, name.size) == 0;
}

static void short_term_request(stun_event_t const *event, app_t *app) {
  stun_const_view_t username = {};
  bool const known = stun_auth_request_username(
      event->request.message, event->request.attributes, &username);
  if (known) {
    stun_const_view_t const key =
        is_user(app, username) ? app->password : (stun_const_view_t){};
    if (stun_auth_request_check(event->request.message,
                                event->request.attributes, key)) {
      answer(event, app, key);
      return;
    }
  }

  auto const result = stun_auth_server_reject(
      app->agent, &app->exchange.transaction, &app->exchange.body,
      &event->request.message,
      known ? STUN_ERROR_CODE_UNAUTHENTICATED : STUN_ERROR_CODE_BAD_REQUEST);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "stun_auth_server_reject: %s\n", result_name(result));
  }
}

static void long_term_request(stun_event_t const *event, app_t *app) {
  stun_const_view_t username = {};
  uint8_t derived_key[STUN_LONG_TERM_KEY_SIZE];
  stun_const_view_t key = {};
  if (stun_auth_long_term_username(event->request.attributes, &username) &&
      is_user(app, username)) {
    // an empty password derives no key, and an empty key checks nothing
    auto const derived = stun_long_term_key(
        username, app->long_term.server.realm, app->password, derived_key);
    if (derived == STUN_RESULT_OK) {
      key = (stun_const_view_t){
          .size = sizeof(derived_key),
          .data = derived_key,
      };
    }
  }

  stun_time_ms_t const current = now();
  auto const verdict =
      stun_auth_long_term_check(&app->long_term.server, event->request.message,
                                event->request.attributes, key, current);

  if (verdict == STUN_AUTH_ACCEPTED) {
    answer(event, app, key);
    return;
  }

  auto const result = stun_auth_long_term_reject(
      &app->long_term.server, app->agent, &app->exchange.transaction,
      &app->exchange.body, &event->request.message, verdict, current);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "stun_auth_long_term_reject: %s\n", result_name(result));
  }
}

// handle an event from either poll or receive
static void handle_event(stun_event_t const *event, app_t *app) {
  switch (event->type) {
  case STUN_EVENT_REQUEST: {
    if (event->request.message.method != STUN_METHOD_BINDING) {
      break;
    }

    app->exchange.body = stun_transaction_init(
        &app->exchange.transaction,
        (stun_view_t){.size = sizeof(app->exchange.buffer),
                      .data = app->exchange.buffer},
        nullptr);
    app->on_request(event, app);
    break;
  }
  case STUN_EVENT_SEND: {
    if (sendto(app->socket, event->send.transaction->message.data,
               event->send.transaction->message.size, 0,
               (struct sockaddr const *)&app->exchange.peer,
               sizeof(app->exchange.peer)) == -1) {
      perror("sendto");
    }
    break;
  }
  default:
    break;
  }
}

// handle whatever the agent has ready, which sends the answers
static void poll_events(app_t *app) {
  stun_optional_event_t event;
  while ((event = stun_agent_poll(app->agent, now())).has_value) {
    handle_event(&event.value, app);
  }
}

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
      .on_request = plain_request,
  };

  if (credentials.password != nullptr) {
    app.on_request = short_term_request;
    app.username = view_of(credentials.user);
    app.password = view_of(credentials.password);
  }

  if (credentials.realm != nullptr) {
    app.on_request = long_term_request;
    // random bytes to key the challenge nonces with, drawn fresh each
    // start
    if (!fill(nullptr, sizeof(app.long_term.secret), app.long_term.secret)) {
      fprintf(stderr, "getrandom: %s\n", strerror(errno));
      stun_agent_end(agent);
      close(fd);
      return EXIT_FAILURE;
    }

    app.long_term.server = (stun_auth_long_term_server_t){
        .realm = view_of(credentials.realm),
        .secret = {.size = sizeof(app.long_term.secret),
                   .data = app.long_term.secret},
        .lifetime = 60000,
    };
  }

  static uint8_t data[1500];
  while (true) {
    socklen_t peer_length = sizeof(app.exchange.peer);
    ssize_t const size =
        recvfrom(fd, data, sizeof(data), 0,
                 (struct sockaddr *)&app.exchange.peer, &peer_length);
    if (size == -1) {
      if (errno == EINTR) {
        continue;
      }

      perror("recvfrom");
      break;
    }

    auto const received = stun_agent_receive(
        agent, (stun_const_view_t){.size = (size_t)size, .data = data});
    if (received.has_value) {
      handle_event(&received.value, &app);
    }

    // the answer goes out before the next datagram overwrites the exchange
    poll_events(&app);
  }

  stun_agent_end(agent);
  close(fd);
  return EXIT_FAILURE;
}
