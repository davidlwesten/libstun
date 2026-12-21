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

/// what to do with a request of an answerable method: reject it and
/// return false, or return true with the key to sign the answer with
typedef bool (*request_handler)(stun_event_t const *event,
                                app_t *app,
                                stun_const_view_t *key);

typedef struct app {
  stun_agent_t *agent;
  int socket;
  /// the peer a received datagram came from, for its answer's ctx
  struct sockaddr_in6 peer;
  /// the one transaction and its buffer, enough since each answer is sent
  /// before the next datagram is received
  stun_transaction_t transaction;
  uint8_t buffer[256];
  request_handler on_request;
  /// the username requests have to carry, null without credentials
  char const *username;
  /// the password requests are checked with and answers signed by, null
  /// without credentials
  char const *password;
  /// what challenges carry and what their nonces are keyed with
  stun_auth_long_term_server_t long_term;
  /// the random bytes the challenge nonces are keyed with, drawn at
  /// startup, unused without a realm
  uint8_t nonce_secret[32];
  /// the long-term key derived for the username, kept while its answer
  /// is built
  uint8_t long_term_key[STUN_LONG_TERM_KEY_SIZE];
} app_t;

static stun_const_view_t view_of(char const *text) {
  return (stun_const_view_t){
      .size = strlen(text),
      .data = (uint8_t const *)text,
  };
}

static bool plain_request(stun_event_t const * /*event*/,
                          app_t * /*app*/,
                          stun_const_view_t *key) {
  *key = (stun_const_view_t){};
  return true;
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

static bool short_term_request(stun_event_t const *event,
                               app_t *app,
                               stun_const_view_t *key) {
  stun_const_view_t username = {};
  bool const known = stun_auth_request_username(
      event->request.message, event->request.attributes, &username);
  if (known) {
    *key = key_for(app, username);

    if (stun_auth_request_check(event->request.message,
                                event->request.attributes, *key)) {
      return true;
    }
  }

  auto const result = stun_auth_server_reject(
      app->agent, &app->transaction, &event->request.message,
      known ? STUN_ERROR_CODE_UNAUTHENTICATED : STUN_ERROR_CODE_BAD_REQUEST);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "stun_auth_server_reject: %s\n", result_name(result));
  }

  return false;
}

static bool long_term_request(stun_event_t const *event,
                              app_t *app,
                              stun_const_view_t *key) {
  stun_const_view_t username = {};
  if (stun_auth_long_term_username(event->request.attributes, &username) &&
      username.size == strlen(app->username) &&
      memcmp(username.data, app->username, username.size) == 0) {
    // an empty password derives no key, and an empty key checks nothing
    auto const derived =
        stun_long_term_key(username, app->long_term.realm,
                           view_of(app->password), app->long_term_key);
    if (derived == STUN_RESULT_OK) {
      *key = (stun_const_view_t){
          .size = sizeof(app->long_term_key),
          .data = app->long_term_key,
      };
    }
  }

  stun_time_ms_t const current = now();
  auto const verdict =
      stun_auth_long_term_check(&app->long_term, event->request.message,
                                event->request.attributes, *key, current);

  if (verdict == STUN_AUTH_ACCEPTED) {
    return true;
  }

  auto const result =
      stun_auth_long_term_reject(&app->long_term, app->agent, &app->transaction,
                                 &event->request.message, verdict, current);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "stun_auth_long_term_reject: %s\n", result_name(result));
  }

  return false;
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

    stun_const_view_t key = {};
    if (!app->on_request(event, app, &key)) {
      break;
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
    struct sockaddr_in6 const *const peer =
        (struct sockaddr_in6 const *)event->send.transaction->ctx;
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

// send out whatever the agent has ready: answers and retransmissions
static void send_events(app_t *app) {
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

  request_handler on_request = plain_request;
  if (realm != nullptr) {
    on_request = long_term_request;
  } else if (password != nullptr) {
    on_request = short_term_request;
  }

  app_t app = {
      .agent = agent,
      .socket = fd,
      .on_request = on_request,
      .username = user,
      .password = password,
  };

  if (realm != nullptr) {
    // random bytes to key the challenge nonces with, drawn fresh each
    // start
    if (!fill(nullptr, sizeof(app.nonce_secret), app.nonce_secret)) {
      fprintf(stderr, "getrandom: %s\n", strerror(errno));
      stun_agent_end(agent);
      close(fd);
      return EXIT_FAILURE;
    }

    app.long_term = (stun_auth_long_term_server_t){
        .realm = view_of(realm),
        .secret = (stun_const_view_t){.size = sizeof(app.nonce_secret),
                                      .data = app.nonce_secret},
        .lifetime = 60000,
    };
  }

  while (true) {
    wait_readable(fd, stun_agent_deadline(agent));

    static uint8_t data[1500];
    while (true) {
      socklen_t peer_length = sizeof(app.peer);
      ssize_t const size = recvfrom(fd, data, sizeof(data), MSG_DONTWAIT,
                                    (struct sockaddr *)&app.peer, &peer_length);
      if (size == -1) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
          break;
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

      // the answer goes out before the next datagram reuses the one
      // transaction and overwrites the peer its ctx points at
      send_events(&app);
    }

    // the wait ends on the deadline as well as on a datagram, and a
    // deadline event has to go out either way
    send_events(&app);
  }
}
