// Asks a STUN server for the address it sees us at:

#include "server.h"

#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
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

// a UDP socket that only talks to the server
static int connect_to_server(server_t const *server) {
  struct addrinfo const hints = {
      .ai_socktype = SOCK_DGRAM,
      .ai_flags = AI_NUMERICSERV,
  };
  struct addrinfo *addresses = nullptr;
  int const error = getaddrinfo(server->host, server->port, &hints, &addresses);
  if (error != 0) {
    fprintf(stderr, "%s: %s\n", server->host, gai_strerror(error));
    exit(EXIT_FAILURE);
  }

  // the first address will do
  int const fd = socket(addresses->ai_family, addresses->ai_socktype,
                        addresses->ai_protocol);
  if (fd == -1) {
    perror("socket");
    exit(EXIT_FAILURE);
  }

  if (connect(fd, addresses->ai_addr, addresses->ai_addrlen) == -1) {
    perror("connect");
    exit(EXIT_FAILURE);
  }

  freeaddrinfo(addresses);
  return fd;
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

static int print_response(stun_message_t const *message,
                          stun_attribute_iterator_t *attributes) {
  struct {
    bool has_value;
    /// an ERROR-CODE came, whatever its code
    bool has_error;
    union {
      stun_socket_address_t value;
      uint16_t error;
    };
  } mapped_or_error = {};

  // read every attribute; a later XOR-MAPPED-ADDRESS or ERROR-CODE replaces
  // an earlier one
  for (auto next = stun_attribute_next(attributes); next.has_value;
       next = stun_attribute_next(attributes)) {
    if (next.value.type == STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS) {
      mapped_or_error.has_value = true;
      mapped_or_error.has_error = false;
      mapped_or_error.value = next.value.xor_mapped_address;
    } else if (next.value.type == STUN_ATTRIBUTE_ERROR_CODE) {
      mapped_or_error.has_value = false;
      mapped_or_error.has_error = true;
      mapped_or_error.error = next.value.error_code;
    }
  }

  if (message->unknown.count > 0) {
    fprintf(stderr,
            "the server's answer has a comprehension-required attribute it "
            "doesn't know: 0x%04X\n",
            message->unknown.types[0]);
    return EXIT_FAILURE;
  }

  if (mapped_or_error.has_value) {
    print_address(&mapped_or_error.value);
    return EXIT_SUCCESS;
  } else {
    fprintf(stderr, "the server answered with error %u\n",
            mapped_or_error.error);
    return EXIT_FAILURE;
  }
}

typedef struct app {
  int socket;
  int exit_status;
  bool running;
  stun_agent_t *agent;
  /// the transaction and its buffer, re-sent from when a challenge
  /// teaches the client to try again
  stun_transaction_t *transaction;
  uint8_t *buffer;
  size_t buffer_size;
  /// the realm the credentials are for, null without long-term mode
  char const *realm;
  /// challenges answered with a retry so far
  int retries;
} app_t;

// the credential, which the request is sent under and its answer checked
// with
static stun_auth_client_t client;
static bool signed_request;

// the long-term credential under a realm, when one was given: the realm
// and nonce start unknown and come from the first 401
static stun_auth_long_term_client_t long_term_client;
static bool long_term_mode;
static uint8_t realm_buffer[763];
static uint8_t nonce_buffer[763];

// a challenged request comes back: the challenge is stored, and the
// retry is what it asked for. The library ends a refused exchange on
// its own — the same realm twice says no more — but a server that
// keeps handing out fresh stale nonces keeps teaching forever, so the
// example counts the retries itself: a handful is a server that won't
// stop
static constexpr int MAX_RETRIES = 5;

// handle an event from either poll or receive
static void handle_event(stun_event_t const *event, app_t *app) {
  switch (event->type) {
  case STUN_EVENT_SEND: {
    auto const message = event->send.transaction->message;
    if (send(app->socket, message.data, message.size, 0) == -1) {
      // the retransmission is already scheduled
      perror("send");
    }
    break;
  }
  case STUN_EVENT_RESPONSE:
    if (long_term_mode) {
      auto const verdict = stun_auth_long_term_client_response(
          &long_term_client, app->transaction, event->response.message,
          event->response.attributes);

      if (verdict == STUN_AUTH_RETRY) {
        // -r names the realm these credentials are for: a challenge
        // under another realm is none to answer, and signing under it
        // would spend the password on a stranger
        size_t const wanted = strlen(app->realm);
        if (long_term_client.realm_size != wanted ||
            memcmp(realm_buffer, app->realm, wanted) != 0) {
          fprintf(stderr,
                  "the server challenged under realm %.*s, which isn't the\n"
                  "realm these credentials are for\n",
                  (int)long_term_client.realm_size, (char const *)realm_buffer);
          app->exit_status = EXIT_FAILURE;
          app->running = false;
          break;
        }

        if (app->retries >= MAX_RETRIES) {
          fprintf(stderr, "the server kept sending challenges\n");
          app->exit_status = EXIT_FAILURE;
          app->running = false;
          break;
        }

        app->retries += 1;
        stun_transaction_init(
            app->transaction,
            (stun_view_t){.size = app->buffer_size, .data = app->buffer},
            nullptr);
        auto const result = stun_auth_long_term_client_request(
            &long_term_client, app->agent, app->transaction,
            STUN_METHOD_BINDING, 0, nullptr);
        if (result != STUN_RESULT_OK) {
          fprintf(stderr, "request: %s\n", result_name(result));
          app->exit_status = EXIT_FAILURE;
          app->running = false;
        }
        break;
      }

      switch (verdict) {
      case STUN_AUTH_VERIFIED:
        app->exit_status = print_response(&event->response.message,
                                          event->response.attributes);
        break;
      case STUN_AUTH_BAD_REQUEST:
        fprintf(stderr, "the server called our request malformed (400)\n");
        app->exit_status = EXIT_FAILURE;
        break;
      case STUN_AUTH_UNAUTHENTICATED:
        fprintf(stderr, "the server refused our credentials\n");
        app->exit_status = EXIT_FAILURE;
        break;
      case STUN_AUTH_NO_SPACE:
        fprintf(stderr, "the server's realm or nonce is too big to store\n");
        app->exit_status = EXIT_FAILURE;
        break;
      default:
        fprintf(stderr, "the answer failed the credential check\n");
        app->exit_status = EXIT_FAILURE;
        break;
      }
      app->running = false;
      break;
    }
    // the credentials authenticate the answer too: one forged wholesale
    // would look entirely normal until the check is made
    if (signed_request &&
        stun_auth_client_response(&client, event->response.message,
                                  event->response.attributes) !=
            STUN_AUTH_VERIFIED) {
      fprintf(stderr, "the answer failed the credential check\n");
      app->exit_status = EXIT_FAILURE;
    } else {
      app->exit_status =
          print_response(&event->response.message, event->response.attributes);
    }
    app->running = false;
    break;
  case STUN_EVENT_FAILURE:
    fprintf(stderr, "no usable answer from the server\n");
    app->running = false;
    break;
  default:
    break;
  }
}

static void wait_readable(int fd, stun_optional_time_ms_t deadline) {
  int timeout = -1;
  if (deadline.has_value) {
    auto const current = now();
    timeout = deadline.value > current ? (int)(deadline.value - current) : 0;
  }

  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  int const ready = poll(&pfd, 1, timeout);
  if (ready == -1 && errno != EINTR) {
    perror("poll");
    exit(EXIT_FAILURE);
  }
}

// Asks a STUN server for the address it sees us at:
//
//   stun-client stun.example.org
//   stun-client 192.0.2.1:3478
//   stun-client '[2001:db8::1]:3478'
//   stun-client -u user -p password stun.example.org
//   stun-client -u user -p password -r example.org stun.example.org

static void usage(char const *program) {
  fprintf(stderr, "usage: %s [-u user -p password [-r realm]] <server>\n",
          program);
  fprintf(stderr,
          "       server is host[:port] or [host][:port], port 3478 by "
          "default\n"
          "       the password is used as given, so it must already be\n"
          "       OpaqueString-prepared, which ASCII passwords are\n"
          "       with a realm, credentials are long-term: the first\n"
          "       request goes out bare and the server's 401 says what\n"
          "       to authenticate under; the credentials are for that\n"
          "       realm, and a challenge naming another fails\n");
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

  if (argc - optind != 1) {
    usage(argv[0]);
    return EXIT_FAILURE;
  }

  server_t server;
  parse_server(argv[optind], &server);

  int const fd = connect_to_server(&server);

  stun_agent_t *const agent =
      stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  if (!agent) {
    fprintf(stderr, "out of memory\n");
    return EXIT_FAILURE;
  }

  // with credentials the request is signed with them, and the answer is
  // checked against them; under a realm they're long-term instead, and
  // the first request goes out bare to learn the realm and nonce
  if (password != nullptr) {
    client = (stun_auth_client_t){
        .username = {.size = strlen(user), .data = (uint8_t const *)user},
        .password = {.size = strlen(password),
                     .data = (uint8_t const *)password},
    };
    signed_request = true;
  }

  if (realm != nullptr) {
    long_term_client = (stun_auth_long_term_client_t){
        .username = {.size = strlen(user), .data = (uint8_t const *)user},
        .password = {.size = strlen(password),
                     .data = (uint8_t const *)password},
        .realm = {.size = sizeof(realm_buffer), .data = realm_buffer},
        .nonce = {.size = sizeof(nonce_buffer), .data = nonce_buffer},
    };
    long_term_mode = true;
    signed_request = false;
  }

  // the transaction and its buffer must outlive the loop until its last event
  stun_transaction_t transaction;
  uint8_t buffer_bytes[256];
  stun_transaction_init(
      &transaction,
      (stun_view_t){.size = sizeof(buffer_bytes), .data = buffer_bytes},
      nullptr);

  stun_result_t const result =
      long_term_mode
          ? stun_auth_long_term_client_request(&long_term_client, agent,
                                               &transaction,
                                               STUN_METHOD_BINDING, 0, nullptr)
      : signed_request
          ? stun_auth_client_request(&client, agent, &transaction,
                                     STUN_METHOD_BINDING, 0, nullptr)
          : stun_agent_request(agent, &transaction, STUN_METHOD_BINDING,
                               (stun_const_view_t){}, 0, nullptr);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "request: %s\n", result_name(result));
    return EXIT_FAILURE;
  }

  app_t app = {
      .socket = fd,
      .exit_status = EXIT_FAILURE,
      .running = true,
      .agent = agent,
      .transaction = &transaction,
      .buffer = buffer_bytes,
      .buffer_size = sizeof(buffer_bytes),
      .realm = realm,
  };
  while (app.running) {
    wait_readable(fd, stun_agent_deadline(agent));

    static uint8_t data[1500];
    ssize_t size;
    while ((size = recv(fd, data, sizeof(data), MSG_DONTWAIT)) >= 0) {
      auto const event = stun_agent_receive(
          agent, (stun_const_view_t){.size = (size_t)size, .data = data});
      if (event.has_value) {
        handle_event(&event.value, &app);
      }
    }

    if (size == -1 && errno != EAGAIN && errno != EWOULDBLOCK &&
        errno != EINTR) {
      perror("recv");
    }

    stun_optional_event_t event;
    while ((event = stun_agent_poll(agent, now())).has_value) {
      handle_event(&event.value, &app);
    }
  }

  stun_agent_end(agent);
  close(fd);
  return app.exit_status;
}
