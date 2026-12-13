// Asks a STUN server for the address it sees us at:

#include "server.h"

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

// the reason phrases RFC 8489 recommends for the codes stun.h lists
static char const *error_reason(uint16_t code) {
  switch (code) {
  case STUN_ERROR_CODE_TRY_ALTERNATE:
    return "Try Alternate";
  case STUN_ERROR_CODE_BAD_REQUEST:
    return "Bad Request";
  case STUN_ERROR_CODE_UNAUTHENTICATED:
    return "Unauthenticated";
  case STUN_ERROR_CODE_UNKNOWN_ATTRIBUTE:
    return "Unknown Attribute";
  case STUN_ERROR_CODE_STALE_NONCE:
    return "Stale Nonce";
  case STUN_ERROR_CODE_SERVER_ERROR:
    return "Server Error";
  default:
    return "";
  }
}

static int print_response(stun_attribute_iterator_t *attributes,
                          char const *password) {
  struct {
    bool has_value;
    /// an ERROR-CODE came, whatever its code
    bool has_error;
    union {
      stun_socket_address_t value;
      uint16_t error;
    };
  } mapped_or_error = {};
  stun_message_integrity_t integrity = {};
  bool has_integrity = false;
  uint16_t required_unknown = 0;
  bool has_required_unknown = false;

  // read every attribute before deciding, since an unknown comprehension-
  // required type can come after XOR-MAPPED-ADDRESS
  for (auto next = stun_attribute_next(attributes); next.has_value;
       next = stun_attribute_next(attributes)) {
    if (next.value.type == STUN_ATTRIBUTE_UNKNOWN &&
        next.value.unknown.required) {
      if (!has_required_unknown) {
        has_required_unknown = true;
        required_unknown = next.value.unknown.wire_type;
      }
    } else if (next.value.type == STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS) {
      mapped_or_error.has_value = true;
      mapped_or_error.has_error = false;
      mapped_or_error.value = next.value.xor_mapped_address;
    } else if (next.value.type == STUN_ATTRIBUTE_ERROR_CODE) {
      mapped_or_error.has_value = false;
      mapped_or_error.has_error = true;
      mapped_or_error.error = next.value.error_code;
    } else if (next.value.type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY) {
      integrity = next.value.message_integrity;
      has_integrity = true;
    }
  }

  // with credentials, nothing from the answer is used until its HMAC checks
  if (password != nullptr) {
    stun_const_view_t const key = {.size = strlen(password),
                                   .data = (uint8_t const *)password};
    if (!has_integrity || !stun_integrity_check(&integrity, key)) {
      if (mapped_or_error.has_error) {
        char const *const reason = error_reason(mapped_or_error.error);
        if (reason[0] != '\0') {
          fprintf(stderr, "error %u: %s\n", mapped_or_error.error, reason);
        } else {
          fprintf(stderr, "error %u\n", mapped_or_error.error);
        }
      } else {
        fprintf(stderr, "the server's answer isn't authenticated\n");
      }
      return EXIT_FAILURE;
    }
  }

  if (has_required_unknown) {
    fprintf(stderr,
            "the server's answer has a comprehension-required attribute it "
            "doesn't know: 0x%04X\n",
            required_unknown);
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
  /// the password to check the answer with, null without credentials
  char const *password;
} app_t;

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
    app->exit_status =
        print_response(event->response.attributes, app->password);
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

static void usage(char const *program) {
  fprintf(stderr, "usage: %s [-u user -p password] <server>\n", program);
  fprintf(stderr,
          "       server is host[:port] or [host][:port], port 3478 by "
          "default\n"
          "       the password is used as given, so it must already be\n"
          "       OpaqueString-prepared, which ASCII passwords are\n");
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

  // the transaction and its buffer must outlive the loop until its last event
  stun_transaction_t transaction;
  uint8_t buffer_bytes[256];
  stun_transaction_init(
      &transaction,
      (stun_view_t){.size = sizeof(buffer_bytes), .data = buffer_bytes},
      nullptr);

  // with credentials the request carries USERNAME and is signed with the
  // password
  stun_attribute_t attributes[1] = {};
  if (password != nullptr) {
    attributes[0] = (stun_attribute_t){
        .type = STUN_ATTRIBUTE_USERNAME,
        .username = {.size = strlen(user), .data = (uint8_t const *)user},
    };
  }

  stun_const_view_t const key =
      password == nullptr
          ? (stun_const_view_t){}
          : (stun_const_view_t){.size = strlen(password),
                                .data = (uint8_t const *)password};
  auto const result = stun_agent_request(
      agent, &transaction, STUN_METHOD_BINDING, key,
      password == nullptr ? 0 : 1, password == nullptr ? nullptr : attributes);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "stun_agent_request: %s\n", result_name(result));
    return EXIT_FAILURE;
  }

  app_t app = {
      .socket = fd,
      .exit_status = EXIT_FAILURE,
      .running = true,
      .password = password,
  };
  while (app.running) {
    wait_readable(fd, stun_agent_deadline(agent));

    static uint8_t data[1500];
    ssize_t size;
    while ((size = recv(fd, data, sizeof(data), MSG_DONTWAIT)) >= 0) {
      auto const event = stun_agent_receive(agent, (size_t)size, data);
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
