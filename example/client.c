// Asks a STUN server for the address it sees us at:
//
//   stun-client stun.example.org
//   stun-client 192.0.2.1:3478
//   stun-client '[2001:db8::1]:3478'
//   stun-client -u user -p password stun.example.org
//   stun-client -u user -p password -r example.org stun.example.org

#include "common.h"

#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// room for the largest long-term retry: the 20-byte header, a USERNAME
// of up to 513 bytes, a REALM and a NONCE of up to 763 value bytes each
// with their 4-byte attribute headers padded to 4, MESSAGE-INTEGRITY at
// 24 bytes, and FINGERPRINT at 8
static constexpr size_t max_request_size =
    20 + 513 + 2 * ((4 + 763 + 3) / 4 * 4) + 24 + 8;

typedef struct app app_t;

/// what to do with an answer, picked when the mode starts
typedef void (*response_handler)(stun_event_t const *event, app_t *app);

typedef struct app {
  /// connected, so only the server's datagrams arrive
  int socket;
  int exit_status;
  bool running;
  stun_agent_t *agent;
  /// the request's transaction, re-sent when a challenge is answered
  stun_transaction_t *transaction;
  uint8_t *buffer;
  size_t buffer_size;
  response_handler on_response;
} app_t;

// print the mapped address, or why there wasn't one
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

static void plain_response(stun_event_t const *event, app_t *app) {
  app->exit_status =
      print_response(&event->response.message, event->response.attributes);
  app->running = false;
}

static void short_term_response(stun_event_t const *event, app_t *app) {
  stun_auth_client_t *const client =
      (stun_auth_client_t *)event->response.transaction->ctx;

  if (stun_auth_client_response(client, event->response.message,
                                event->response.attributes) !=
      STUN_AUTH_VERIFIED) {
    fprintf(stderr, "the answer failed the credential check\n");
    app->exit_status = EXIT_FAILURE;
  } else {
    app->exit_status =
        print_response(&event->response.message, event->response.attributes);
  }

  app->running = false;
}

// long-term credentials and what the server's challenges have taught
typedef struct long_term {
  stun_auth_long_term_client_t client;
  /// the realm -r named, the only one to answer a challenge under
  char const *realm;
  /// challenges answered with a retry so far
  int retries;
  uint8_t realm_buffer[763];
  uint8_t nonce_buffer[763];
} long_term_t;

static constexpr int MAX_RETRIES = 5;

static void long_term_response(stun_event_t const *event, app_t *app) {
  long_term_t *const long_term =
      (long_term_t *)event->response.transaction->ctx;

  auto const verdict = stun_auth_long_term_client_response(
      &long_term->client, app->transaction, event->response.message,
      event->response.attributes);

  if (verdict == STUN_AUTH_RETRY) {
    size_t const wanted = strlen(long_term->realm);
    if (long_term->client.realm_size != wanted ||
        memcmp(long_term->realm_buffer, long_term->realm, wanted) != 0) {
      fprintf(stderr,
              "the server challenged under realm %.*s, which isn't the\n"
              "realm these credentials are for\n",
              (int)long_term->client.realm_size,
              (char const *)long_term->realm_buffer);
      app->exit_status = EXIT_FAILURE;
      app->running = false;
      return;
    }

    if (long_term->retries >= MAX_RETRIES) {
      fprintf(stderr, "the server kept sending challenges\n");
      app->exit_status = EXIT_FAILURE;
      app->running = false;
      return;
    }

    // send again with what the challenge taught
    long_term->retries += 1;
    stun_transaction_init(
        app->transaction,
        (stun_view_t){.size = app->buffer_size, .data = app->buffer},
        long_term);

    auto const result = stun_auth_long_term_client_request(
        &long_term->client, app->agent, app->transaction, STUN_METHOD_BINDING,
        0, nullptr);

    if (result != STUN_RESULT_OK) {
      fprintf(stderr, "request: %s\n", result_name(result));
      app->exit_status = EXIT_FAILURE;
      app->running = false;
    }

    return;
  }

  switch (verdict) {
  case STUN_AUTH_VERIFIED:
    app->exit_status =
        print_response(&event->response.message, event->response.attributes);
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
}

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
    app->on_response(event, app);
    break;
  case STUN_EVENT_FAILURE:
    fprintf(stderr, "no usable answer from the server\n");
    app->running = false;
    break;
  default:
    break;
  }
}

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

  endpoint_t const endpoint = resolve(&server, AF_UNSPEC, false);
  int const fd = udp_socket(endpoint.address.ss_family);
  if (connect(fd, (struct sockaddr const *)&endpoint.address,
              endpoint.length) == -1) {
    perror("connect");
    return EXIT_FAILURE;
  }

  stun_agent_t *const agent =
      stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  if (!agent) {
    fprintf(stderr, "out of memory\n");
    return EXIT_FAILURE;
  }

  // the transaction and its buffer outlive the loop's last event
  stun_transaction_t transaction;
  uint8_t buffer_bytes[max_request_size];
  stun_view_t const buffer = {
      .size = sizeof(buffer_bytes),
      .data = buffer_bytes,
  };

  stun_auth_client_t client = {};
  long_term_t long_term = {};
  response_handler on_response = plain_response;
  stun_result_t result;

  if (realm != nullptr) {
    long_term = (long_term_t){
        .client =
            {
                .username = {.size = strlen(user),
                             .data = (uint8_t const *)user},
                .password = {.size = strlen(password),
                             .data = (uint8_t const *)password},
                .realm =
                    {
                        .size = sizeof(long_term.realm_buffer),
                        .data = long_term.realm_buffer,
                    },
                .nonce = {.size = sizeof(long_term.nonce_buffer),
                          .data = long_term.nonce_buffer},
            },
        .realm = realm,
    };

    // the first request goes out bare: the 401 says what to sign under
    stun_transaction_init(&transaction, buffer, &long_term);
    on_response = long_term_response;
    result = stun_auth_long_term_client_request(
        &long_term.client, agent, &transaction, STUN_METHOD_BINDING, 0,
        nullptr);
  } else if (password != nullptr) {
    client = (stun_auth_client_t){
        .username = {.size = strlen(user), .data = (uint8_t const *)user},
        .password = {.size = strlen(password),
                     .data = (uint8_t const *)password},
    };

    stun_transaction_init(&transaction, buffer, &client);
    on_response = short_term_response;
    result = stun_auth_client_request(&client, agent, &transaction,
                                      STUN_METHOD_BINDING, 0, nullptr);
  } else {
    stun_transaction_init(&transaction, buffer, nullptr);
    result = stun_agent_request(agent, &transaction, STUN_METHOD_BINDING,
                                (stun_const_view_t){}, 0, nullptr);
  }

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
      .on_response = on_response,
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
