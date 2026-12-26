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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// the 576-byte IPv4 packet a UDP request should stay within when the path
// MTU is unknown, less the 20-byte IP and 8-byte UDP headers; IPv6 allows
// more, and a challenge too large for it fails the send with NO_SPACE
static constexpr size_t MAX_REQUEST_SIZE = 576 - 20 - 8;

typedef enum state {
  WAITING,
  SUCCEEDED,
  FAILED,
} state_t;

/// what to do with an answer, picked when the mode starts; WAITING when
/// it sent the request again
typedef state_t (*response_handler)(stun_event_t const *event,
                                    stun_agent_t *agent);

typedef struct app {
  /// connected, so only the server's datagrams arrive
  int socket;
  state_t state;
  stun_agent_t *agent;
  response_handler on_response;
} app_t;

// print the mapped address, or why there wasn't one; true for the address
static bool print_response(stun_message_t const *message,
                           stun_attribute_iterator_t *attributes) {
  bool const success = message->message_class == STUN_CLASS_SUCCESS;
  bool found = false;
  stun_socket_address_t mapped;
  uint16_t error_code;

  for (auto next = stun_attribute_next(attributes); next.has_value;
       next = stun_attribute_next(attributes)) {
    if (success && next.value.type == STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS) {
      found = true;
      mapped = stun_xor_address_decode(next.value.xor_mapped_address,
                                       message->transaction_id);
    } else if (!success && next.value.type == STUN_ATTRIBUTE_ERROR_CODE) {
      found = true;
      error_code = next.value.error_code;
    }
  }

  if (message->unknown.count > 0) {
    fprintf(stderr,
            "the server's answer has a comprehension-required attribute it "
            "doesn't know: 0x%04X\n",
            message->unknown.types[0]);
    return false;
  }

  if (!found) {
    fprintf(stderr, success ? "the server's answer has no mapped address\n"
                            : "the server answered with an error but no "
                              "code\n");
    return false;
  }

  if (!success) {
    fprintf(stderr, "the server answered with error %u\n", error_code);
    return false;
  }

  print_address(&mapped);
  return true;
}

static state_t plain_response(stun_event_t const *event,
                              stun_agent_t * /*agent*/) {
  return print_response(&event->response.message, event->response.attributes)
             ? SUCCEEDED
             : FAILED;
}

static state_t short_term_response(stun_event_t const *event,
                                   stun_agent_t *agent) {
  stun_auth_short_term_client_t *const client =
      (stun_auth_short_term_client_t *)event->response.transaction->ctx;

  if (stun_auth_short_term_client_check(client, event->response.attributes) !=
      STUN_AUTH_VERIFIED) {
    fprintf(stderr, "the answer failed the credential check\n");
    return FAILED;
  }

  return plain_response(event, agent);
}

// long-term credentials and what the server's challenges have taught
typedef struct long_term {
  stun_auth_long_term_client_t client;
  /// the realm -r named, the only one to answer a challenge under
  stun_const_view_t expected_realm;
  /// challenges answered with a retry so far
  int retries;
  /// the whole request buffer, lent again for each retry
  stun_view_t buffer;
  uint8_t realm_storage[STUN_REALM_MAX];
  uint8_t nonce_storage[STUN_NONCE_MAX];
} long_term_t;

static constexpr int MAX_RETRIES = 5;

// send the request with whatever the challenges have taught so far
static stun_result_t long_term_send(long_term_t *long_term,
                                    stun_transaction_t *transaction,
                                    stun_agent_t *agent) {
  auto body = stun_transaction_init(transaction, long_term->buffer, long_term);
  return stun_auth_long_term_client_request(
      &long_term->client, agent, transaction, STUN_METHOD_BINDING, &body);
}

// send again with what the challenge taught
static state_t long_term_retry(long_term_t *long_term,
                               stun_transaction_t *transaction,
                               stun_agent_t *agent) {
  stun_auth_long_term_client_t const *const client = &long_term->client;
  stun_const_view_t const expected = long_term->expected_realm;
  if (client->realm_size != expected.size ||
      memcmp(client->realm_buffer.data, expected.data, expected.size) != 0) {
    fprintf(stderr,
            "the server challenged under realm %.*s, which isn't the\n"
            "realm these credentials are for\n",
            (int)client->realm_size, (char const *)client->realm_buffer.data);
    return FAILED;
  }

  if (long_term->retries >= MAX_RETRIES) {
    fprintf(stderr, "the server kept sending challenges\n");
    return FAILED;
  }

  long_term->retries += 1;
  auto const result = long_term_send(long_term, transaction, agent);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "request: %s\n", result_name(result));
    return FAILED;
  }

  return WAITING;
}

static state_t long_term_response(stun_event_t const *event,
                                  stun_agent_t *agent) {
  stun_transaction_t *const transaction = event->response.transaction;
  long_term_t *const long_term = (long_term_t *)transaction->ctx;

  switch (stun_auth_long_term_client_check(&long_term->client, transaction,
                                           event->response.message,
                                           event->response.attributes)) {
  case STUN_AUTH_RETRY:
    return long_term_retry(long_term, transaction, agent);
  case STUN_AUTH_VERIFIED:
    return plain_response(event, agent);
  case STUN_AUTH_BAD_REQUEST:
    fprintf(stderr, "the server called our request malformed (400)\n");
    return FAILED;
  case STUN_AUTH_UNAUTHENTICATED:
    fprintf(stderr, "the server refused our credentials\n");
    return FAILED;
  case STUN_AUTH_NO_SPACE:
    fprintf(stderr, "the server's realm or nonce is too big to store\n");
    return FAILED;
  default:
    fprintf(stderr, "the answer failed the credential check\n");
    return FAILED;
  }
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
    app->state = app->on_response(event, app->agent);
    break;
  case STUN_EVENT_FAILURE:
    fprintf(stderr, "no usable answer from the server\n");
    app->state = FAILED;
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

// drive the agent until the exchange the mode started ends
static state_t run(app_t *app) {
  while (app->state == WAITING) {
    static uint8_t data[MAX_DATAGRAM_SIZE];
    size_t size;
    if (wait_readable(app->socket, stun_agent_deadline(app->agent)) &&
        read_datagram(app->socket, sizeof(data), data, &size)) {
      auto const event = stun_agent_receive(
          app->agent, (stun_const_view_t){.size = size, .data = data});
      if (event.has_value) {
        handle_event(&event.value, app);
      }
    }

    stun_optional_event_t event;
    while ((event = stun_agent_poll(app->agent, now())).has_value) {
      handle_event(&event.value, app);
    }
  }

  return app->state;
}

// run the exchange the first request started, or report why it didn't
static state_t start(app_t *app, stun_result_t result) {
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "request: %s\n", result_name(result));
    return FAILED;
  }

  return run(app);
}

static state_t
plain_mode(app_t *app, stun_transaction_t *transaction, stun_view_t buffer) {
  auto const body = stun_transaction_init(transaction, buffer, nullptr);
  app->on_response = plain_response;
  return start(app,
               stun_agent_request(app->agent, transaction, STUN_METHOD_BINDING,
                                  (stun_const_view_t){}, &body));
}

static state_t short_term_mode(app_t *app,
                               credentials_t const *credentials,
                               stun_transaction_t *transaction,
                               stun_view_t buffer) {
  stun_auth_short_term_client_t client = {
      .username = view_of(credentials->user),
      .password = view_of(credentials->password),
  };

  auto body = stun_transaction_init(transaction, buffer, &client);
  app->on_response = short_term_response;
  return start(
      app, stun_auth_short_term_client_request(&client, app->agent, transaction,
                                               STUN_METHOD_BINDING, &body));
}

static state_t long_term_mode(app_t *app,
                              credentials_t const *credentials,
                              stun_transaction_t *transaction,
                              stun_view_t buffer) {
  long_term_t long_term = {
      .client =
          {
              .username = view_of(credentials->user),
              .password = view_of(credentials->password),
              .realm_buffer =
                  {
                      .size = sizeof(long_term.realm_storage),
                      .data = long_term.realm_storage,
                  },
              .nonce_buffer =
                  {
                      .size = sizeof(long_term.nonce_storage),
                      .data = long_term.nonce_storage,
                  },
          },
      .expected_realm = view_of(credentials->realm),
      .buffer = buffer,
  };

  // the first request goes out bare: the 401 says what to sign under
  app->on_response = long_term_response;
  return start(app, long_term_send(&long_term, transaction, app->agent));
}

int main(int argc, char *argv[]) {
  credentials_t credentials;
  if (!parse_credentials(argc, argv, &credentials) || argc - optind != 1) {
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
  uint8_t buffer_bytes[MAX_REQUEST_SIZE];
  stun_view_t const buffer = {
      .size = sizeof(buffer_bytes),
      .data = buffer_bytes,
  };

  app_t app = {
      .socket = fd,
      .state = WAITING,
      .agent = agent,
  };

  state_t state;
  if (credentials.realm != nullptr) {
    state = long_term_mode(&app, &credentials, &transaction, buffer);
  } else if (credentials.password != nullptr) {
    state = short_term_mode(&app, &credentials, &transaction, buffer);
  } else {
    state = plain_mode(&app, &transaction, buffer);
  }

  stun_agent_end(agent);
  close(fd);
  return state == SUCCEEDED ? EXIT_SUCCESS : EXIT_FAILURE;
}
