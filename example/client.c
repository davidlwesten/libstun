// Asks a STUN server for the address it sees us at:
//
//   stun-client stun.example.org
//   stun-client 192.0.2.1:3478
//   stun-client '[2001:db8::1]:3478'
//   stun-client -u user -p password stun.example.org
//   stun-client -u user -p password -s stun.example.org
//   stun-client -u user -p password -l stun.example.org

#include "common.h"

#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <stdio.h>
#include <stdlib.h>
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

// long-term credentials and what the server's challenges have taught
typedef struct long_term {
  stun_auth_long_term_client_t client;
  /// challenges answered with a retry so far
  int retries;
  /// the whole request buffer, lent again for each retry
  stun_view_t buffer;
} long_term_t;

// every transaction's ctx
typedef struct app {
  /// connected, so only the server's datagrams arrive
  int socket;
  state_t state;
  stun_agent_t *agent;
  /// how requests to the server are retransmitted
  stun_retransmit_config_t retransmit;
  /// which credential the request goes out with, and the state for it
  enum {
    PLAIN,
    SHORT_TERM,
    LONG_TERM,
  } mode;
  union {
    /// the credential to send and check with
    stun_auth_short_term_client_t short_term;
    long_term_t long_term;
  };
} app_t;

// print the mapped address, or why there wasn't one; true for the address
static bool print_response(stun_message_t const *message,
                           stun_attribute_iterator_t *attributes) {
  auto const answer = read_binding_answer(message, attributes);

  if (answer.has_unknown) {
    fprintf(stderr,
            "the server's answer has a comprehension-required attribute it "
            "doesn't know: 0x%04X\n",
            answer.unknown_type);
    return false;
  }

  if (answer.success && !answer.has_mapped) {
    fprintf(stderr, "the server's answer has no mapped address\n");
    return false;
  }

  if (!answer.success && answer.error_code == 0) {
    fprintf(stderr, "the server answered with an error but no code\n");
    return false;
  }

  if (answer.error_code == STUN_ERROR_CODE_TRY_ALTERNATE &&
      answer.has_alternate) {
    fprintf(stderr, "the server sends us to ");
    print_address(stderr, &answer.alternate);
    return false;
  }

  if (!answer.success) {
    fprintf(stderr, "the server answered with error %u\n", answer.error_code);
    return false;
  }

  print_address(stdout, &answer.mapped);
  return true;
}

static state_t plain_response(stun_event_t const *event) {
  return print_response(&event->response.message, event->response.attributes)
             ? SUCCEEDED
             : FAILED;
}

static state_t short_term_response(stun_event_t const *event, app_t *app) {
  if (stun_auth_short_term_client_check(
          &app->short_term, event->response.attributes) != STUN_AUTH_VERIFIED) {
    fprintf(stderr, "the answer failed the credential check\n");
    return FAILED;
  }

  return plain_response(event);
}

static constexpr int MAX_RETRIES = 5;

// send the request with whatever the challenges have taught so far
static stun_result_t long_term_send(app_t *app,
                                    stun_transaction_t *transaction) {
  auto body = stun_transaction_init(transaction, app->long_term.buffer, app);
  return stun_auth_long_term_client_request(&app->long_term.client, app->agent,
                                            transaction, STUN_METHOD_BINDING,
                                            app->retransmit, &body);
}

// send again with what the challenge taught
static state_t long_term_retry(app_t *app, stun_transaction_t *transaction) {
  long_term_t *const long_term = &app->long_term;
  if (long_term->retries >= MAX_RETRIES) {
    fprintf(stderr, "the server kept sending challenges\n");
    return FAILED;
  }

  long_term->retries += 1;
  auto const result = long_term_send(app, transaction);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "request: %s\n", result_name(result));
    return FAILED;
  }

  return WAITING;
}

static state_t long_term_response(stun_event_t const *event, app_t *app) {
  stun_transaction_t *const transaction = event->response.transaction;

  switch (stun_auth_long_term_client_check(&app->long_term.client, transaction,
                                           event->response.message,
                                           event->response.attributes)) {
  case STUN_AUTH_RETRY:
    return long_term_retry(app, transaction);
  case STUN_AUTH_VERIFIED:
    return plain_response(event);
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

// what to do with an answer; WAITING when it sent the request again
static state_t on_response(stun_event_t const *event, app_t *app) {
  switch (app->mode) {
  case PLAIN:
    return plain_response(event);
  case SHORT_TERM:
    return short_term_response(event, app);
  case LONG_TERM:
    return long_term_response(event, app);
  }

  unreachable();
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
    app->state = on_response(event, app);
    break;
  case STUN_EVENT_FAILURE:
    fprintf(stderr, "no usable answer from the server\n");
    app->state = FAILED;
    break;
  default:
    break;
  }
}

// the options, false on an unknown one or when the user and password
// don't come together, or -s or -l comes without them, or both come
static bool parse_options(int argc,
                          char *argv[],
                          credentials_t *credentials,
                          bool *sha256,
                          bool *long_term) {
  *credentials = (credentials_t){};
  *sha256 = false;
  *long_term = false;
  int opt;
  while ((opt = getopt(argc, argv, "u:p:sl")) != -1) {
    switch (opt) {
    case 'u':
      credentials->user = optarg;
      break;
    case 'p':
      credentials->password = optarg;
      break;
    case 's':
      *sha256 = true;
      break;
    case 'l':
      *long_term = true;
      break;
    default:
      return false;
    }
  }

  return (credentials->user == nullptr) == (credentials->password == nullptr) &&
         (!(*sha256 || *long_term) || credentials->password != nullptr) &&
         !(*sha256 && *long_term);
}

static void usage(char const *program) {
  fprintf(stderr, "usage: %s [-u user -p password [-s | -l]] <server>\n",
          program);
  fprintf(stderr, "       server is host[:port] or [host][:port], port 3478 by "
                  "default\n"
                  "       the password is used byte for byte, with no Unicode\n"
                  "       normalization; ASCII passwords need none\n"
                  "       with -s, requests are signed with\n"
                  "       MESSAGE-INTEGRITY-SHA256, else MESSAGE-INTEGRITY\n"
                  "       with -l, credentials are long-term: the first\n"
                  "       request goes out bare and the server's 401 says\n"
                  "       which realm to authenticate under\n");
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
  auto const body = stun_transaction_init(transaction, buffer, app);
  app->mode = PLAIN;
  return start(app, stun_agent_request(app->agent, transaction,
                                       STUN_METHOD_BINDING, app->retransmit,
                                       (stun_integrity_t){}, &body));
}

static state_t short_term_mode(app_t *app,
                               credentials_t const *credentials,
                               stun_integrity_algorithm_t algorithm,
                               stun_transaction_t *transaction,
                               stun_view_t buffer) {
  app->mode = SHORT_TERM;
  app->short_term = (stun_auth_short_term_client_t){
      .username = view_of(credentials->user),
      .password = view_of(credentials->password),
      .algorithm = algorithm,
  };

  auto body = stun_transaction_init(transaction, buffer, app);
  return start(app, stun_auth_short_term_client_request(
                        &app->short_term, app->agent, transaction,
                        STUN_METHOD_BINDING, app->retransmit, &body));
}

static state_t long_term_mode(app_t *app,
                              credentials_t const *credentials,
                              stun_transaction_t *transaction,
                              stun_view_t buffer) {
  // what the challenges teach, kept for the whole exchange, which runs
  // before this returns
  uint8_t realm[STUN_REALM_MAX];
  uint8_t nonce[STUN_NONCE_MAX];

  app->mode = LONG_TERM;
  app->long_term = (long_term_t){
      .client =
          {
              .username = view_of(credentials->user),
              .password = view_of(credentials->password),
              .realm_buffer = {.size = sizeof(realm), .data = realm},
              .nonce_buffer = {.size = sizeof(nonce), .data = nonce},
          },
      .buffer = buffer,
  };

  // the first request goes out bare: the 401 says what to sign under
  return start(app, long_term_send(app, transaction));
}

int main(int argc, char *argv[]) {
  credentials_t credentials;
  bool sha256;
  bool long_term;
  if (!parse_options(argc, argv, &credentials, &sha256, &long_term) ||
      argc - optind != 1) {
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
      .retransmit = {.rto = STUN_RETRANSMIT_DEFAULT_RTO,
                     .attempts = STUN_RETRANSMIT_DEFAULT_ATTEMPTS,
                     .last_wait = STUN_RETRANSMIT_DEFAULT_LAST_WAIT},
  };

  state_t state;
  if (long_term) {
    state = long_term_mode(&app, &credentials, &transaction, buffer);
  } else if (credentials.password != nullptr) {
    state =
        short_term_mode(&app, &credentials,
                        sha256 ? STUN_INTEGRITY_SHA256 : STUN_INTEGRITY_SHA1,
                        &transaction, buffer);
  } else {
    state = plain_mode(&app, &transaction, buffer);
  }

  stun_agent_end(agent);
  close(fd);
  return state == SUCCEEDED ? EXIT_SUCCESS : EXIT_FAILURE;
}
