// Asks a STUN server for the address it sees us at, with long-term
// credentials: the first request goes out bare, and the server's 401 says
// which realm, nonce and password algorithm to sign the retry under.
//
//   stun-long-term-client -u user -p password stun.example.org

#include "common.h"

#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static constexpr int MAX_RETRIES = 5;

// the credentials, what the server's challenges have taught, and the
// request they go out with
typedef struct long_term {
  client_t *client;
  stun_auth_long_term_client_t credential;
  /// challenges answered with a retry so far
  int retries;
  /// the whole request buffer, lent again for each retry
  stun_view_t buffer;
} long_term_t;

// send the request with whatever the challenges have taught so far
static stun_result_t send_request(long_term_t *long_term,
                                  stun_transaction_t *transaction) {
  auto body = stun_transaction_init(transaction, long_term->buffer, nullptr);
  return stun_auth_long_term_client_request(
      &long_term->credential, long_term->client->agent, transaction,
      STUN_METHOD_BINDING, long_term->client->retransmit, &body);
}

// send again with what the challenge taught
static client_state_t retry(long_term_t *long_term,
                            stun_transaction_t *transaction) {
  if (long_term->retries >= MAX_RETRIES) {
    fprintf(stderr, "the server kept sending challenges\n");
    return FAILED;
  }

  long_term->retries += 1;
  auto const result = send_request(long_term, transaction);
  if (result != STUN_RESULT_OK) {
    fprintf(stderr, "request: %s\n", result_name(result));
    return FAILED;
  }

  return WAITING;
}

static client_state_t on_response(stun_event_t const *event, void *ctx) {
  long_term_t *const long_term = ctx;
  stun_transaction_t *const transaction = event->response.transaction;

  switch (stun_auth_long_term_client_check(&long_term->credential, transaction,
                                           event->response.message,
                                           event->response.attributes)) {
  case STUN_AUTH_RETRY:
    return retry(long_term, transaction);
  case STUN_AUTH_VERIFIED:
    return print_answer(&event->response.message, event->response.attributes)
               ? SUCCEEDED
               : FAILED;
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

// the options, false on an unknown one or without both the user and the
// password
static bool parse_options(int argc, char *argv[], credentials_t *credentials) {
  *credentials = (credentials_t){};
  int opt;
  while ((opt = getopt(argc, argv, "u:p:")) != -1) {
    switch (opt) {
    case 'u':
      credentials->user = optarg;
      break;
    case 'p':
      credentials->password = optarg;
      break;
    default:
      return false;
    }
  }

  return credentials->user != nullptr && credentials->password != nullptr;
}

static void usage(char const *program) {
  fprintf(stderr, "usage: %s -u user -p password <server>\n", program);
  fprintf(stderr, "       server is host[:port] or [host][:port], port 3478 by "
                  "default\n"
                  "       the password is used byte for byte, with no Unicode\n"
                  "       normalization; ASCII passwords need none\n");
}

int main(int argc, char *argv[]) {
  credentials_t credentials;
  if (!parse_options(argc, argv, &credentials) || argc - optind != 1) {
    usage(argv[0]);
    return EXIT_FAILURE;
  }

  client_t client;
  if (!client_begin(argv[optind], &client)) {
    return EXIT_FAILURE;
  }

  // what the challenges teach, kept for the whole exchange: a realm and a
  // nonce at their largest, and a list of algorithms
  uint8_t learned[STUN_REALM_MAX + STUN_NONCE_MAX + 64];
  // the transaction and its buffer outlive the exchange's last event
  stun_transaction_t transaction;
  uint8_t buffer[MAX_REQUEST_SIZE];
  long_term_t long_term = {
      .client = &client,
      .credential =
          {
              .username = view_of(credentials.user),
              .password = view_of(credentials.password),
              .learned = {.size = sizeof(learned), .data = learned},
          },
      .buffer = {.size = sizeof(buffer), .data = buffer},
  };

  // the first request goes out bare: the 401 says what to sign under
  auto const result = send_request(&long_term, &transaction);
  auto const state = client_run(&client, result, on_response, &long_term);

  client_end(&client);
  return state == SUCCEEDED ? EXIT_SUCCESS : EXIT_FAILURE;
}
