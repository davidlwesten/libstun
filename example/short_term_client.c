// Asks a STUN server for the address it sees us at, with short-term
// credentials: the request is signed with the password, and the answer
// only counts if it is signed with it too.
//
//   stun-short-term-client -u user -p password stun.example.org
//   stun-short-term-client -u user -p password -i sha256 stun.example.org

#include "common.h"

#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static client_state_t on_response(stun_event_t const *event, void *ctx) {
  stun_auth_short_term_client_t const *const credential = ctx;
  if (stun_auth_short_term_client_check(
          credential, event->response.attributes) != STUN_AUTH_VERIFIED) {
    fprintf(stderr, "the answer failed the credential check\n");
    return FAILED;
  }

  return print_answer(&event->response.message, event->response.attributes)
             ? SUCCEEDED
             : FAILED;
}

// -i's argument, false for one it doesn't name
static bool parse_integrity(char const *name,
                            stun_integrity_algorithm_t *algorithm) {
  if (strcmp(name, "sha1") == 0) {
    *algorithm = STUN_INTEGRITY_SHA1;
    return true;
  }

  if (strcmp(name, "sha256") == 0) {
    *algorithm = STUN_INTEGRITY_SHA256;
    return true;
  }

  return false;
}

// the options, false on an unknown one or without both the user and the
// password
static bool parse_options(int argc,
                          char *argv[],
                          credentials_t *credentials,
                          stun_integrity_algorithm_t *algorithm) {
  *credentials = (credentials_t){};
  *algorithm = STUN_INTEGRITY_SHA1;
  int opt;
  while ((opt = getopt(argc, argv, "u:p:i:")) != -1) {
    switch (opt) {
    case 'u':
      credentials->user = optarg;
      break;
    case 'p':
      credentials->password = optarg;
      break;
    case 'i':
      if (!parse_integrity(optarg, algorithm)) {
        return false;
      }
      break;
    default:
      return false;
    }
  }

  return credentials->user != nullptr && credentials->password != nullptr;
}

static void usage(char const *program) {
  fprintf(stderr, "usage: %s -u user -p password [-i sha1|sha256] <server>\n",
          program);
  fprintf(stderr,
          "       server is host[:port] or [host][:port], port 3478 by "
          "default\n"
          "       the password is used byte for byte, with no Unicode\n"
          "       normalization; ASCII passwords need none\n"
          "       -i signs with MESSAGE-INTEGRITY (sha1, the default,\n"
          "       which ICE agents expect) or MESSAGE-INTEGRITY-SHA256\n");
}

int main(int argc, char *argv[]) {
  credentials_t credentials;
  stun_integrity_algorithm_t algorithm;
  if (!parse_options(argc, argv, &credentials, &algorithm) ||
      argc - optind != 1) {
    usage(argv[0]);
    return EXIT_FAILURE;
  }

  client_t client;
  if (!client_begin(argv[optind], &client)) {
    return EXIT_FAILURE;
  }

  stun_auth_short_term_client_t credential = {
      .username = view_of(credentials.user),
      .password = view_of(credentials.password),
      .algorithm = algorithm,
  };

  // the transaction and its buffer outlive the exchange's last event
  stun_transaction_t transaction;
  uint8_t buffer[MAX_REQUEST_SIZE];
  auto body = stun_transaction_init(
      &transaction, (stun_view_t){.size = sizeof(buffer), .data = buffer},
      nullptr);
  auto const result = stun_auth_short_term_client_request(
      &credential, client.agent, &transaction, STUN_METHOD_BINDING,
      client.retransmit, &body);
  auto const state = client_run(&client, result, on_response, &credential);

  client_end(&client);
  return state == SUCCEEDED ? EXIT_SUCCESS : EXIT_FAILURE;
}
