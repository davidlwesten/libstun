// Asks a STUN server for the address it sees us at:
//
//   stun-client stun.example.org
//   stun-client 192.0.2.1:3478
//   stun-client '[2001:db8::1]:3478'

#include "common.h"

#include <byo/stun/stun.h>

#include <stdio.h>
#include <stdlib.h>

static client_state_t on_response(stun_event_t const *event, void * /*ctx*/) {
  return print_answer(&event->response.message, event->response.attributes)
             ? SUCCEEDED
             : FAILED;
}

int main(int argc, char *argv[]) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <server>\n", argv[0]);
    fprintf(stderr,
            "       server is host[:port] or [host][:port], port 3478 by "
            "default\n");
    return EXIT_FAILURE;
  }

  client_t client;
  if (!client_begin(argv[1], &client)) {
    return EXIT_FAILURE;
  }

  // the transaction and its buffer outlive the exchange's last event
  stun_transaction_t transaction;
  uint8_t buffer[MAX_REQUEST_SIZE];
  auto const body = stun_transaction_init(
      &transaction, (stun_view_t){.size = sizeof(buffer), .data = buffer},
      nullptr);
  auto const result =
      stun_agent_request(client.agent, &transaction, STUN_METHOD_BINDING,
                         client.retransmit, (stun_integrity_t){}, &body);
  auto const state = client_run(&client, result, on_response, nullptr);

  client_end(&client);
  return state == SUCCEEDED ? EXIT_SUCCESS : EXIT_FAILURE;
}
