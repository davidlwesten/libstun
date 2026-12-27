#pragma once

#include <byo/stun/stun.h>

static constexpr size_t SIM_MAX_REQUESTS = 16;
static constexpr size_t SIM_SEND_COPY_SIZE = 548;

typedef struct sim_observed_request {
  bool has_outcome;
  stun_transaction_t *transaction;
  void *expected_ctx;
  size_t send_count;
  size_t first_send_size;
  uint8_t first_send_bytes[SIM_SEND_COPY_SIZE];

  enum {
    SIM_OUTCOME_SUCCESS = 0,
    SIM_OUTCOME_NO_ADDRESS,
    SIM_OUTCOME_ERROR,
    SIM_OUTCOME_FAILURE_TIMEOUT,
    SIM_OUTCOME_CANCELLED,
    SIM_OUTCOME_INDICATION_SENT,
  } outcome;
  uint16_t error_code;
  stun_socket_address_t mapped_address;
  /// The first ALTERNATE-SERVER of an error, if it had one
  bool has_alternate;
  stun_socket_address_t alternate_server;
} sim_observed_request_t;

typedef struct sim_observer {
  /// The address the server sees the client at, carried in XOR-MAPPED-ADDRESS
  stun_socket_address_t mapped;
  size_t count;
  sim_observed_request_t requests[SIM_MAX_REQUESTS];
} sim_observer_t;

void sim_observer_start(sim_observer_t *observer, stun_socket_address_t mapped);

void sim_observer_on_request(sim_observer_t *observer,
                             stun_transaction_t *transaction);

void sim_observer_on_event(sim_observer_t *observer, stun_event_t const *event);

void sim_observer_on_send(sim_observer_t *observer,
                          stun_transaction_t *transaction,
                          stun_view_t buffer);

/** Compares the slot's current contents with the first SEND's bytes. */
void sim_observer_verify_buffer(sim_observer_t *observer,
                                stun_transaction_t *transaction,
                                stun_view_t buffer);

void sim_observer_on_indication_sent(sim_observer_t *observer,
                                     stun_transaction_t *transaction);

void sim_observer_on_cancel(sim_observer_t *observer,
                            stun_transaction_t *transaction);

sim_observed_request_t const *
sim_observer_find(sim_observer_t const *observer,
                  stun_transaction_t *transaction);
