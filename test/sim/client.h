#pragma once

#include <byo/stun/stun.h>

static constexpr size_t SIM_SLOTS = 16;
static constexpr size_t SIM_BUFFER_SIZE = 548;

typedef struct sim_io {
  void (*on_send)(void *ctx,
                  stun_transaction_t *transaction,
                  size_t size,
                  uint8_t const data[size],
                  stun_view_t buffer);
  void (*on_event)(void *ctx, stun_event_t const *event);
  void (*on_request)(void *ctx, stun_transaction_t *transaction);
  void (*on_indication_queued)(void *ctx, stun_transaction_t *transaction);
  void (*on_indication_sent)(void *ctx, stun_transaction_t *transaction);
  void (*on_cancelled)(void *ctx, stun_transaction_t *transaction);
  void *ctx;
} sim_io_t;

typedef enum sim_slot_state {
  SIM_SLOT_FREE,
  SIM_SLOT_ACQUIRED,
  SIM_SLOT_REQUESTED,
  SIM_SLOT_INDICATION,
  SIM_SLOT_INDICATION_SENT,
} sim_slot_state_t;

struct sim_client {
  stun_agent_t *agent;
  sim_io_t io;
  sim_slot_state_t slots[SIM_SLOTS];
  stun_transaction_t transactions[SIM_SLOTS];
  uint8_t buffers[SIM_SLOTS][SIM_BUFFER_SIZE];
};
typedef struct sim_client sim_client_t;

bool sim_client_start(sim_client_t *client, stun_rng_t rng, sim_io_t io);

void sim_client_end(sim_client_t *client);

bool sim_client_acquire(sim_client_t *client,
                        stun_transaction_t **transaction,
                        stun_view_t *buffer);

int sim_client_request(sim_client_t *client,
                       stun_transaction_t *transaction,
                       stun_view_t buffer);

int sim_client_indication(sim_client_t *client,
                          stun_transaction_t *transaction,
                          stun_view_t buffer);

int sim_client_cancel(sim_client_t *client, stun_transaction_t *transaction);

stun_optional_time_ms_t sim_client_run(sim_client_t *client,
                                       stun_time_ms_t now);

/** Returns the buffer view for a transaction's slot. */
stun_view_t sim_client_buffer(sim_client_t const *client,
                              stun_transaction_t *transaction);
