#include "client.h"
#include "byo/stun/stun.h"

#include <string.h>

bool sim_client_start(sim_client_t *client, stun_rng_t rng, sim_io_t io) {
  client->io = io;
  client->retransmit = (stun_retransmit_config_t){
      .rto = STUN_RETRANSMIT_DEFAULT_RTO,
      .attempts = STUN_RETRANSMIT_DEFAULT_ATTEMPTS,
      .last_wait = STUN_RETRANSMIT_DEFAULT_LAST_WAIT};
  client->agent = stun_agent_begin((stun_config_t){.rng = rng});
  memset(client->slots, 0, sizeof(client->slots));

  return client->agent != nullptr;
}

void sim_client_end(sim_client_t *client) {
  stun_agent_end(client->agent);
  client->agent = nullptr;
}

static size_t find_slot(sim_client_t const *client) {
  for (size_t i = 0; i < SIM_SLOTS; ++i) {
    if (client->slots[i] == SIM_SLOT_FREE) {
      return i;
    }
  }
  return SIM_SLOTS;
}

static size_t slot_of(sim_client_t const *client,
                      stun_transaction_t const *transaction) {
  sim_slot_state_t const *const slot_state =
      (sim_slot_state_t const *)transaction->ctx;
  for (size_t i = 0; i < SIM_SLOTS; ++i) {
    if (&client->slots[i] == slot_state) {
      return i;
    }
  }
  return SIM_SLOTS;
}

bool sim_client_acquire(sim_client_t *client,
                        stun_transaction_t **transaction) {
  auto const slot = find_slot(client);
  if (slot == SIM_SLOTS) {
    return false;
  }

  client->slots[slot] = SIM_SLOT_ACQUIRED;
  stun_transaction_init(
      &client->transactions[slot],
      (stun_view_t){.size = SIM_BUFFER_SIZE, .data = client->buffers[slot]},
      &client->slots[slot]);
  *transaction = &client->transactions[slot];
  return true;
}

stun_result_t sim_client_request(sim_client_t *client,
                                 stun_transaction_t *transaction) {
  auto const slot = slot_of(client, transaction);
  if (slot >= SIM_SLOTS) {
    return STUN_RESULT_INVALID;
  }

  auto const body = stun_transaction_init(transaction, transaction->message,
                                          transaction->ctx);
  auto const result =
      stun_agent_request(client->agent, transaction, STUN_METHOD_BINDING,
                         &client->retransmit, (stun_const_view_t){}, &body);

  if (result == STUN_RESULT_OK) {
    client->slots[slot] = SIM_SLOT_REQUESTED;
    client->io.on_request(client->io.ctx, transaction);
  } else if (client->slots[slot] == SIM_SLOT_ACQUIRED) {
    client->slots[slot] = SIM_SLOT_FREE;
  }

  return result;
}

stun_result_t sim_client_indication(sim_client_t *client,
                                    stun_transaction_t *transaction) {
  auto const slot = slot_of(client, transaction);
  if (slot >= SIM_SLOTS) {
    return STUN_RESULT_INVALID;
  }

  auto const body = stun_transaction_init(transaction, transaction->message,
                                          transaction->ctx);
  auto const result =
      stun_agent_indication(client->agent, transaction, STUN_METHOD_BINDING,
                            (stun_const_view_t){}, &body);

  if (result == STUN_RESULT_OK) {
    client->slots[slot] = SIM_SLOT_INDICATION;
    client->io.on_indication_queued(client->io.ctx, transaction);
  } else if (client->slots[slot] == SIM_SLOT_ACQUIRED) {
    client->slots[slot] = SIM_SLOT_FREE;
  }

  return result;
}

stun_result_t sim_client_cancel(sim_client_t *client,
                                stun_transaction_t *transaction) {
  auto const slot = slot_of(client, transaction);
  if (slot >= SIM_SLOTS) {
    return STUN_RESULT_INVALID;
  }

  stun_agent_cancel(client->agent, transaction);

  if (client->slots[slot] == SIM_SLOT_REQUESTED ||
      client->slots[slot] == SIM_SLOT_INDICATION) {
    client->slots[slot] = SIM_SLOT_FREE;
    client->io.on_cancelled(client->io.ctx, transaction);
  } else if (client->slots[slot] == SIM_SLOT_ACQUIRED) {
    client->slots[slot] = SIM_SLOT_FREE;
  }

  return STUN_RESULT_OK;
}

static void handle_event(sim_client_t *client, stun_event_t const *event) {
  switch (event->type) {
  case STUN_EVENT_SEND: {
    auto const slot = slot_of(client, event->send.transaction);
    // the observer fails the run on a SEND for a transaction not in a slot
    stun_view_t buffer = (slot < SIM_SLOTS)
                             ? (stun_view_t){.size = SIM_BUFFER_SIZE,
                                             .data = client->buffers[slot]}
                             : (stun_view_t){};
    client->io.on_send(client->io.ctx, event->send.transaction, buffer);
    if (slot < SIM_SLOTS && client->slots[slot] == SIM_SLOT_INDICATION) {
      // the agent let go of the transaction before returning the SEND
      client->io.on_indication_sent(client->io.ctx, event->send.transaction);
      client->slots[slot] = SIM_SLOT_FREE;
    }
    break;
  }
  case STUN_EVENT_RESPONSE:
  case STUN_EVENT_FAILURE: {
    stun_transaction_t *txn = (event->type == STUN_EVENT_RESPONSE)
                                  ? event->response.transaction
                                  : event->failure.transaction;
    auto const slot = slot_of(client, txn);
    if (slot < SIM_SLOTS) {
      client->slots[slot] = SIM_SLOT_FREE;
    }
    client->io.on_event(client->io.ctx, event);
    break;
  }
  case STUN_EVENT_INDICATION:
  case STUN_EVENT_REQUEST:
    client->io.on_event(client->io.ctx, event);
    break;
  }
}

stun_optional_time_ms_t sim_client_run(sim_client_t *client,
                                       stun_time_ms_t now) {
  for (;;) {
    auto const event = stun_agent_poll(client->agent, now);
    if (!event.has_value) {
      break;
    }
    handle_event(client, &event.value);
  }

  return stun_agent_deadline(client->agent);
}

void sim_client_receive(sim_client_t *client,
                        size_t size,
                        uint8_t const data[size]) {
  auto const result =
      stun_agent_receive(client->agent, (stun_const_view_t){size, data});
  if (result.has_value) {
    handle_event(client, &result.value);
  }
}

stun_view_t sim_client_buffer(sim_client_t const *client,
                              stun_transaction_t *transaction) {
  auto const slot = slot_of(client, transaction);
  if (slot >= SIM_SLOTS) {
    return (stun_view_t){.size = 0, .data = nullptr};
  }
  return (stun_view_t){
      .size = SIM_BUFFER_SIZE,
      .data = (uint8_t *)client->buffers[slot],
  };
}
