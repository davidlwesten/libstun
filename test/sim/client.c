#include "client.h"

#include <errno.h>
#include <string.h>

bool sim_client_start(sim_client_t *client, stun_rng_t rng, sim_io_t io) {
  client->io = io;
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
  for (size_t i = 0; i < SIM_SLOTS; ++i) {
    if (&client->transactions[i] == transaction) {
      return i;
    }
  }
  return SIM_SLOTS;
}

bool sim_client_acquire(sim_client_t *client,
                        stun_transaction_t **transaction,
                        stun_view_t *buffer) {
  auto const slot = find_slot(client);
  if (slot == SIM_SLOTS) {
    return false;
  }

  client->slots[slot] = SIM_SLOT_ACQUIRED;
  *transaction = &client->transactions[slot];
  *buffer =
      (stun_view_t){.size = SIM_BUFFER_SIZE, .data = client->buffers[slot]};
  return true;
}

int sim_client_request(sim_client_t *client,
                       stun_transaction_t *transaction,
                       stun_view_t buffer) {
  auto const slot = slot_of(client, transaction);
  if (slot >= SIM_SLOTS || buffer.data != client->buffers[slot]) {
    if (slot < SIM_SLOTS && client->slots[slot] == SIM_SLOT_ACQUIRED) {
      client->slots[slot] = SIM_SLOT_FREE;
    }
    return EINVAL;
  }

  auto const result = stun_agent_request(client->agent, transaction, buffer,
                                         STUN_METHOD_BINDING, 0, nullptr);

  if (result == 0) {
    client->slots[slot] = SIM_SLOT_REQUESTED;
    client->io.on_request(client->io.ctx, transaction);
  } else if (client->slots[slot] == SIM_SLOT_ACQUIRED) {
    client->slots[slot] = SIM_SLOT_FREE;
  }

  return result;
}

int sim_client_indication(sim_client_t *client,
                          stun_transaction_t *transaction,
                          stun_view_t buffer) {
  auto const slot = slot_of(client, transaction);
  if (slot >= SIM_SLOTS || buffer.data != client->buffers[slot]) {
    if (slot < SIM_SLOTS && client->slots[slot] == SIM_SLOT_ACQUIRED) {
      client->slots[slot] = SIM_SLOT_FREE;
    }
    return EINVAL;
  }

  auto const result = stun_agent_indication(client->agent, transaction, buffer,
                                            STUN_METHOD_BINDING, 0, nullptr);

  if (result == 0) {
    client->slots[slot] = SIM_SLOT_INDICATION;
    client->io.on_indication_queued(client->io.ctx, transaction);
  } else if (client->slots[slot] == SIM_SLOT_ACQUIRED) {
    client->slots[slot] = SIM_SLOT_FREE;
  }

  return result;
}

int sim_client_cancel(sim_client_t *client, stun_transaction_t *transaction) {
  auto const slot = slot_of(client, transaction);
  if (slot >= SIM_SLOTS) {
    return EINVAL;
  }

  stun_agent_cancel(client->agent, transaction);

  if (client->slots[slot] == SIM_SLOT_REQUESTED ||
      client->slots[slot] == SIM_SLOT_INDICATION) {
    client->slots[slot] = SIM_SLOT_FREE;
    client->io.on_cancelled(client->io.ctx, transaction);
  } else if (client->slots[slot] == SIM_SLOT_ACQUIRED) {
    client->slots[slot] = SIM_SLOT_FREE;
  }

  return 0;
}

stun_optional_time_ms_t sim_client_run(sim_client_t *client,
                                       stun_time_ms_t now) {
  while (true) {
    auto const event = stun_agent_poll(client->agent, now);
    switch (event.type) {
    case STUN_EVENT_TIMEOUT: {
      // verify and free indication slots whose SEND fired during this run
      for (size_t i = 0; i < SIM_SLOTS; ++i) {
        if (client->slots[i] == SIM_SLOT_INDICATION_SENT) {
          client->io.on_indication_sent(client->io.ctx,
                                        &client->transactions[i]);
          client->slots[i] = SIM_SLOT_FREE;
        }
      }
      return event.timeout.deadline;
    }
    case STUN_EVENT_SEND: {
      auto const slot = slot_of(client, event.send.transaction);
      // the observer fails the run on a SEND for a transaction not in a slot
      stun_view_t buffer = (slot < SIM_SLOTS)
                               ? (stun_view_t){.size = SIM_BUFFER_SIZE,
                                               .data = client->buffers[slot]}
                               : (stun_view_t){};
      client->io.on_send(client->io.ctx, event.send.transaction,
                         event.send.transaction->message.size,
                         event.send.transaction->message.data, buffer);
      if (slot < SIM_SLOTS && client->slots[slot] == SIM_SLOT_INDICATION) {
        client->slots[slot] = SIM_SLOT_INDICATION_SENT;
      }
      break;
    }
    case STUN_EVENT_RESPONSE:
    case STUN_EVENT_FAILURE: {
      stun_transaction_t *txn = (event.type == STUN_EVENT_RESPONSE)
                                    ? event.response.transaction
                                    : event.failure.transaction;
      auto const slot = slot_of(client, txn);
      if (slot < SIM_SLOTS) {
        client->slots[slot] = SIM_SLOT_FREE;
      }
      client->io.on_event(client->io.ctx, &event);
      break;
    }
    case STUN_EVENT_INDICATION:
      client->io.on_event(client->io.ctx, &event);
      break;
    }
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
