#include "client.h"

#include <errno.h>
#include <string.h>

#include <unity.h>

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
  if (slot >= SIM_SLOTS) {
    TEST_FAIL_MESSAGE("request on a transaction not from the pool");
    return EBUSY;
  }

  // assert that the buffer is this slot's own buffer
  TEST_ASSERT_TRUE_MESSAGE(buffer.data == client->buffers[slot],
                           "buffer does not belong to this slot");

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

void sim_client_cancel(sim_client_t *client, stun_transaction_t *transaction) {
  auto const slot = slot_of(client, transaction);
  if (slot >= SIM_SLOTS) {
    TEST_FAIL_MESSAGE("cancel on a transaction not from the pool");
    return;
  }

  stun_agent_cancel(client->agent, transaction);

  if (client->slots[slot] == SIM_SLOT_REQUESTED) {
    client->slots[slot] = SIM_SLOT_FREE;
    client->io.on_cancelled(client->io.ctx, transaction);
  } else if (client->slots[slot] == SIM_SLOT_ACQUIRED) {
    client->slots[slot] = SIM_SLOT_FREE;
  }
}

stun_optional_time_ms_t sim_client_run(sim_client_t *client,
                                       stun_time_ms_t now) {
  while (true) {
    auto const event = stun_agent_poll(client->agent, now);
    switch (event.type) {
    case STUN_EVENT_TIMEOUT:
      return event.timeout.deadline;
    case STUN_EVENT_SEND: {
      auto const slot = slot_of(client, event.send.transaction);
      TEST_ASSERT_TRUE_MESSAGE(slot < SIM_SLOTS,
                               "SEND for a transaction not in a slot");
      stun_view_t buffer = {.size = SIM_BUFFER_SIZE,
                            .data = client->buffers[slot]};
      client->io.on_send(client->io.ctx, event.send.transaction,
                         event.send.size, event.send.data, buffer);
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
