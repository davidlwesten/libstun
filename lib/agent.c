#include <byo/stun/stun.h>

#include "header.h"
#include "message.h"
#include "retransmit.h"
#include "stun_wire_gen.h"

#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define ALLOC(allocator, ...) (allocator.alloc(allocator.ctx, __VA_ARGS__))
#define FREE(allocator, ...) (allocator.free(allocator.ctx, __VA_ARGS__))

static constexpr uint16_t DEFAULT_CAPACITY = 8;

// a Binding request is its header and FINGERPRINT
static constexpr size_t BINDING_REQUEST_SIZE =
    STUN_HEADER_SIZE + 4 + STUN_WIRE_FINGERPRINT_MIN_SIZE;

typedef struct transaction {
  /// 0 while the slot is free
  stun_handle_t handle;
  stun_transaction_id_t id;
  stun_retransmit_t retransmit;
} transaction_t;

struct stun_agent {
  stun_config_t config;
  stun_handle_t last_handle;
  uint8_t outgoing_data[BINDING_REQUEST_SIZE];
  /// The datagram handed over since the last poll, empty if there's none
  const_view_t received;
  /// The polled message's, until the next poll
  stun_attribute_iterator_t polled_attributes;
  /// `config.capacity` of them, each kept until its last event is polled
  transaction_t transactions[];
};

static void *default_alloc(void * /*ctx*/, size_t size) { return malloc(size); }

static void default_free(void * /*ctx*/, void *ptr) { free(ptr); }

stun_agent_t *stun_agent_begin(stun_config_t config) {
  if (!config.allocator.alloc && !config.allocator.free) {
    config.allocator.alloc = default_alloc;
    config.allocator.free = default_free;
  }
  assert(config.allocator.alloc && config.allocator.free);
  assert(config.rng.fill);

  if (config.capacity == 0) {
    config.capacity = DEFAULT_CAPACITY;
  }

  stun_agent_t *agent =
      ALLOC(config.allocator,
            sizeof(stun_agent_t) + config.capacity * sizeof(transaction_t));
  if (agent) {
    *agent = (stun_agent_t){.config = config};
    for (size_t i = 0; i < config.capacity; ++i) {
      agent->transactions[i] = (transaction_t){};
    }
  }

  return agent;
}

void stun_agent_end(stun_agent_t *agent) {
  assert(agent);
  FREE(agent->config.allocator, agent);
}

static transaction_t *find_transaction(stun_agent_t *agent,
                                       stun_handle_t handle) {
  for (size_t i = 0; i < agent->config.capacity; ++i) {
    if (agent->transactions[i].handle == handle) {
      return &agent->transactions[i];
    }
  }
  return nullptr;
}

// the next handle that isn't 0 or in use, which there is one of while a slot
// is free
static stun_handle_t next_handle(stun_agent_t *agent) {
  do {
    agent->last_handle += 1;
  } while (agent->last_handle == 0 ||
           find_transaction(agent, agent->last_handle));
  return agent->last_handle;
}

stun_handle_or_error_t stun_agent_binding_request(stun_agent_t *agent) {
  assert(agent);

  auto const transaction = find_transaction(agent, 0);
  if (!transaction) {
    return (stun_handle_or_error_t){.has_value = false, .error = ENOBUFS};
  }

  stun_transaction_id_t id;
  if (!agent->config.rng.fill(agent->config.rng.ctx, sizeof(id.bytes),
                              id.bytes)) {
    return (stun_handle_or_error_t){.has_value = false, .error = EIO};
  }

  *transaction = (transaction_t){
      .handle = next_handle(agent),
      .id = id,
  };
  return (stun_handle_or_error_t){.has_value = true,
                                  .value = transaction->handle};
}

// the event for a transaction that ended without a response, which frees its
// slot
static stun_event_t fail(transaction_t *transaction, stun_failure_t reason) {
  auto const handle = transaction->handle;
  *transaction = (transaction_t){};
  return (stun_event_t){
      .type = STUN_EVENT_FAILURE,
      .failure = {.handle = handle, .reason = reason},
  };
}

// by transaction ID alone, since every request is a Binding request
static transaction_t *find_pending(stun_agent_t *agent,
                                   stun_header_t const *header) {
  for (size_t i = 0; i < agent->config.capacity; ++i) {
    auto const transaction = &agent->transactions[i];
    if (transaction->handle != 0 &&
        memcmp(transaction->id.bytes, header->transaction_id.bytes,
               sizeof(transaction->id.bytes)) == 0) {
      return transaction;
    }
  }
  return nullptr;
}

// the event for the datagram handed over since the last poll, unless it's
// ignored
static bool receive(stun_agent_t *agent, stun_event_t *event) {
  auto const parsed =
      stun_message_parse(agent->received, &agent->polled_attributes);
  agent->received = (const_view_t){};
  if (parsed.status == STUN_MESSAGE_PARSE_NOT_STUN) {
    return false;
  }

  auto const header = &parsed.header;
  stun_message_t const message = {
      .message_class = header->message_class,
      .method = header->method,
      .attributes = &agent->polled_attributes,
  };

  // indications of any method are passed on. Nothing answers them, so an
  // invalid one is just dropped.
  if (header->message_class == STUN_CLASS_INDICATION) {
    if (parsed.status != STUN_MESSAGE_PARSE_VALID) {
      return false;
    }

    *event = (stun_event_t){
        .type = STUN_EVENT_INDICATION,
        .indication = {.message = message},
    };
    return true;
  }

  // only responses answer our requests, and every request is a Binding
  // request
  if ((header->message_class != STUN_CLASS_SUCCESS &&
       header->message_class != STUN_CLASS_ERROR) ||
      header->method != STUN_METHOD_BINDING) {
    return false;
  }

  // a late answer to a retransmission finds its transaction done or gone
  auto const transaction = find_pending(agent, header);
  if (!transaction) {
    return false;
  }

  if (parsed.status != STUN_MESSAGE_PARSE_VALID) {
    *event = fail(transaction, STUN_FAILURE_INVALID_RESPONSE);
    return true;
  }

  *event = (stun_event_t){
      .type = STUN_EVENT_RESPONSE,
      .response = {.handle = transaction->handle, .message = message},
  };
  *transaction = (transaction_t){};
  return true;
}

stun_event_t stun_agent_poll(stun_agent_t *agent, stun_time_ms_t now) {
  assert(agent);

  stun_event_t event;
  if (agent->received.data && receive(agent, &event)) {
    return event;
  }

  stun_optional_time_ms_t deadline = {.has_value = false};
  for (size_t i = 0; i < agent->config.capacity; ++i) {
    auto const transaction = &agent->transactions[i];
    if (transaction->handle == 0) {
      continue;
    }

    switch (stun_retransmit_poll(&transaction->retransmit, now)) {
    case STUN_RETRANSMIT_WAIT:
      if (!deadline.has_value ||
          transaction->retransmit.next < deadline.value) {
        deadline = (stun_optional_time_ms_t){
            .has_value = true,
            .value = transaction->retransmit.next,
        };
      }
      break;
    case STUN_RETRANSMIT_DUE: {
      auto builder = stun_message_builder_begin(
          (view_t){.size = sizeof(agent->outgoing_data),
                   .data = agent->outgoing_data},
          STUN_CLASS_REQUEST, STUN_METHOD_BINDING, &transaction->id);
      [[maybe_unused]] bool const fits = stun_message_builder_end(&builder);
      assert(fits);
      stun_retransmit_advance(&transaction->retransmit, now);
      return (stun_event_t){
          .type = STUN_EVENT_SEND,
          .send = {.size = builder.size, .data = agent->outgoing_data},
      };
    }
    case STUN_RETRANSMIT_GAVE_UP:
      return fail(transaction, STUN_FAILURE_TIMEOUT);
    }
  }

  return (stun_event_t){.type = STUN_EVENT_TIMEOUT,
                        .timeout = {.deadline = deadline}};
}

void stun_agent_on_datagram(stun_agent_t *agent,
                            size_t size,
                            uint8_t const data[]) {
  assert(agent);
  assert(data);
  // one per poll cycle
  assert(!agent->received.data);

  agent->received = (const_view_t){.size = size, .data = data};
}
