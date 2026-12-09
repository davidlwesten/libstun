#include <byo/stun/stun.h>

#include "header.h"
#include "message.h"
#include "retransmit.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define ALLOC(allocator, ...) (allocator.alloc(allocator.ctx, __VA_ARGS__))
#define FREE(allocator, ...) (allocator.free(allocator.ctx, __VA_ARGS__))

struct stun_agent {
  stun_config_t config;
  /// The datagram handed over since the last poll, empty if there's none
  const_view_t received;
  /// The polled message's attributes, until the next poll
  stun_attribute_iterator_t polled_attributes;
  /// Singly linked list of in-flight transactions, in request order
  stun_transaction_t *transactions;
};

void stun_transaction_init(stun_transaction_t *transaction,
                           stun_view_t buffer,
                           void *ctx) {
  assert(transaction);
  *transaction = (stun_transaction_t){
      .ctx = ctx,
      .buffer = buffer,
  };
}

static void *default_alloc(void * /*ctx*/, size_t size) { return malloc(size); }

static void default_free(void * /*ctx*/, void *ptr) { free(ptr); }

stun_agent_t *stun_agent_begin(stun_config_t config) {
  if (!config.allocator.alloc && !config.allocator.free) {
    config.allocator.alloc = default_alloc;
    config.allocator.free = default_free;
  }
  assert(config.allocator.alloc && config.allocator.free);
  assert(config.rng.fill);

  stun_agent_t *agent = ALLOC(config.allocator, sizeof(stun_agent_t));
  if (agent) {
    *agent = (stun_agent_t){.config = config};
  }

  return agent;
}

void stun_agent_end(stun_agent_t *agent) {
  assert(agent);
  FREE(agent->config.allocator, agent);
}

static stun_transaction_t *find_transaction(stun_agent_t *agent,
                                            stun_transaction_id_t const *id) {
  for (stun_transaction_t *t = agent->transactions; t; t = t->next) {
    if (t->buffer.size < STUN_HEADER_SIZE) {
      continue;
    }

    stun_header_t header;
    if (!stun_message_read_header(t->buffer.data, &header)) {
      continue;
    }

    constexpr size_t size = sizeof(id->bytes);
    if (memcmp(header.transaction_id.bytes, id->bytes, size) == 0) {
      if (header.message_class == STUN_CLASS_INDICATION) {
        continue;
      }
      return t;
    }
  }
  return nullptr;
}

static void unlink_transaction(stun_agent_t *agent,
                               stun_transaction_t *transaction) {
  for (stun_transaction_t **link = &agent->transactions; *link;) {
    if (*link == transaction) {
      *link = transaction->next;
      transaction->next = nullptr;
      return;
    }
    link = &(*link)->next;
  }
}

// Links at the end of the list, so sends come out in call order
static stun_result_t send_message(stun_agent_t *agent,
                                  stun_transaction_t *transaction,
                                  stun_method_type_t method,
                                  stun_class_t message_class,
                                  size_t count,
                                  stun_attribute_t const attributes[]) {
  assert(agent);
  assert(transaction);
  assert(transaction->buffer.data);
  assert(count == 0 || attributes);

  stun_transaction_t *tail = nullptr;
  for (stun_transaction_t *t = agent->transactions; t; t = t->next) {
    if (t == transaction) {
      return STUN_RESULT_INVALID;
    }
    tail = t;
  }

  if (transaction->buffer.size < STUN_HEADER_SIZE) {
    return STUN_RESULT_NO_SPACE;
  }

  stun_transaction_id_t id;
  if (!agent->config.rng.fill(agent->config.rng.ctx, sizeof(id.bytes),
                              id.bytes)) {
    return STUN_RESULT_CALLBACK;
  }

  auto builder =
      stun_message_builder_begin((view_t){.size = transaction->buffer.size,
                                          .data = transaction->buffer.data},
                                 message_class, method, &id);

  for (size_t i = 0; i < count; ++i) {
    switch (stun_message_builder_write(&builder, &attributes[i])) {
    case STUN_MESSAGE_BUILDER_WRITTEN:
      break;
    case STUN_MESSAGE_BUILDER_UNSUPPORTED:
      return STUN_RESULT_INVALID;
    case STUN_MESSAGE_BUILDER_NO_SPACE:
      return STUN_RESULT_NO_SPACE;
    }
  }

  if (!stun_message_builder_end(&builder)) {
    return STUN_RESULT_NO_SPACE;
  }

  transaction->next = nullptr;
  transaction->retransmit = (stun_retransmit_t){};
  if (tail) {
    tail->next = transaction;
  } else {
    agent->transactions = transaction;
  }

  return STUN_RESULT_OK;
}

STUN_NODISCARD stun_result_t
stun_agent_request(stun_agent_t *agent,
                   stun_transaction_t *transaction,
                   stun_method_type_t method,
                   size_t count,
                   stun_attribute_t const attributes[]) {
  return send_message(agent, transaction, method, STUN_CLASS_REQUEST, count,
                      attributes);
}

STUN_NODISCARD stun_result_t
stun_agent_indication(stun_agent_t *agent,
                      stun_transaction_t *transaction,
                      stun_method_type_t method,
                      size_t count,
                      stun_attribute_t const attributes[]) {
  return send_message(agent, transaction, method, STUN_CLASS_INDICATION, count,
                      attributes);
}

void stun_agent_cancel(stun_agent_t *agent, stun_transaction_t *transaction) {
  assert(agent);
  assert(transaction);
  unlink_transaction(agent, transaction);
}

// the event for a transaction that ended without a response
static stun_event_t fail(stun_agent_t *agent,
                         stun_transaction_t *transaction,
                         stun_failure_t reason) {
  unlink_transaction(agent, transaction);
  return (stun_event_t){
      .type = STUN_EVENT_FAILURE,
      .failure = {.transaction = transaction, .reason = reason},
  };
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

  // nothing answers indications, so an invalid one is just dropped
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

  // only responses answer our requests
  if (header->message_class != STUN_CLASS_SUCCESS &&
      header->message_class != STUN_CLASS_ERROR) {
    return false;
  }

  // a late answer to a retransmission finds its transaction done or gone
  auto const transaction = find_transaction(agent, &header->transaction_id);
  if (!transaction) {
    return false;
  }

  if (parsed.status != STUN_MESSAGE_PARSE_VALID) {
    *event = fail(agent, transaction, STUN_FAILURE_INVALID_RESPONSE);
    return true;
  }

  unlink_transaction(agent, transaction);
  *event = (stun_event_t){
      .type = STUN_EVENT_RESPONSE,
      .response = {.transaction = transaction, .message = message},
  };
  return true;
}

stun_event_t stun_agent_poll(stun_agent_t *agent, stun_time_ms_t now) {
  assert(agent);

  stun_event_t event;
  if (agent->received.data && receive(agent, &event)) {
    return event;
  }

  stun_optional_time_ms_t deadline = {.has_value = false};
  for (stun_transaction_t *transaction = agent->transactions; transaction;
       transaction = transaction->next) {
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
      stun_header_t header;
      if (transaction->buffer.size < STUN_HEADER_SIZE ||
          !stun_message_read_header(transaction->buffer.data, &header)) {
        return fail(agent, transaction, STUN_FAILURE_TIMEOUT);
      }

      size_t const message_size = STUN_HEADER_SIZE + header.length;
      if (message_size > transaction->buffer.size) {
        return fail(agent, transaction, STUN_FAILURE_TIMEOUT);
      }

      if (header.message_class == STUN_CLASS_INDICATION) {
        auto const send = (stun_event_t){
            .type = STUN_EVENT_SEND,
            .send =
                {
                    .transaction = transaction,
                    .size = message_size,
                    .data = transaction->buffer.data,
                },
        };
        unlink_transaction(agent, transaction);
        return send;
      }
      stun_retransmit_advance(&transaction->retransmit, now);
      return (stun_event_t){
          .type = STUN_EVENT_SEND,
          .send =
              {
                  .transaction = transaction,
                  .size = message_size,
                  .data = transaction->buffer.data,
              },
      };
    }
    case STUN_RETRANSMIT_GAVE_UP:
      return fail(agent, transaction, STUN_FAILURE_TIMEOUT);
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
