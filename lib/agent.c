#include <byo/stun/stun.h>

#include "message.h"
#include "retransmit.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define ALLOC(allocator, ...) (allocator.alloc(allocator.ctx, __VA_ARGS__))
#define FREE(allocator, ...) (allocator.free(allocator.ctx, __VA_ARGS__))

struct stun_agent {
  stun_config_t config;
  /// The received message's attributes, until the next receive
  stun_attribute_iterator_t attributes;
  /// Singly linked list of in-flight transactions, earliest due first
  stun_transaction_t *transactions;
};

void stun_transaction_init(stun_transaction_t *transaction,
                           stun_view_t buffer,
                           void *ctx) {
  assert(transaction);
  *transaction = (stun_transaction_t){
      .ctx = ctx,
      .message = buffer,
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
                                            stun_message_t const *response) {
  for (stun_transaction_t *t = agent->transactions; t; t = t->next) {
    stun_message_t header;
    if (!stun_message_read_header(t->message.data, &header)) {
      continue;
    }

    constexpr size_t size = sizeof(response->transaction_id.bytes);
    if (memcmp(header.transaction_id.bytes, response->transaction_id.bytes,
               size) == 0 &&
        header.message_class == STUN_CLASS_REQUEST &&
        header.method == response->method) {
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

// Links before the first transaction due later, so those due at the same time
// keep the order they were queued in
static void link_transaction(stun_agent_t *agent,
                             stun_transaction_t *transaction) {
  stun_transaction_t **link = &agent->transactions;
  while (*link && (*link)->retransmit.next <= transaction->retransmit.next) {
    link = &(*link)->next;
  }

  transaction->next = *link;
  *link = transaction;
}

static stun_result_t send_message(stun_agent_t *agent,
                                  stun_transaction_t *transaction,
                                  stun_method_type_t method,
                                  stun_class_t message_class,
                                  stun_transaction_id_t const *id,
                                  stun_const_view_t integrity_key,
                                  size_t count,
                                  stun_attribute_t const attributes[]) {
  assert(agent);
  assert(transaction);
  assert(transaction->message.data);
  assert(count == 0 || attributes);

  if (method > STUN_MESSAGE_METHOD_MAX) {
    return STUN_RESULT_INVALID;
  }

  for (stun_transaction_t *t = agent->transactions; t; t = t->next) {
    if (t == transaction) {
      return STUN_RESULT_INVALID;
    }
  }

  if (transaction->message.size < STUN_WIRE_HEADER_MIN_SIZE) {
    return STUN_RESULT_NO_SPACE;
  }

  auto builder =
      stun_message_builder_begin((view_t){.size = transaction->message.size,
                                          .data = transaction->message.data},
                                 message_class, method, id);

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

  if (integrity_key.size > 0 &&
      !stun_message_builder_sign(&builder, integrity_key)) {
    return STUN_RESULT_NO_SPACE;
  }

  if (!stun_message_builder_end(&builder)) {
    return STUN_RESULT_NO_SPACE;
  }

  transaction->message.size = builder.size;
  transaction->retransmit = (stun_retransmit_t){};
  link_transaction(agent, transaction);

  return STUN_RESULT_OK;
}

// requests and indications draw their transaction ID from the RNG
static stun_result_t send_with_new_id(stun_agent_t *agent,
                                      stun_transaction_t *transaction,
                                      stun_method_type_t method,
                                      stun_class_t message_class,
                                      stun_const_view_t integrity_key,
                                      size_t count,
                                      stun_attribute_t const attributes[]) {
  stun_transaction_id_t id;
  if (!agent->config.rng.fill(agent->config.rng.ctx, sizeof(id.bytes),
                              id.bytes)) {
    return STUN_RESULT_CALLBACK;
  }

  return send_message(agent, transaction, method, message_class, &id,
                      integrity_key, count, attributes);
}

stun_result_t stun_agent_request(stun_agent_t *agent,
                                 stun_transaction_t *transaction,
                                 stun_method_type_t method,
                                 stun_const_view_t integrity_key,
                                 size_t count,
                                 stun_attribute_t const attributes[]) {
  return send_with_new_id(agent, transaction, method, STUN_CLASS_REQUEST,
                          integrity_key, count, attributes);
}

stun_result_t stun_agent_indication(stun_agent_t *agent,
                                    stun_transaction_t *transaction,
                                    stun_method_type_t method,
                                    stun_const_view_t integrity_key,
                                    size_t count,
                                    stun_attribute_t const attributes[]) {
  return send_with_new_id(agent, transaction, method, STUN_CLASS_INDICATION,
                          integrity_key, count, attributes);
}

static stun_result_t answer_request(stun_agent_t *agent,
                                    stun_transaction_t *transaction,
                                    stun_class_t message_class,
                                    stun_message_t const *request,
                                    stun_const_view_t integrity_key,
                                    size_t count,
                                    stun_attribute_t const attributes[]) {
  assert(request);

  if (request->message_class != STUN_CLASS_REQUEST) {
    return STUN_RESULT_INVALID;
  }

  return send_message(agent, transaction, request->method, message_class,
                      &request->transaction_id, integrity_key, count,
                      attributes);
}

stun_result_t stun_agent_success_response(stun_agent_t *agent,
                                          stun_transaction_t *transaction,
                                          stun_message_t const *request,
                                          stun_const_view_t integrity_key,
                                          size_t count,
                                          stun_attribute_t const attributes[]) {
  return answer_request(agent, transaction, STUN_CLASS_SUCCESS, request,
                        integrity_key, count, attributes);
}

stun_result_t stun_agent_error_response(stun_agent_t *agent,
                                        stun_transaction_t *transaction,
                                        stun_message_t const *request,
                                        stun_const_view_t integrity_key,
                                        size_t count,
                                        stun_attribute_t const attributes[]) {
  return answer_request(agent, transaction, STUN_CLASS_ERROR, request,
                        integrity_key, count, attributes);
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

stun_optional_event_t stun_agent_poll(stun_agent_t *agent, stun_time_ms_t now) {
  assert(agent);

  stun_transaction_t *const first = agent->transactions;
  if (first) {
    switch (stun_retransmit_poll(&first->retransmit, now)) {
    case STUN_RETRANSMIT_WAIT:
      break;
    case STUN_RETRANSMIT_DUE: {
      stun_message_t header;
      if (!stun_message_read_header(first->message.data, &header)) {
        return (stun_optional_event_t){
            .has_value = true,
            .value = fail(agent, first, STUN_FAILURE_TIMEOUT),
        };
      }

      unlink_transaction(agent, first);
      auto const send = (stun_event_t){
          .type = STUN_EVENT_SEND,
          .send = {.transaction = first},
      };

      // anything that isn't a request is sent once
      if (header.message_class == STUN_CLASS_REQUEST) {
        stun_retransmit_advance(&first->retransmit, now);
        link_transaction(agent, first);
      }

      return (stun_optional_event_t){.has_value = true, .value = send};
    }
    case STUN_RETRANSMIT_GAVE_UP:
      return (stun_optional_event_t){
          .has_value = true,
          .value = fail(agent, first, STUN_FAILURE_TIMEOUT),
      };
    }
  }

  return (stun_optional_event_t){};
}

stun_optional_time_ms_t stun_agent_deadline(stun_agent_t const *agent) {
  assert(agent);

  stun_transaction_t const *const first = agent->transactions;
  if (!first) {
    return (stun_optional_time_ms_t){};
  }

  return (stun_optional_time_ms_t){.has_value = true,
                                   .value = first->retransmit.next};
}

stun_optional_event_t
stun_agent_receive(stun_agent_t *agent, size_t size, uint8_t const data[]) {
  assert(agent);
  assert(data);

  auto const parsed = stun_message_parse(
      (const_view_t){.size = size, .data = data}, &agent->attributes);
  if (parsed.status != STUN_MESSAGE_PARSE_VALID) {
    return (stun_optional_event_t){};
  }

  auto const header = &parsed.header;

  if (header->message_class == STUN_CLASS_INDICATION ||
      header->message_class == STUN_CLASS_REQUEST) {
    return (stun_optional_event_t){
        .has_value = true,
        .value =
            header->message_class == STUN_CLASS_REQUEST
                ? (stun_event_t){.type = STUN_EVENT_REQUEST,
                                 .request = {.message = *header,
                                             .attributes = &agent->attributes}}
                : (stun_event_t){
                      .type = STUN_EVENT_INDICATION,
                      .indication = {.message = *header,
                                     .attributes = &agent->attributes}}};
  }

  // a late answer to a retransmission finds its transaction done or gone
  auto const transaction = find_transaction(agent, header);
  if (!transaction) {
    return (stun_optional_event_t){};
  }

  unlink_transaction(agent, transaction);
  return (stun_optional_event_t){
      .has_value = true,
      .value =
          (stun_event_t){
              .type = STUN_EVENT_RESPONSE,
              .response = {.transaction = transaction,
                           .message = *header,
                           .attributes = &agent->attributes},
          },
  };
}
