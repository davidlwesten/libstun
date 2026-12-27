#include "observer.h"

#include <string.h>

#include <unity.h>

static sim_observed_request_t *find_request(sim_observer_t *observer,
                                            stun_transaction_t *transaction) {
  for (size_t i = observer->count; i > 0; --i) {
    if (observer->requests[i - 1].transaction == transaction) {
      return &observer->requests[i - 1];
    }
  }

  TEST_FAIL_MESSAGE("event for a request the client never made");
  return nullptr;
}

void sim_observer_start(sim_observer_t *observer,
                        stun_socket_address_t mapped) {
  observer->mapped = mapped;
}

void sim_observer_on_request(sim_observer_t *observer,
                             stun_transaction_t *transaction) {
  TEST_ASSERT_LESS_THAN_size_t_MESSAGE(SIM_MAX_REQUESTS, observer->count,
                                       "too many requests to keep track of");

  // the simulator's client never changes ctx, so a change can only come from
  // the agent
  auto const request = &observer->requests[observer->count++];
  *request = (sim_observed_request_t){.has_outcome = false,
                                      .transaction = transaction,
                                      .expected_ctx = transaction->ctx};
}

void sim_observer_on_send(sim_observer_t *observer,
                          stun_transaction_t *transaction,
                          stun_view_t buffer) {
  auto const request = find_request(observer, transaction);
  TEST_ASSERT_FALSE_MESSAGE(request->has_outcome,
                            "a SEND after a request's last event");
  TEST_ASSERT_EQUAL_PTR_MESSAGE(request->expected_ctx, transaction->ctx,
                                "the agent changed the transaction's ctx");

  auto const message = transaction->message;
  if (buffer.data) {
    TEST_ASSERT_EQUAL_PTR_MESSAGE(
        buffer.data, message.data,
        "SEND message does not start at the slot's buffer");
    TEST_ASSERT_LESS_OR_EQUAL_size_t_MESSAGE(
        buffer.size, message.size,
        "SEND message does not fit in the slot's buffer");
  }

  if (request->send_count == 0) {
    TEST_ASSERT_LESS_OR_EQUAL_size_t_MESSAGE(
        SIM_SEND_COPY_SIZE, message.size,
        "first SEND too large for observer copy");
    request->first_send_size = message.size;
    memcpy(request->first_send_bytes, message.data, message.size);
  } else {
    TEST_ASSERT_EQUAL_size_t_MESSAGE(request->first_send_size, message.size,
                                     "retransmission has different length");
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(request->first_send_bytes,
                                          message.data, message.size,
                                          "retransmission has different bytes");
  }

  ++request->send_count;
}

void sim_observer_verify_buffer(sim_observer_t *observer,
                                stun_transaction_t *transaction,
                                stun_view_t buffer) {
  auto const request = find_request(observer, transaction);
  if (request->send_count == 0 || !buffer.data) {
    return;
  }

  TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(
      request->first_send_bytes, buffer.data, request->first_send_size,
      "slot buffer corrupted after last event");
}

static void on_response(sim_observer_t *observer, stun_event_t const *event) {
  auto const message = &event->response.message;
  TEST_ASSERT_EQUAL_MESSAGE(STUN_METHOD_BINDING, message->method,
                            "a response to another method");

  bool found_address = false;
  stun_socket_address_t mapped_address = {};
  uint16_t error_code = 0;
  bool has_alternate = false;
  stun_socket_address_t alternate_server = {};
  auto const attrs = event->response.attributes;
  for (auto next = stun_attribute_next(attrs); next.has_value;
       next = stun_attribute_next(attrs)) {
    if (next.value.type == STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS) {
      found_address = true;
      mapped_address = stun_xor_address_decode(next.value.xor_mapped_address,
                                               message->transaction_id);
    } else if (next.value.type == STUN_ATTRIBUTE_ERROR_CODE) {
      error_code = next.value.error_code;
    } else if (next.value.type == STUN_ATTRIBUTE_ALTERNATE_SERVER &&
               !has_alternate) {
      has_alternate = true;
      alternate_server = next.value.alternate_server;
    }
  }

  auto const request = find_request(observer, event->response.transaction);
  TEST_ASSERT_FALSE_MESSAGE(request->has_outcome,
                            "a second last event for the same request");
  TEST_ASSERT_EQUAL_PTR_MESSAGE(request->expected_ctx,
                                event->response.transaction->ctx,
                                "the agent changed the transaction's ctx");
  request->has_outcome = true;

  if (message->message_class == STUN_CLASS_SUCCESS) {
    if (!found_address) {
      request->outcome = SIM_OUTCOME_NO_ADDRESS;
    } else {
      TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(
          observer->mapped.ip.addr, mapped_address.ip.addr,
          sizeof(mapped_address.ip.addr),
          "a success with an address other than the mapped one");
      TEST_ASSERT_EQUAL_UINT16_MESSAGE(
          observer->mapped.port, mapped_address.port,
          "a success with a port other than the mapped one");
      request->outcome = SIM_OUTCOME_SUCCESS;
      request->mapped_address = mapped_address;
    }
  } else {
    request->outcome = SIM_OUTCOME_ERROR;
    request->error_code = error_code;
    request->has_alternate = has_alternate;
    request->alternate_server = alternate_server;
  }
}

void sim_observer_on_event(sim_observer_t *observer,
                           stun_event_t const *event) {
  switch (event->type) {
  case STUN_EVENT_RESPONSE:
    on_response(observer, event);
    break;
  case STUN_EVENT_FAILURE: {
    auto const request = find_request(observer, event->failure.transaction);
    TEST_ASSERT_FALSE_MESSAGE(request->has_outcome,
                              "two last events for the same request");
    TEST_ASSERT_EQUAL_PTR_MESSAGE(request->expected_ctx,
                                  event->failure.transaction->ctx,
                                  "the agent changed the transaction's ctx");
    request->has_outcome = true;
    switch (event->failure.reason) {
    case STUN_FAILURE_TIMEOUT:
      request->outcome = SIM_OUTCOME_FAILURE_TIMEOUT;
      break;
    }
    break;
  }
  case STUN_EVENT_INDICATION:
    break;
  case STUN_EVENT_REQUEST:
    TEST_FAIL_MESSAGE("the simulated server never sends a request");
    break;
  default:
    TEST_FAIL_MESSAGE("the client's loop handles SEND itself");
    break;
  }
}

void sim_observer_on_indication_sent(sim_observer_t *observer,
                                     stun_transaction_t *transaction) {
  auto const request = find_request(observer, transaction);
  TEST_ASSERT_FALSE_MESSAGE(request->has_outcome,
                            "indication sent after it already ended");
  TEST_ASSERT_EQUAL_PTR_MESSAGE(request->expected_ctx, transaction->ctx,
                                "the agent changed the transaction's ctx");
  TEST_ASSERT_EQUAL_size_t_MESSAGE(1, request->send_count,
                                   "indication sent more than once");
  request->has_outcome = true;
  request->outcome = SIM_OUTCOME_INDICATION_SENT;
}

void sim_observer_on_cancel(sim_observer_t *observer,
                            stun_transaction_t *transaction) {
  auto const request = find_request(observer, transaction);
  TEST_ASSERT_FALSE_MESSAGE(request->has_outcome,
                            "cancel of a request that already ended");
  TEST_ASSERT_EQUAL_PTR_MESSAGE(request->expected_ctx, transaction->ctx,
                                "the agent changed the transaction's ctx");
  request->has_outcome = true;
  request->outcome = SIM_OUTCOME_CANCELLED;
}

sim_observed_request_t const *
sim_observer_find(sim_observer_t const *observer,
                  stun_transaction_t *transaction) {
  return find_request((sim_observer_t *)observer, transaction);
}
