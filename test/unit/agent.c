#include <unity.h>

#include <byo/stun/stun.h>

#include <errno.h>
#include <string.h>

#include "message.h"
#include "runner.h"
#include "samples.h"

static stun_agent_t *agent;

// the last event returned by receive(), for expect helpers to read
static stun_optional_event_t last_received;

// the last parsed send's attributes
static stun_attribute_iterator_t attributes;

static uint8_t next_random;
static bool rng_fails;

static uint8_t datagram[64];

// the buffers requests are built into, each kept for the whole test since the
// agent refers to them until the request's last event
static uint8_t buffers[8][64];
static size_t buffer_count;

// Transactions for tests, each kept for the whole test
static stun_transaction_t transactions[8];
static size_t transaction_count;

// a counter, so every transaction ID differs
static bool fill(void * /*ctx*/, size_t size, uint8_t data[]) {
  if (rng_fails) {
    return false;
  }

  for (size_t i = 0; i < size; ++i) {
    data[i] = next_random++;
  }
  return true;
}

static void begin() {
  next_random = 0;
  rng_fails = false;
  buffer_count = 0;
  transaction_count = 0;
  last_received = (stun_optional_event_t){};
  agent = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  TEST_ASSERT_NOT_NULL(agent);
}

static stun_view_t next_buffer() {
  TEST_ASSERT_LESS_THAN_size_t(sizeof(buffers) / sizeof(buffers[0]),
                               buffer_count);
  return (stun_view_t){.size = sizeof(buffers[0]),
                       .data = buffers[buffer_count++]};
}

static stun_transaction_t *next_transaction() {
  TEST_ASSERT_LESS_THAN_size_t(sizeof(transactions) / sizeof(transactions[0]),
                               transaction_count);
  return &transactions[transaction_count++];
}

static stun_transaction_t *init_transaction() {
  stun_transaction_t *const t = next_transaction();
  stun_transaction_init(t, next_buffer(), nullptr);
  return t;
}

static stun_transaction_t *request() {
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                         (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);
  return t;
}

typedef struct transaction_id {
  uint8_t bytes[12];
} transaction_id_t;

static stun_event_t poll_event(stun_time_ms_t now) {
  auto const opt = stun_agent_poll(agent, now);
  TEST_ASSERT_TRUE(opt.has_value);
  return opt.value;
}

// a Binding request, returning its transaction ID
static transaction_id_t expect_send(stun_time_ms_t now) {
  auto const event = poll_event(now);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.type);
  auto const message = event.send.transaction->message;
  TEST_ASSERT_EQUAL_size_t(28, message.size);

  // its FINGERPRINT checks the message up to it
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = message.size, .data = message.data},
      &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  auto const fingerprint = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(fingerprint.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, fingerprint.value.type);

  transaction_id_t id;
  memcpy(id.bytes, message.data + 8, sizeof(id.bytes));
  return id;
}

// 192.0.2.1:32853
static uint8_t const xor_mapped_address[] = {
    0x00, 0x20, 0, 8, 0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43};

// a Binding response, or another message of the same shape
static void receive(uint8_t const type[2],
                    transaction_id_t id,
                    size_t size,
                    uint8_t const attributes[]) {
  TEST_ASSERT_LESS_OR_EQUAL_size_t(sizeof(datagram) - 20, size);
  uint8_t const header[] = {type[0], type[1], 0,    (uint8_t)size,
                            0x21,    0x12,    0xA4, 0x42};
  memcpy(datagram, header, sizeof(header));
  memcpy(datagram + 8, id.bytes, sizeof(id.bytes));
  if (size > 0) {
    memcpy(datagram + 20, attributes, size);
  }
  last_received = stun_agent_receive(
      agent, (stun_const_view_t){.size = 20 + size, .data = datagram});
}

static uint8_t const binding_success[] = {0x01, 0x01};

// a Binding success response mapping 192.0.2.1:32853
static void respond(transaction_id_t id) {
  receive(binding_success, id, sizeof(xor_mapped_address), xor_mapped_address);
}

static void expect_waiting(stun_time_ms_t now, stun_time_ms_t deadline) {
  auto const event = stun_agent_poll(agent, now);
  TEST_ASSERT_FALSE(event.has_value);
  auto const d = stun_agent_deadline(agent);
  TEST_ASSERT_TRUE(d.has_value);
  TEST_ASSERT_EQUAL_UINT64(deadline, d.value);
}

static void expect_idle(stun_time_ms_t now) {
  auto const event = stun_agent_poll(agent, now);
  TEST_ASSERT_FALSE(event.has_value);
  auto const d = stun_agent_deadline(agent);
  TEST_ASSERT_FALSE(d.has_value);
}

// the next attribute of a type, skipping the others
static stun_attribute_t expect_attribute(stun_attribute_iterator_t *attributes,
                                         stun_attribute_type_t type) {
  for (auto next = stun_attribute_next(attributes); next.has_value;
       next = stun_attribute_next(attributes)) {
    if (next.value.type == type) {
      return next.value;
    }
  }

  TEST_FAIL_MESSAGE("no attribute of the type");
  return (stun_attribute_t){};
}

// a Binding success response mapping 192.0.2.1:32853
static void expect_bound(stun_transaction_t *expected_transaction) {
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(expected_transaction, event.response.transaction);
  TEST_ASSERT_EQUAL(STUN_CLASS_SUCCESS, event.response.message.message_class);

  auto const address = expect_attribute(event.response.attributes,
                                        STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS)
                           .xor_mapped_address;
  uint8_t const ip[16] = {[10] = 0xFF, 0xFF, 192, 0, 2, 1};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(ip, address.ip.addr, sizeof(ip));
  TEST_ASSERT_EQUAL_UINT16(32853, address.port);
}

static void expect_timeout_failure(stun_time_ms_t now,
                                   stun_transaction_t *expected_transaction) {
  auto const event = poll_event(now);
  TEST_ASSERT_EQUAL(STUN_EVENT_FAILURE, event.type);
  TEST_ASSERT_EQUAL_PTR(expected_transaction, event.failure.transaction);
  TEST_ASSERT_EQUAL(STUN_FAILURE_TIMEOUT, event.failure.reason);
}

static void expect_broken_message_ignored() {
  TEST_ASSERT_FALSE(last_received.has_value);
}

static void expect_error_response(stun_transaction_t *expected_transaction,
                                  uint16_t error_code) {
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(expected_transaction, event.response.transaction);
  TEST_ASSERT_EQUAL(STUN_CLASS_ERROR, event.response.message.message_class);

  TEST_ASSERT_EQUAL_UINT16(
      error_code,
      expect_attribute(event.response.attributes, STUN_ATTRIBUTE_ERROR_CODE)
          .error_code);
}

static void test_agent_nothing_requested() {
  begin();
  expect_idle(0);
  stun_agent_end(agent);
}

static void test_deadline_is_zero_right_after_request() {
  begin();
  request();
  auto const d = stun_agent_deadline(agent);
  TEST_ASSERT_TRUE(d.has_value);
  TEST_ASSERT_EQUAL_UINT64(0, d.value);
  stun_agent_end(agent);
}

static void test_agent_binding() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(1000);
  expect_waiting(1000, 1500);
  respond(id);

  expect_bound(t);
  expect_idle(1010);
  stun_agent_end(agent);
}

static void test_agent_retransmits_until_it_gives_up() {
  begin();
  stun_transaction_t *const t = request();

  // the same transaction each time, at 0, 0.5, 1.5, 3.5, 7.5, 15.5, 31.5 s
  stun_time_ms_t const sends[] = {0, 500, 1500, 3500, 7500, 15500, 31500};
  auto const id = expect_send(sends[0]);
  for (size_t i = 1; i < 7; ++i) {
    expect_waiting(sends[i] - 1, sends[i]);
    auto const again = expect_send(sends[i]);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(id.bytes, again.bytes, sizeof(id.bytes));
  }

  expect_waiting(39499, 39500);
  expect_timeout_failure(39500, t);
  expect_idle(39500);
  stun_agent_end(agent);
}

static void test_agent_answer_to_a_retransmission() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);

  auto const retransmit = poll_event(500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, retransmit.type);
  TEST_ASSERT_EQUAL_PTR(t, retransmit.send.transaction);

  respond(id);
  expect_bound(t);

  // the server answered both
  respond(id);
  TEST_ASSERT_FALSE(last_received.has_value);
  expect_idle(610);
  stun_agent_end(agent);
}

static void test_agent_requests_in_flight_together() {
  begin();
  stun_transaction_t *const first = request();
  stun_transaction_t *const second = request();
  TEST_ASSERT_NOT_EQUAL(first, second);

  auto const first_event = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, first_event.type);
  TEST_ASSERT_EQUAL_PTR(first, first_event.send.transaction);

  auto const second_event = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, second_event.type);
  TEST_ASSERT_EQUAL_PTR(second, second_event.send.transaction);

  transaction_id_t first_id;
  memcpy(first_id.bytes, first_event.send.transaction->message.data + 8,
         sizeof(first_id.bytes));
  transaction_id_t second_id;
  memcpy(second_id.bytes, second_event.send.transaction->message.data + 8,
         sizeof(second_id.bytes));
  TEST_ASSERT_FALSE(memcmp(first_id.bytes, second_id.bytes, 12) == 0);
  expect_waiting(0, 500);

  respond(second_id);
  expect_bound(second);
  expect_waiting(10, 500);

  respond(first_id);
  expect_bound(first);
  expect_idle(20);
  stun_agent_end(agent);
}

static void test_deadline_follows_the_earliest_transaction() {
  begin();
  auto const a = request();
  expect_send(0);
  expect_waiting(0, 500);

  auto const b = request();

  auto const sent_b = poll_event(400);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, sent_b.type);
  TEST_ASSERT_EQUAL_PTR(b, sent_b.send.transaction);
  expect_waiting(400, 500);

  auto const sent_a = poll_event(500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, sent_a.type);
  TEST_ASSERT_EQUAL_PTR(a, sent_a.send.transaction);
  expect_waiting(500, 900);

  auto const sent_b_again = poll_event(900);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, sent_b_again.type);
  TEST_ASSERT_EQUAL_PTR(b, sent_b_again.send.transaction);
  expect_waiting(900, 1500);
  stun_agent_end(agent);
}

static void test_deadline_moves_when_the_earliest_is_answered() {
  begin();
  auto const a = request();
  auto const id_a = expect_send(0);
  expect_waiting(0, 500);

  auto const b = request();

  auto const sent_b = poll_event(400);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, sent_b.type);
  TEST_ASSERT_EQUAL_PTR(b, sent_b.send.transaction);

  respond(id_a);
  expect_bound(a);
  expect_waiting(450, 900);
  stun_agent_end(agent);
}

static void test_new_message_goes_out_before_an_older_retransmission() {
  begin();
  auto const a = request();
  expect_send(0);

  auto const b = request();

  auto const first = poll_event(500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, first.type);
  TEST_ASSERT_EQUAL_PTR(b, first.send.transaction);

  auto const second = poll_event(500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, second.type);
  TEST_ASSERT_EQUAL_PTR(a, second.send.transaction);
  stun_agent_end(agent);
}

static void test_deadline_moves_when_the_earliest_is_cancelled() {
  begin();
  auto const a = request();
  expect_send(0);
  expect_waiting(0, 500);

  auto const b = request();

  auto const sent_b = poll_event(400);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, sent_b.type);
  TEST_ASSERT_EQUAL_PTR(b, sent_b.send.transaction);

  stun_agent_cancel(agent, a);
  expect_waiting(450, 900);
  stun_agent_end(agent);
}

static void test_agent_ignores_unknown_transactions() {
  begin();
  request();
  auto id = expect_send(0);
  id.bytes[0] ^= 1;
  respond(id);
  TEST_ASSERT_FALSE(last_received.has_value);

  expect_waiting(10, 500);
  stun_agent_end(agent);
}

static void test_agent_first_address_counts() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);

  // then 198.51.100.1:32853
  uint8_t const attributes[] = {
      0x00, 0x20, 0, 8, 0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43,
      0x00, 0x20, 0, 8, 0x00, 0x01, 0xA1, 0x47, 0xE7, 0x21, 0xC0, 0x43,
  };
  receive(binding_success, id, sizeof(attributes), attributes);

  expect_bound(t);
  stun_agent_end(agent);
}

static void test_agent_skips_optional_attributes() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);

  uint8_t const attributes[] = {
      0x80, 0x00, 0, 3, 'a',  'b',  'c',  0, // a type we don't know, padded
      0x00, 0x20, 0, 8, 0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43,
  };
  receive(binding_success, id, sizeof(attributes), attributes);

  expect_bound(t);
  stun_agent_end(agent);
}

static void test_agent_ignores_broken_responses() {
  begin();
  auto const t = request();
  auto const id = expect_send(0);

  // a known attribute that doesn't parse (unknown family)
  uint8_t const bad_family[] = {0x00, 0x20, 0,    8,    0x00, 0x03,
                                0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43};
  receive(binding_success, id, sizeof(bad_family), bad_family);
  expect_broken_message_ignored();

  // the request is still in flight and retransmits
  expect_send(500);

  // a valid answer completes it
  respond(id);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(t, event.response.transaction);

  expect_idle(610);
  stun_agent_end(agent);
}

static void test_agent_response_with_unknown_comprehension_required() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);

  // a response with an unknown comprehension-required type is a RESPONSE
  uint8_t const attrs[] = {0x7F, 0xFF, 0, 4, 1, 2, 3, 4};
  receive(binding_success, id, sizeof(attrs), attrs);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(t, event.response.transaction);

  auto next = stun_attribute_next(event.response.attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_UNKNOWN, next.value.type);
  TEST_ASSERT_EQUAL_UINT16(0x7FFF, next.value.unknown.wire_type);
  TEST_ASSERT_TRUE(next.value.unknown.required);

  expect_idle(10);
  stun_agent_end(agent);
}

static void test_agent_first_answer_decides() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);
  expect_send(500);

  // a success without XOR-MAPPED-ADDRESS is a valid RESPONSE
  receive(binding_success, id, 0, xor_mapped_address);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(t, event.response.transaction);

  // the second response is ignored: the request already ended
  respond(id);
  TEST_ASSERT_FALSE(last_received.has_value);
  expect_idle(610);
  stun_agent_end(agent);
}

static uint8_t const binding_error[] = {0x01, 0x11};

static void test_agent_error_response() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);

  uint8_t const attributes[] = {
      ERROR_CODE_400, 0x80, 0x22, 0, 3, 'a', 'b', 'c', 0, // SOFTWARE, padded
  };
  receive(binding_error, id, sizeof(attributes), attributes);

  expect_error_response(t, STUN_ERROR_CODE_BAD_REQUEST);
  expect_idle(10);
  stun_agent_end(agent);
}

static void test_agent_ignores_broken_error_responses() {
  begin();
  auto const invalid = request();
  auto const invalid_id = expect_send(0);

  // a known attribute that doesn't parse (ERROR-CODE with invalid class)
  uint8_t const class_7[] = {0x00, 0x09, 0, 4, 0, 0, 7, 0};
  receive(binding_error, invalid_id, sizeof(class_7), class_7);
  expect_broken_message_ignored();

  // the request is still in flight and retransmits
  expect_send(500);

  // a valid error response completes it
  uint8_t const attrs[] = {ERROR_CODE_400};
  receive(binding_error, invalid_id, sizeof(attrs), attrs);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(invalid, event.response.transaction);

  expect_idle(610);
  stun_agent_end(agent);
}

static void test_agent_ignores_other_method_responses() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);

  // a success response with the same transaction ID but method 0x002 is
  // ignored: the request stays in flight
  uint8_t const other_success[] = {0x01, 0x02};
  receive(other_success, id, sizeof(xor_mapped_address), xor_mapped_address);
  TEST_ASSERT_FALSE(last_received.has_value);
  expect_waiting(10, 500);

  // an error response of method 0x002 is also ignored
  uint8_t const other_error[] = {0x01, 0x12};
  uint8_t const error_code[] = {ERROR_CODE_400};
  receive(other_error, id, sizeof(error_code), error_code);
  TEST_ASSERT_FALSE(last_received.has_value);
  expect_waiting(10, 500);

  // a later response with the right method still ends it
  respond(id);
  expect_bound(t);
  stun_agent_end(agent);
}

static uint8_t const binding_request[] = {0x00, 0x01};

static void test_request_with_own_transaction_id_keeps_our_request() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);

  receive(binding_request, id, sizeof(xor_mapped_address), xor_mapped_address);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_REQUEST, event.type);
  TEST_ASSERT_EQUAL(STUN_CLASS_REQUEST, event.request.message.message_class);

  expect_waiting(10, 500);
  respond(id);
  expect_bound(t);
  stun_agent_end(agent);
}

static void test_agent_ignores_garbage() {
  begin();
  request();
  expect_send(0);
  uint8_t const data[] = {1, 2, 3};
  auto const event = stun_agent_receive(
      agent, (stun_const_view_t){.size = sizeof(data), .data = data});
  TEST_ASSERT_FALSE(event.has_value);

  expect_waiting(10, 500);
  stun_agent_end(agent);
}

static void test_request_rejects_in_flight_transaction() {
  begin();
  stun_transaction_t *const t1 = init_transaction();
  auto const r1 = stun_agent_request(agent, t1, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);

  stun_transaction_t *const t2 = init_transaction();
  auto const r2 = stun_agent_request(agent, t2, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);

  stun_transaction_t saved_t1;
  memcpy(&saved_t1, t1, sizeof(saved_t1));
  uint8_t const *const buf1 = t1->message.data;
  uint8_t saved_buffer[sizeof(buffers[0])];
  memcpy(saved_buffer, buf1, sizeof(saved_buffer));

  auto const result = stun_agent_request(agent, t1, STUN_METHOD_BINDING,
                                         (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, result);

  TEST_ASSERT_EQUAL_MEMORY(&saved_t1, t1, sizeof(saved_t1));
  TEST_ASSERT_EQUAL_UINT8_ARRAY(saved_buffer, buf1, sizeof(saved_buffer));

  auto const t1_id = expect_send(0);
  auto const t2_id = expect_send(0);

  respond(t1_id);
  expect_bound(t1);

  respond(t2_id);
  expect_bound(t2);

  stun_agent_end(agent);
}

// a Binding request carrying SOFTWARE "abc", transaction ID 0 to 11
static uint8_t const software_request[] = {
    0x00, 0x01, 0,    0x10, 0x21, 0x12, 0xA4, 0x42, 0x00, 0x01, 0x02, 0x03,
    0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x80, 0x22, 0,    3,
    'a',  'b',  'c',  0,    0x80, 0x28, 0,    4,    0x3C, 0x63, 0xF5, 0xD1,
};

static stun_attribute_t software(uint8_t const value[], size_t size) {
  return (stun_attribute_t){
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {size, value},
  };
}

static void test_agent_sends_attributes() {
  begin();
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                         (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const event = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.type);
  auto const message = event.send.transaction->message;
  TEST_ASSERT_EQUAL_PTR(t->message.data, message.data);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(software_request, message.data,
                                sizeof(software_request));

  // it parses back with the same SOFTWARE value
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = message.size, .data = message.data},
      &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.software.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(value, next.value.software.data, sizeof(value));

  // and it works as a request all the same
  transaction_id_t id;
  memcpy(id.bytes, message.data + 8, sizeof(id.bytes));
  expect_waiting(499, 500);
  respond(id);
  expect_bound(t);
  stun_agent_end(agent);
}

static void test_agent_retransmits_attributes_unchanged() {
  begin();
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                         (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const first = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, first.type);
  expect_waiting(499, 500);
  auto const again = poll_event(500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, again.type);

  // built once into the caller's buffer, so the same bytes from the same
  // place every time
  auto const first_msg = first.send.transaction->message;
  auto const again_msg = again.send.transaction->message;
  TEST_ASSERT_EQUAL_PTR(t->message.data, first_msg.data);
  TEST_ASSERT_EQUAL_PTR(t->message.data, again_msg.data);
  TEST_ASSERT_EQUAL_size_t(sizeof(software_request), again_msg.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(first_msg.data, again_msg.data, again_msg.size);

  transaction_id_t id;
  memcpy(id.bytes, first_msg.data + 8, sizeof(id.bytes));
  respond(id);
  expect_bound(t);
  stun_agent_end(agent);
}

static void test_agent_rejects_attributes_it_cant_build() {
  begin();

  // FINGERPRINT, which the agent adds itself
  stun_transaction_t *const t1 = init_transaction();
  auto const r1 = stun_agent_request(
      agent, t1, STUN_METHOD_BINDING, (stun_const_view_t){}, 1,
      &(stun_attribute_t){.type = STUN_ATTRIBUTE_FINGERPRINT,
                          .fingerprint = 0});
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r1);

  // one with no build function
  stun_transaction_t *const t2 = init_transaction();
  auto const r2 = stun_agent_request(
      agent, t2, STUN_METHOD_BINDING, (stun_const_view_t){}, 1,
      &(stun_attribute_t){.type = STUN_ATTRIBUTE_UNKNOWN,
                          .unknown = {.wire_type = 0x7FFF}});
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r2);

  // a SOFTWARE the parser would reject
  uint8_t value[764] = {};
  stun_attribute_t const oversized = software(value, sizeof(value));
  stun_transaction_t *const t3 = init_transaction();
  auto const r3 = stun_agent_request(agent, t3, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 1, &oversized);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r3);

  // the failed requests left nothing linked
  request();
  expect_send(0);
  stun_agent_end(agent);
}

static void test_agent_rejects_requests_that_dont_fit() {
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const abc = software(value, sizeof(value));

  // a buffer too small for the header can't hold a message
  begin();
  uint8_t tiny[4];
  stun_transaction_t *const t1 = next_transaction();
  stun_transaction_init(t1, (stun_view_t){.size = sizeof(tiny), .data = tiny},
                        nullptr);
  auto const r1 = stun_agent_request(agent, t1, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE, r1);
  stun_agent_end(agent);

  // a 28-byte buffer fits a bare request but not SOFTWARE "abc"
  begin();
  uint8_t tight[28];
  stun_transaction_t *const t2 = next_transaction();
  stun_transaction_init(t2, (stun_view_t){.size = sizeof(tight), .data = tight},
                        nullptr);
  auto const r2 = stun_agent_request(agent, t2, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 1, &abc);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE, r2);

  // the failed request left nothing linked
  request();
  expect_send(0);
  stun_agent_end(agent);

  // 36 bytes fit it exactly
  begin();
  uint8_t exact[36];
  stun_transaction_t *const t3 = next_transaction();
  stun_transaction_init(t3, (stun_view_t){.size = sizeof(exact), .data = exact},
                        nullptr);
  auto const r3 = stun_agent_request(agent, t3, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 1, &abc);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r3);
  auto const event = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.type);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(software_request,
                                event.send.transaction->message.data,
                                sizeof(software_request));
  stun_agent_end(agent);
}

static void test_transaction_buffer_stays_valid() {
  begin();
  stun_transaction_t *const t = request();

  auto const first_send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, first_send.type);
  TEST_ASSERT_EQUAL_PTR(t, first_send.send.transaction);
  uint8_t saved[sizeof(buffers[0])];
  memcpy(saved, t->message.data, t->message.size);

  auto const retransmit = poll_event(500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, retransmit.type);
  TEST_ASSERT_EQUAL_PTR(t, retransmit.send.transaction);
  TEST_ASSERT_EQUAL_PTR(t->message.data,
                        retransmit.send.transaction->message.data);

  transaction_id_t id;
  memcpy(id.bytes, t->message.data + 8, sizeof(id.bytes));
  respond(id);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const response = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL_PTR(t, response.response.transaction);

  TEST_ASSERT_EQUAL_UINT8_ARRAY(saved, t->message.data, t->message.size);

  stun_agent_end(agent);
}

static void test_transaction_reused_without_reinit_fits_same_size() {
  begin();
  stun_transaction_t *const t = init_transaction();
  auto const r1 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);
  respond(expect_send(0));

  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(t, event.response.transaction);

  auto const r2 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);
  TEST_ASSERT_EQUAL_size_t(28, t->message.size);

  // iterate the old response's attributes while the new request is in flight
  auto it = event.response.attributes;
  auto const next = stun_attribute_next(it);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS, next.value.type);
  TEST_ASSERT_FALSE(stun_attribute_next(it).has_value);

  stun_agent_end(agent);
}

static void test_transaction_cancelled_gets_no_events() {
  begin();
  stun_transaction_t *const t1 = request();
  stun_transaction_t *const t2 = request();
  stun_transaction_t *const t3 = request();
  auto const t1_id = expect_send(0);
  auto const t2_id = expect_send(0);
  auto const t3_id = expect_send(0);

  stun_agent_cancel(agent, t2);
  stun_agent_cancel(agent, t3);

  respond(t1_id);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(t1, event.response.transaction);

  // late responses to cancelled transactions are ignored
  respond(t2_id);
  TEST_ASSERT_FALSE(last_received.has_value);
  expect_idle(10);
  respond(t3_id);
  TEST_ASSERT_FALSE(last_received.has_value);
  expect_idle(10);
  stun_agent_end(agent);
}

static void test_transaction_cancelled_after_completion() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);
  respond(id);
  expect_bound(t);

  // cancelling a transaction that already completed does nothing
  stun_agent_cancel(agent, t);
  expect_idle(10);
  stun_agent_end(agent);
}

// the request event's message
static stun_message_t expect_request(stun_method_type_t method) {
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_REQUEST, event.type);
  TEST_ASSERT_EQUAL(STUN_CLASS_REQUEST, event.request.message.message_class);
  TEST_ASSERT_EQUAL_INT(method, event.request.message.method);
  return event.request.message;
}

static void test_agent_receives_request() {
  begin();
  // a Binding request carrying SOFTWARE "abc", transaction ID all zeros
  uint8_t const software[] = {SOFTWARE};
  receive(binding_request, (transaction_id_t){}, sizeof(software), software);
  expect_request(STUN_METHOD_BINDING);

  auto const attrs = last_received.value.request.attributes;
  auto const next = stun_attribute_next(attrs);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next.value.type);
  TEST_ASSERT_FALSE(stun_attribute_next(attrs).has_value);

  expect_idle(0);
  stun_agent_end(agent);
}

static void test_agent_ignores_invalid_requests() {
  begin();
  request();
  auto const id = expect_send(0);

  // a known attribute that doesn't parse (unknown family) is broken, so the
  // request is ignored
  uint8_t const bad_family[] = {0x00, 0x20, 0,    8,    0x00, 0x03,
                                0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43};
  receive(binding_request, id, sizeof(bad_family), bad_family);
  TEST_ASSERT_FALSE(last_received.has_value);
  expect_waiting(10, 500);
  stun_agent_end(agent);
}

static void test_agent_request_with_unknown_types() {
  begin();

  // a request with unknown types of both halves is a REQUEST
  uint8_t const attrs[] = {0x7F, 0xFF, 0, 4, 1, 2, 3, 4,
                           0x80, 0x00, 0, 4, 5, 6, 7, 8};
  receive(binding_request, (transaction_id_t){}, sizeof(attrs), attrs);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_REQUEST, event.type);

  auto next = stun_attribute_next(event.request.attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_UNKNOWN, next.value.type);
  TEST_ASSERT_EQUAL_UINT16(0x7FFF, next.value.unknown.wire_type);
  TEST_ASSERT_TRUE(next.value.unknown.required);

  next = stun_attribute_next(event.request.attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_UNKNOWN, next.value.type);
  TEST_ASSERT_EQUAL_UINT16(0x8000, next.value.unknown.wire_type);
  TEST_ASSERT_FALSE(next.value.unknown.required);

  next = stun_attribute_next(event.request.attributes);
  TEST_ASSERT_FALSE(next.has_value);
  expect_idle(0);
  stun_agent_end(agent);
}

static uint8_t const binding_indication[] = {0x00, 0x11};

static stun_message_t expect_indication(stun_method_type_t method) {
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_INDICATION, event.type);
  TEST_ASSERT_EQUAL(STUN_CLASS_INDICATION,
                    event.indication.message.message_class);
  TEST_ASSERT_EQUAL_INT(method, event.indication.message.method);
  return event.indication.message;
}

static void test_agent_indication() {
  begin();
  uint8_t const software[] = {0x80, 0x22, 0, 3, 'a', 'b', 'c', 0};
  receive(binding_indication, (transaction_id_t){}, sizeof(software), software);
  expect_indication(STUN_METHOD_BINDING);
  auto const attrs = last_received.value.indication.attributes;
  auto const next = stun_attribute_next(attrs);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next.value.type);
  TEST_ASSERT_FALSE(stun_attribute_next(attrs).has_value);
  expect_idle(0);

  // an indication with method 0x002 is received
  uint8_t const other_indication[] = {0x00, 0x12};
  receive(other_indication, (transaction_id_t){}, sizeof(software), software);
  expect_indication(0x002);
  stun_agent_end(agent);
}

static void test_agent_ignores_invalid_indications() {
  begin();
  // a known attribute that doesn't parse (unknown family) is broken, so the
  // indication is ignored
  uint8_t const bad_family[] = {0x00, 0x20, 0,    8,    0x00, 0x03,
                                0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43};
  receive(binding_indication, (transaction_id_t){}, sizeof(bad_family),
          bad_family);
  TEST_ASSERT_FALSE(last_received.has_value);
  expect_idle(0);
  stun_agent_end(agent);
}

static stun_message_t receive_request(transaction_id_t id) {
  receive(binding_request, id, 0, nullptr);
  return expect_request(STUN_METHOD_BINDING);
}

static void test_agent_success_response_answers_request() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  stun_transaction_t *const t = init_transaction();
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  auto const result = stun_agent_success_response(
      agent, t, &request, (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  TEST_ASSERT_EQUAL_PTR(t, send.send.transaction);

  uint8_t const expected[] = {
      0x01, 0x01, 0x00, 0x10, 0x21, 0x12, 0xA4, 0x42, 0xB7, 0xE7, 0xA7, 0x01,
      0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE, 0x80, 0x22, 0x00, 0x03,
      0x61, 0x62, 0x63, 0x00, 0x80, 0x28, 0x00, 0x04, 0x0A, 0xF7, 0x8B, 0x83,
  };
  TEST_ASSERT_EQUAL_size_t(sizeof(expected), t->message.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, t->message.data, sizeof(expected));

  expect_idle(10);
  stun_agent_end(agent);
}

static void test_agent_error_response_answers_request() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_error_response(
      agent, t, &request, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  TEST_ASSERT_EQUAL_PTR(t, send.send.transaction);

  uint8_t const expected[] = {
      0x01, 0x11, 0x00, 0x08, 0x21, 0x12, 0xA4, 0x42, 0xB7, 0xE7,
      0xA7, 0x01, 0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE,
      0x80, 0x28, 0x00, 0x04, 0x8B, 0xD3, 0xAE, 0x4E,
  };
  TEST_ASSERT_EQUAL_size_t(sizeof(expected), t->message.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, t->message.data, sizeof(expected));

  expect_idle(10);
  stun_agent_end(agent);
}

// an error response with ERROR-CODE 400 "Bad Request", answering the request
// of transaction ID TRANSACTION_ID
static uint8_t const error_400[] = {
    0x01, 0x11, 0x00, 0x1C, 0x21, 0x12, 0xA4, 0x42, 0xB7, 0xE7, 0xA7, 0x01,
    0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE, 0x00, 0x09, 0x00, 0x0F,
    0x00, 0x00, 0x04, 0x00, 'B',  'a',  'd',  ' ',  'R',  'e',  'q',  'u',
    'e',  's',  't',  0x00, 0x80, 0x28, 0x00, 0x04, 0x79, 0x47, 0x9E, 0x54,
};

static void test_agent_error_response_with_error_code() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  stun_transaction_t *const t = init_transaction();
  stun_attribute_t const attr = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = STUN_ERROR_CODE_BAD_REQUEST,
  };
  auto const result = stun_agent_error_response(
      agent, t, &request, (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  TEST_ASSERT_EQUAL_PTR(t, send.send.transaction);
  TEST_ASSERT_EQUAL_size_t(sizeof(error_400), t->message.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(error_400, t->message.data, sizeof(error_400));

  // it parses back as an error response with code 400
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = t->message.size, .data = t->message.data},
      &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_ERROR, parsed.header.message_class);
  TEST_ASSERT_EQUAL_UINT16(
      STUN_ERROR_CODE_BAD_REQUEST,
      expect_attribute(&attributes, STUN_ATTRIBUTE_ERROR_CODE).error_code);

  // "Bad Request" is on the wire: the value between the attribute's header
  // and the FINGERPRINT
  uint8_t const error_value[] = {0x00, 0x00, 0x04, 0x00, 'B', 'a', 'd', ' ',
                                 'R',  'e',  'q',  'u',  'e', 's', 't'};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(error_value, t->message.data + 24,
                                sizeof(error_value));

  expect_idle(10);
  stun_agent_end(agent);
}

// an unlisted code goes out with an empty phrase
static void test_agent_error_response_with_unlisted_code() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  stun_transaction_t *const t = init_transaction();
  stun_attribute_t const attr = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 499,
  };
  auto const result = stun_agent_error_response(
      agent, t, &request, (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  poll_event(0);

  uint8_t const expected[] = {
      0x01, 0x11, 0x00, 0x10, 0x21, 0x12, 0xA4, 0x42, 0xB7, 0xE7, 0xA7, 0x01,
      0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE, 0x00, 0x09, 0x00, 0x04,
      0x00, 0x00, 0x04, 0x63, 0x80, 0x28, 0x00, 0x04, 0x4E, 0xEC, 0x56, 0xD0,
  };
  TEST_ASSERT_EQUAL_size_t(sizeof(expected), t->message.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, t->message.data, sizeof(expected));

  expect_idle(10);
  stun_agent_end(agent);
}

static void test_agent_error_response_rejects_codes_outside_range() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  // 299 and 700 are outside 300 to 699
  stun_attribute_t const too_low = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 299,
  };
  stun_transaction_t *const t1 = init_transaction();
  auto const r1 = stun_agent_error_response(agent, t1, &request,
                                            (stun_const_view_t){}, 1, &too_low);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r1);

  stun_attribute_t const too_high = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 700,
  };
  stun_transaction_t *const t2 = init_transaction();
  auto const r2 = stun_agent_error_response(
      agent, t2, &request, (stun_const_view_t){}, 1, &too_high);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r2);

  // nothing linked
  expect_idle(0);
  stun_agent_end(agent);
}

// a 420 response carrying ERROR-CODE and UNKNOWN-ATTRIBUTES
static void test_agent_error_response_with_unknown_attributes() {
  begin();
  auto const t = request();
  auto const id = expect_send(0);

  // ERROR-CODE 420 "Unknown Attribute" + UNKNOWN-ATTRIBUTES {0x0020, 0x8022}
  uint8_t const attrs[] = {
      // ERROR-CODE: type=0x0009, len=21
      0x00,
      0x09,
      0,
      21,
      0x00,
      0x00,
      0x04,
      0x14,
      'U',
      'n',
      'k',
      'n',
      'o',
      'w',
      'n',
      ' ',
      'A',
      't',
      't',
      'r',
      'i',
      'b',
      'u',
      't',
      'e',
      // padding to 4
      0,
      0,
      0,
      // UNKNOWN-ATTRIBUTES: type=0x000A, len=4
      0x00,
      0x0A,
      0,
      4,
      0x00,
      0x20,
      0x80,
      0x22,
  };
  uint8_t const error_420[] = {0x01, 0x11};
  receive(error_420, id, sizeof(attrs), attrs);

  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(t, event.response.transaction);
  TEST_ASSERT_EQUAL(STUN_CLASS_ERROR, event.response.message.message_class);

  auto const code =
      expect_attribute(event.response.attributes, STUN_ATTRIBUTE_ERROR_CODE);
  TEST_ASSERT_EQUAL_UINT16(420, code.error_code);

  auto const unknown = expect_attribute(event.response.attributes,
                                        STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES);
  TEST_ASSERT_EQUAL_size_t(2, unknown.unknown_attributes.count);
  TEST_ASSERT_EQUAL_HEX16(0x0020, unknown.unknown_attributes.types[0]);
  TEST_ASSERT_EQUAL_HEX16(0x8022, unknown.unknown_attributes.types[1]);

  expect_idle(10);
  stun_agent_end(agent);
}

static void test_answer_rejects_indication_and_in_flight_transaction() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  stun_transaction_t *const t1 = init_transaction();
  auto const r1 = stun_agent_success_response(
      agent, t1, &request, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);
  auto const r2 = stun_agent_success_response(
      agent, t1, &request, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r2);

  uint8_t const ind_software[] = {SOFTWARE};
  receive(binding_indication, (transaction_id_t){}, sizeof(ind_software),
          ind_software);
  auto const indication = expect_indication(STUN_METHOD_BINDING);
  stun_transaction_t *const t2 = init_transaction();
  auto const r3 = stun_agent_success_response(
      agent, t2, &indication, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r3);

  stun_agent_cancel(agent, t1);
  expect_idle(0);
  stun_agent_end(agent);
}

static void test_answer_transaction_reusable() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  stun_transaction_t *const t = init_transaction();
  auto const r1 = stun_agent_success_response(
      agent, t, &request, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);
  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);

  auto const r2 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);
  auto const again = poll_event(10);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, again.type);
  TEST_ASSERT_EQUAL_PTR(t, again.send.transaction);
  stun_agent_end(agent);
}

static void test_answer_from_copy_after_datagram_overwritten() {
  begin();
  transaction_id_t const id_a = {.bytes = {TRANSACTION_ID}};
  auto const request_a = receive_request(id_a);

  // hand in another request with a different ID, overwriting the datagram
  transaction_id_t const id_b = {.bytes = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                           0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC}};
  receive_request(id_b);

  // answer the first request from its message (the datagram is gone)
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_success_response(
      agent, t, &request_a, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  TEST_ASSERT_EQUAL_PTR(t, send.send.transaction);

  uint8_t const expected[] = {
      0x01, 0x01, 0x00, 0x08, 0x21, 0x12, 0xA4, 0x42, 0xB7, 0xE7,
      0xA7, 0x01, 0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE,
      0x80, 0x28, 0x00, 0x04, 0x98, 0x91, 0x95, 0x44,
  };
  TEST_ASSERT_EQUAL_size_t(sizeof(expected), t->message.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, t->message.data, sizeof(expected));

  expect_idle(10);
  stun_agent_end(agent);
}

static void test_two_answers_in_reverse_order() {
  begin();
  transaction_id_t const id_a = {.bytes = {TRANSACTION_ID}};
  auto const request_a = receive_request(id_a);

  transaction_id_t const id_b = {.bytes = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                           0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC}};
  auto const request_b = receive_request(id_b);

  stun_transaction_t *const t_b = init_transaction();
  auto const r1 = stun_agent_success_response(
      agent, t_b, &request_b, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);

  stun_transaction_t *const t_a = init_transaction();
  auto const r2 = stun_agent_success_response(
      agent, t_a, &request_a, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);

  auto const send_b = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send_b.type);
  TEST_ASSERT_EQUAL_PTR(t_b, send_b.send.transaction);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(id_b.bytes, t_b->message.data + 8,
                                sizeof(id_b.bytes));

  auto const send_a = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send_a.type);
  TEST_ASSERT_EQUAL_PTR(t_a, send_a.send.transaction);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(id_a.bytes, t_a->message.data + 8,
                                sizeof(id_a.bytes));

  expect_idle(10);
  stun_agent_end(agent);
}

static void test_answer_no_space_then_retry() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  uint8_t buf[28];
  stun_transaction_t *const t = next_transaction();
  stun_transaction_init(t, (stun_view_t){.size = sizeof(buf), .data = buf},
                        nullptr);

  // with SOFTWARE the answer doesn't fit in 28 bytes
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  auto const r1 = stun_agent_success_response(agent, t, &request,
                                              (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE, r1);

  // retried without it on the same transaction, no reinit
  auto const r2 = stun_agent_success_response(
      agent, t, &request, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  TEST_ASSERT_EQUAL_PTR(t, send.send.transaction);
  expect_idle(10);
  stun_agent_end(agent);
}

static void test_answer_unsupported_attribute_then_retry() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  stun_transaction_t *const t = init_transaction();
  stun_attribute_t const bad_attr = {.type = STUN_ATTRIBUTE_FINGERPRINT,
                                     .fingerprint = 0};
  auto const r1 = stun_agent_success_response(
      agent, t, &request, (stun_const_view_t){}, 1, &bad_attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r1);

  auto const r2 = stun_agent_success_response(
      agent, t, &request, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  expect_idle(10);
  stun_agent_end(agent);
}

static void test_response_to_queued_answer_ignored() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const request = receive_request(id);

  stun_transaction_t *const t = init_transaction();
  auto const r1 = stun_agent_success_response(
      agent, t, &request, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);

  receive(binding_success, id, sizeof(xor_mapped_address), xor_mapped_address);
  TEST_ASSERT_FALSE(last_received.has_value);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  expect_idle(10);
  stun_agent_end(agent);
}

static void test_agent_indications_answer_nothing() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);

  // with the request's transaction ID
  receive(binding_indication, id, sizeof(xor_mapped_address),
          xor_mapped_address);
  expect_indication(STUN_METHOD_BINDING);
  expect_waiting(10, 500);

  respond(id);
  expect_bound(t);
  stun_agent_end(agent);
}

static void test_agent_indication_not_matched_by_response() {
  begin();
  // queue an indication; its transaction ID comes from the RNG (0..11)
  stun_transaction_t *const ind = init_transaction();
  auto const result = stun_agent_indication(agent, ind, STUN_METHOD_BINDING,
                                            (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  // hand the agent a success response carrying that same transaction ID
  transaction_id_t id;
  memcpy(id.bytes, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B", 12);
  receive(binding_success, id, sizeof(xor_mapped_address), xor_mapped_address);

  TEST_ASSERT_FALSE(last_received.has_value);

  // the poll returns the indication's SEND, not a RESPONSE
  auto const event = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.type);
  TEST_ASSERT_EQUAL_PTR(ind, event.send.transaction);

  // next poll is idle: the response was discarded and the indication is gone
  expect_idle(0);
  stun_agent_end(agent);
}

// a Binding indication carrying SOFTWARE "abc", transaction ID 0 to 11
static uint8_t const software_indication[] = {
    0x00, 0x11, 0,    0x10, 0x21, 0x12, 0xA4, 0x42, 0x00, 0x01, 0x02, 0x03,
    0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x80, 0x22, 0,    3,
    'a',  'b',  'c',  0,    0x80, 0x28, 0,    4,    0x62, 0x17, 0x5E, 0x84,
};

static void test_agent_sends_indication() {
  begin();
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_indication(agent, t, STUN_METHOD_BINDING,
                                            (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const event = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.type);
  TEST_ASSERT_EQUAL_PTR(t, event.send.transaction);
  auto const message = event.send.transaction->message;
  TEST_ASSERT_EQUAL_PTR(t->message.data, message.data);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(software_indication, message.data,
                                sizeof(software_indication));

  // it parses back as an indication with the same SOFTWARE value
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = message.size, .data = message.data},
      &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_INDICATION, parsed.header.message_class);
  TEST_ASSERT_EQUAL_INT(STUN_METHOD_BINDING, parsed.header.method);
  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.software.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(value, next.value.software.data, sizeof(value));

  // sent once: no more sends and no deadline for it
  expect_idle(0);
  stun_agent_end(agent);
}

static void test_agent_sends_requests_and_indications_in_order() {
  begin();
  auto const r1 = request();

  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  stun_transaction_t *const ind = init_transaction();
  auto const result = stun_agent_indication(agent, ind, STUN_METHOD_BINDING,
                                            (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  // the transaction ID continues from the first request's, so the bytes
  // differ from test_agent_sends_indication's: both the ID and FINGERPRINT
  uint8_t expected_indication[sizeof(software_indication)];
  memcpy(expected_indication, software_indication, sizeof(software_indication));
  // the transaction ID is 12 to 23 instead of 0 to 11
  for (size_t i = 0; i < 12; ++i) {
    expected_indication[8 + i] = (uint8_t)(12 + i);
  }
  expected_indication[32] = 0xF5;
  expected_indication[33] = 0x39;
  expected_indication[34] = 0xB3;
  expected_indication[35] = 0x2F;

  auto const r2 = request();

  // the sends come out in call order
  auto const first = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, first.type);
  TEST_ASSERT_EQUAL_PTR(r1, first.send.transaction);
  auto const second = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, second.type);
  TEST_ASSERT_EQUAL_PTR(ind, second.send.transaction);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected_indication,
                                second.send.transaction->message.data,
                                sizeof(expected_indication));
  auto const third = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, third.type);
  TEST_ASSERT_EQUAL_PTR(r2, third.send.transaction);

  // the requests still retransmit, the indication never again
  expect_waiting(499, 500);

  // both requests are due at t=500; poll returns one per call
  auto const r1_again = poll_event(500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, r1_again.type);
  TEST_ASSERT_EQUAL_PTR(r1, r1_again.send.transaction);
  auto const r2_again = poll_event(500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, r2_again.type);
  TEST_ASSERT_EQUAL_PTR(r2, r2_again.send.transaction);

  // both next due at t=1500 (500 + 500*2)
  expect_waiting(1499, 1500);
  auto const r1_once_more = poll_event(1500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, r1_once_more.type);
  TEST_ASSERT_EQUAL_PTR(r1, r1_once_more.send.transaction);
  auto const r2_once_more = poll_event(1500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, r2_once_more.type);
  TEST_ASSERT_EQUAL_PTR(r2, r2_once_more.send.transaction);
  stun_agent_end(agent);
}

static void test_agent_indication_transaction_reusable() {
  begin();
  stun_transaction_t *const t = init_transaction();
  auto const r1 = stun_agent_indication(agent, t, STUN_METHOD_BINDING,
                                        (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  TEST_ASSERT_EQUAL_PTR(t, send.send.transaction);

  // the application's again as soon as it has sent the message
  auto const r2 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);
  auto const again = poll_event(10);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, again.type);
  TEST_ASSERT_EQUAL_PTR(t, again.send.transaction);
  stun_agent_end(agent);
}

static void test_agent_indication_rejects() {
  // a buffer too small for the header can't hold a message
  begin();
  uint8_t tiny[4];
  stun_transaction_t *const t1 = next_transaction();
  stun_transaction_init(t1, (stun_view_t){.size = sizeof(tiny), .data = tiny},
                        nullptr);
  auto const r1 = stun_agent_indication(agent, t1, STUN_METHOD_BINDING,
                                        (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE, r1);

  // an attribute the agent can't build
  stun_transaction_t *const t2 = init_transaction();
  auto const r2 = stun_agent_indication(
      agent, t2, STUN_METHOD_BINDING, (stun_const_view_t){}, 1,
      &(stun_attribute_t){.type = STUN_ATTRIBUTE_FINGERPRINT,
                          .fingerprint = 0});
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r2);

  // neither left anything linked
  request();
  expect_send(0);
  stun_agent_end(agent);
}

static void test_agent_indication_cancelled_before_send() {
  begin();
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_indication(agent, t, STUN_METHOD_BINDING,
                                            (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  stun_agent_cancel(agent, t);
  expect_idle(0);
  stun_agent_end(agent);
}

static void test_agent_rng_fails() {
  begin();
  rng_fails = true;
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                         (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_CALLBACK, result);
  expect_idle(0);
  stun_agent_end(agent);
}

static void test_agent_end_in_flight() {
  begin();
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                         (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);
  expect_send(0);

  stun_transaction_t saved_transaction;
  memcpy(&saved_transaction, t, sizeof(saved_transaction));
  uint8_t const *const buf = t->message.data;
  uint8_t saved_buffer[sizeof(buffers[0])];
  memcpy(saved_buffer, buf, sizeof(saved_buffer));

  stun_agent_end(agent);

  TEST_ASSERT_EQUAL_MEMORY(&saved_transaction, t, sizeof(saved_transaction));
  TEST_ASSERT_EQUAL_UINT8_ARRAY(saved_buffer, buf, sizeof(saved_buffer));
}

static void test_transaction_corrupted_header_fails() {
  begin();
  stun_transaction_t *const t = request();
  expect_send(0);

  // corrupt the magic cookie (bytes 4..7) so the header won't decode
  memset(t->message.data + 4, 0xFF, 4);

  // at t=500 the retransmission is due; instead of a SEND it fails
  expect_timeout_failure(500, t);
  expect_idle(500);
  stun_agent_end(agent);
}

static void test_transaction_changed_length_field_still_sends_correct_size() {
  begin();
  stun_transaction_t *const t = request();
  expect_send(0);

  uint8_t const *const buf = t->message.data;

  // overwrite the length field (bytes 2..3) with a larger value
  t->message.data[2] = 0x00;
  t->message.data[3] = 0x10; // length = 16, but we only send message.size bytes

  // the retransmission still sends exactly message.size bytes from the buffer
  auto const event = poll_event(500);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.type);
  TEST_ASSERT_EQUAL_PTR(t, event.send.transaction);
  auto const message = event.send.transaction->message;
  TEST_ASSERT_EQUAL_PTR(buf, message.data);
  TEST_ASSERT_EQUAL_size_t(28, message.size);

  // the agent goes back to waiting for the next retransmission
  expect_waiting(500, 1500);
  stun_agent_end(agent);
}

static void test_transaction_rebind_after_completion() {
  begin();
  int my_ctx = 42;
  stun_transaction_t *const t = init_transaction();
  t->ctx = &my_ctx;
  int const r1 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                    (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL_INT(0, r1);
  respond(expect_send(0));

  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(t, event.response.transaction);

  uint8_t new_buf[64];
  int new_ctx = 99;
  stun_transaction_init(
      t, (stun_view_t){.size = sizeof(new_buf), .data = new_buf}, &new_ctx);

  int const r2 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                    (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL_INT(0, r2);

  auto const send_event = poll_event(10);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send_event.type);
  TEST_ASSERT_EQUAL_PTR(t, send_event.send.transaction);
  auto const message = send_event.send.transaction->message;
  TEST_ASSERT_TRUE(message.data >= new_buf &&
                   message.data < new_buf + sizeof(new_buf));

  transaction_id_t id;
  memcpy(id.bytes, message.data + 8, sizeof(id.bytes));
  respond(id);

  TEST_ASSERT_TRUE(last_received.has_value);
  auto const resp_event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, resp_event.type);
  TEST_ASSERT_EQUAL_PTR(t, resp_event.response.transaction);
  TEST_ASSERT_EQUAL_PTR(&new_ctx, t->ctx);

  stun_agent_end(agent);
}

static void test_message_view_after_request() {
  begin();
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                         (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  // message.data is the bound buffer, message.size is 28 (header + fingerprint)
  TEST_ASSERT_EQUAL_PTR(buffers[0], t->message.data);
  TEST_ASSERT_EQUAL_size_t(28, t->message.size);
  stun_agent_end(agent);
}

static void test_message_view_after_request_with_software() {
  begin();
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                         (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  // message.size is 36 (28 + 4 attr header + 3 value + 1 pad)
  TEST_ASSERT_EQUAL_PTR(buffers[0], t->message.data);
  TEST_ASSERT_EQUAL_size_t(36, t->message.size);
  stun_agent_end(agent);
}

static void test_message_view_after_indication() {
  begin();
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_indication(agent, t, STUN_METHOD_BINDING,
                                            (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  TEST_ASSERT_EQUAL_PTR(buffers[0], t->message.data);
  TEST_ASSERT_EQUAL_size_t(28, t->message.size);
  stun_agent_end(agent);
}

static void test_message_view_unchanged_on_no_space() {
  begin();
  // one byte short of a request with SOFTWARE (36 bytes)
  uint8_t tight[35];
  stun_transaction_t *const t = next_transaction();
  stun_transaction_init(t, (stun_view_t){.size = sizeof(tight), .data = tight},
                        nullptr);

  stun_view_t const saved = t->message;

  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  auto const result = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                         (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE, result);

  TEST_ASSERT_EQUAL_PTR(saved.data, t->message.data);
  TEST_ASSERT_EQUAL_size_t(saved.size, t->message.size);
  stun_agent_end(agent);
}

static void test_message_view_unchanged_on_invalid() {
  begin();
  stun_transaction_t *const t = init_transaction();

  stun_view_t const saved = t->message;

  auto const result = stun_agent_request(
      agent, t, STUN_METHOD_BINDING, (stun_const_view_t){}, 1,
      &(stun_attribute_t){.type = STUN_ATTRIBUTE_FINGERPRINT,
                          .fingerprint = 0});
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, result);

  TEST_ASSERT_EQUAL_PTR(saved.data, t->message.data);
  TEST_ASSERT_EQUAL_size_t(saved.size, t->message.size);
  stun_agent_end(agent);
}

static void test_transaction_reuse_without_reinit_larger_fails() {
  begin();
  // init with a small buffer that fits a bare request but not one with SOFTWARE
  uint8_t tight[28];
  stun_transaction_t *const t = next_transaction();
  stun_transaction_init(t, (stun_view_t){.size = sizeof(tight), .data = tight},
                        nullptr);
  auto const r1 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);
  respond(expect_send(0));

  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);

  // reuse without re-initializing: larger message doesn't fit (36 > 28)
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  auto const r2 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE, r2);
  stun_agent_end(agent);
}

static void test_transaction_reinit_restores_full_buffer() {
  begin();
  // start with a small buffer that fits a bare request
  uint8_t tight[28];
  stun_transaction_t *const t = next_transaction();
  stun_transaction_init(t, (stun_view_t){.size = sizeof(tight), .data = tight},
                        nullptr);
  auto const r1 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);
  respond(expect_send(0));

  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);

  // re-initialize with a larger buffer: now a larger request fits
  uint8_t large[64];
  stun_transaction_init(t, (stun_view_t){.size = sizeof(large), .data = large},
                        nullptr);
  TEST_ASSERT_EQUAL_size_t(64, t->message.size);

  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  auto const r2 = stun_agent_request(agent, t, STUN_METHOD_BINDING,
                                     (stun_const_view_t){}, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);
  TEST_ASSERT_EQUAL_size_t(36, t->message.size);
  stun_agent_end(agent);
}

// XOR-MAPPED-ADDRESS encoding 203.0.113.1:80 (port ^ 0x2112, addr ^ magic
// cookie)
static uint8_t const other_xor_mapped_address[] = {
    0x00, 0x20, 0, 8, 0x00, 0x01, 0x21, 0x42, 0xEA, 0x12, 0xD5, 0x43};

static void test_receive_two_responses_without_polling() {
  begin();
  auto const t1 = request();
  auto const t2 = request();

  expect_send(0);
  expect_send(0);
  transaction_id_t id1, id2;
  memcpy(id1.bytes, t1->message.data + 8, sizeof(id1.bytes));
  memcpy(id2.bytes, t2->message.data + 8, sizeof(id2.bytes));

  respond(id1);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event1 = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event1.type);
  TEST_ASSERT_EQUAL_PTR(t1, event1.response.transaction);
  auto const addr1 = expect_attribute(event1.response.attributes,
                                      STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS)
                         .xor_mapped_address;

  receive(binding_success, id2, sizeof(other_xor_mapped_address),
          other_xor_mapped_address);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event2 = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event2.type);
  TEST_ASSERT_EQUAL_PTR(t2, event2.response.transaction);
  auto const addr2 = expect_attribute(event2.response.attributes,
                                      STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS)
                         .xor_mapped_address;

  uint8_t const ip1[16] = {[10] = 0xFF, 0xFF, 192, 0, 2, 1};
  uint8_t const ip2[16] = {[10] = 0xFF, 0xFF, 203, 0, 113, 1};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(ip1, addr1.ip.addr, sizeof(ip1));
  TEST_ASSERT_EQUAL_UINT8_ARRAY(ip2, addr2.ip.addr, sizeof(ip2));
  TEST_ASSERT_EQUAL_UINT16(32853, addr1.port);
  TEST_ASSERT_EQUAL_UINT16(80, addr2.port);

  stun_agent_end(agent);
}

static void test_receive_between_polls_that_return_sends() {
  begin();
  auto const t1 = request();
  auto const t2 = request();

  auto const event1 = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event1.type);
  TEST_ASSERT_EQUAL_PTR(t1, event1.send.transaction);

  transaction_id_t id;
  memcpy(id.bytes, t1->message.data + 8, sizeof(id.bytes));

  respond(id);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const recv_event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, recv_event.type);
  TEST_ASSERT_EQUAL_PTR(t1, recv_event.response.transaction);

  auto const event2 = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event2.type);
  TEST_ASSERT_EQUAL_PTR(t2, event2.send.transaction);

  stun_agent_end(agent);
}

static void test_response_attributes_valid_after_poll() {
  begin();
  auto const t = request();
  expect_send(0);

  transaction_id_t id;
  memcpy(id.bytes, t->message.data + 8, sizeof(id.bytes));

  respond(id);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);

  auto const polled = stun_agent_poll(agent, 10);
  TEST_ASSERT_FALSE(polled.has_value);

  auto const address = expect_attribute(event.response.attributes,
                                        STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS)
                           .xor_mapped_address;
  uint8_t const expected_ip[16] = {[10] = 0xFF, 0xFF, 192, 0, 2, 1};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected_ip, address.ip.addr,
                                sizeof(expected_ip));
  TEST_ASSERT_EQUAL_UINT16(32853, address.port);

  stun_agent_end(agent);
}

static void test_agent_receives_request_of_other_method() {
  begin();
  // a request of method 0x002
  uint8_t const other_request[] = {0x00, 0x02};
  receive(other_request, (transaction_id_t){}, sizeof(xor_mapped_address),
          xor_mapped_address);
  expect_request(0x002);
  expect_idle(0);
  stun_agent_end(agent);
}

static void test_agent_passes_on_signed_request() {
  begin();
  uint8_t const data[] = {RFC5769_REQUEST};
  last_received = stun_agent_receive(
      agent, (stun_const_view_t){.size = sizeof(data), .data = data});
  TEST_ASSERT_TRUE(last_received.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_REQUEST, last_received.value.type);

  // the event's message summarizes what parsing found: SOFTWARE, PRIORITY
  // and ICE-CONTROLLED as unknown, USERNAME, MESSAGE-INTEGRITY and
  // FINGERPRINT, and PRIORITY as the only comprehension-required unknown
  uint32_t const expected_present =
      (1u << STUN_ATTRIBUTE_SOFTWARE) | (1u << STUN_ATTRIBUTE_UNKNOWN) |
      (1u << STUN_ATTRIBUTE_USERNAME) |
      (1u << STUN_ATTRIBUTE_MESSAGE_INTEGRITY) |
      (1u << STUN_ATTRIBUTE_FINGERPRINT);
  TEST_ASSERT_EQUAL_UINT32(expected_present,
                           last_received.value.request.message.present);
  TEST_ASSERT_EQUAL_size_t(1,
                           last_received.value.request.message.unknown.count);
  TEST_ASSERT_EQUAL_HEX16(
      0x0024, last_received.value.request.message.unknown.types[0]);

  // whether it's signed with the right key is for the application to judge
  auto const integrity =
      expect_attribute(last_received.value.request.attributes,
                       STUN_ATTRIBUTE_MESSAGE_INTEGRITY)
          .message_integrity;
  stun_const_view_t const password = {
      .size = sizeof(RFC5769_PASSWORD) - 1,
      .data = (uint8_t const *)RFC5769_PASSWORD,
  };
  TEST_ASSERT_TRUE(stun_integrity_check(&integrity, password));

  // FINGERPRINT follows it
  TEST_ASSERT_EQUAL(
      STUN_ATTRIBUTE_FINGERPRINT,
      stun_attribute_next(last_received.value.request.attributes).value.type);
  stun_agent_end(agent);
}

static stun_const_view_t const signing_key = {
    .size = sizeof(RFC5769_PASSWORD) - 1,
    .data = (uint8_t const *)RFC5769_PASSWORD,
};

static stun_const_view_t const other_key = {
    .size = 5,
    .data = (uint8_t const *)"other",
};

// a sent message whose last two attributes are MESSAGE-INTEGRITY and
// FINGERPRINT, its HMAC checking with signing_key but not other_key
static void expect_signed_send(stun_transaction_t *t) {
  auto const message = t->message;
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = message.size, .data = message.data},
      &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  stun_attribute_type_t second_last = (stun_attribute_type_t)-1;
  stun_attribute_type_t last = (stun_attribute_type_t)-1;
  stun_message_integrity_t integrity = {};
  bool have_integrity = false;
  for (auto next = stun_attribute_next(&attributes); next.has_value;
       next = stun_attribute_next(&attributes)) {
    second_last = last;
    last = next.value.type;
    if (last == STUN_ATTRIBUTE_MESSAGE_INTEGRITY) {
      integrity = next.value.message_integrity;
      have_integrity = true;
    }
  }

  TEST_ASSERT_TRUE(have_integrity);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, second_last);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, last);
  TEST_ASSERT_TRUE(stun_integrity_check(&integrity, signing_key));
  TEST_ASSERT_FALSE(stun_integrity_check(&integrity, other_key));
}

// a sent message with no MESSAGE-INTEGRITY
static void expect_unsigned_send(stun_transaction_t *t) {
  auto const message = t->message;
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = message.size, .data = message.data},
      &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  for (auto next = stun_attribute_next(&attributes); next.has_value;
       next = stun_attribute_next(&attributes)) {
    TEST_ASSERT_NOT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, next.value.type);
  }
}

static void test_agent_signed_request() {
  begin();
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const attr = software(value, sizeof(value));
  stun_transaction_t *const t = init_transaction();
  auto const result =
      stun_agent_request(agent, t, STUN_METHOD_BINDING, signing_key, 1, &attr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  expect_signed_send(t);

  // it works as a request all the same
  transaction_id_t id;
  memcpy(id.bytes, t->message.data + 8, sizeof(id.bytes));
  respond(id);
  expect_bound(t);
  stun_agent_end(agent);
}

static void test_agent_signed_indication() {
  begin();
  stun_transaction_t *const t = init_transaction();
  auto const result = stun_agent_indication(agent, t, STUN_METHOD_BINDING,
                                            signing_key, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  expect_signed_send(t);

  // sent once: no more sends and no deadline for it
  expect_idle(0);
  stun_agent_end(agent);
}

static void test_agent_signed_success_response() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const received = receive_request(id);

  stun_transaction_t *const t = init_transaction();
  auto const result =
      stun_agent_success_response(agent, t, &received, signing_key, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  expect_signed_send(t);

  expect_idle(10);
  stun_agent_end(agent);
}

static void test_agent_signed_error_response() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const received = receive_request(id);

  stun_transaction_t *const t = init_transaction();
  auto const result =
      stun_agent_error_response(agent, t, &received, signing_key, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  expect_signed_send(t);

  expect_idle(10);
  stun_agent_end(agent);
}

static void test_agent_unsigned_sends_carry_no_integrity() {
  begin();
  transaction_id_t const id = {.bytes = {TRANSACTION_ID}};
  auto const received = receive_request(id);

  auto const req = request();
  poll_event(0);
  expect_unsigned_send(req);

  stun_transaction_t *const ind = init_transaction();
  auto const r1 = stun_agent_indication(agent, ind, STUN_METHOD_BINDING,
                                        (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r1);
  poll_event(0);
  expect_unsigned_send(ind);

  stun_transaction_t *const success = init_transaction();
  auto const r2 = stun_agent_success_response(
      agent, success, &received, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);
  poll_event(0);
  expect_unsigned_send(success);

  stun_transaction_t *const error = init_transaction();
  auto const r3 = stun_agent_error_response(agent, error, &received,
                                            (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r3);
  poll_event(0);
  expect_unsigned_send(error);

  stun_agent_end(agent);
}

static void test_agent_signing_that_doesnt_fit() {
  begin();
  // fits a bare request but not one signed with MESSAGE-INTEGRITY
  uint8_t tight[40];
  stun_transaction_t *const t = next_transaction();
  stun_transaction_init(t, (stun_view_t){.size = sizeof(tight), .data = tight},
                        nullptr);

  auto const r1 = stun_agent_request(agent, t, STUN_METHOD_BINDING, signing_key,
                                     0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE, r1);

  // the failed call left nothing linked
  expect_idle(0);

  uint8_t roomy[64];
  stun_transaction_init(t, (stun_view_t){.size = sizeof(roomy), .data = roomy},
                        nullptr);
  auto const r2 = stun_agent_request(agent, t, STUN_METHOD_BINDING, signing_key,
                                     0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, r2);

  auto const send = poll_event(0);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, send.type);
  expect_signed_send(t);
  stun_agent_end(agent);
}

static void test_send_calls_reject_method_above_0xFFF() {
  begin();

  // request
  stun_transaction_t *const t1 = init_transaction();
  auto const r1 =
      stun_agent_request(agent, t1, 0x1000, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r1);

  // indication
  stun_transaction_t *const t2 = init_transaction();
  auto const r2 = stun_agent_indication(agent, t2, 0x1000,
                                        (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r2);

  // answer (a hand-made message)
  stun_message_t const fake_request = {
      .message_class = STUN_CLASS_REQUEST,
      .method = 0x1000,
      .transaction_id = {.bytes = {TRANSACTION_ID}},
  };
  stun_transaction_t *const t3 = init_transaction();
  auto const r3 = stun_agent_success_response(
      agent, t3, &fake_request, (stun_const_view_t){}, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID, r3);

  // nothing linked
  expect_idle(0);
  stun_agent_end(agent);
}

static void test_binding_success_without_address_is_a_response() {
  begin();
  stun_transaction_t *const t = request();
  auto const id = expect_send(0);

  // a Binding success without XOR-MAPPED-ADDRESS is a RESPONSE
  uint8_t const binding_no_addr[] = {0x01, 0x01};
  receive(binding_no_addr, id, 0, nullptr);
  TEST_ASSERT_TRUE(last_received.has_value);
  auto const event = last_received.value;
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, event.type);
  TEST_ASSERT_EQUAL_PTR(t, event.response.transaction);
  TEST_ASSERT_EQUAL(STUN_CLASS_SUCCESS, event.response.message.message_class);

  expect_idle(10);
  stun_agent_end(agent);
}

void agent_tests() {
  RUN_TEST(test_agent_nothing_requested);
  RUN_TEST(test_deadline_is_zero_right_after_request);
  RUN_TEST(test_agent_binding);
  RUN_TEST(test_agent_retransmits_until_it_gives_up);
  RUN_TEST(test_agent_answer_to_a_retransmission);
  RUN_TEST(test_agent_requests_in_flight_together);
  RUN_TEST(test_deadline_follows_the_earliest_transaction);
  RUN_TEST(test_deadline_moves_when_the_earliest_is_answered);
  RUN_TEST(test_deadline_moves_when_the_earliest_is_cancelled);
  RUN_TEST(test_new_message_goes_out_before_an_older_retransmission);
  RUN_TEST(test_agent_ignores_unknown_transactions);
  RUN_TEST(test_agent_first_address_counts);
  RUN_TEST(test_agent_skips_optional_attributes);
  RUN_TEST(test_agent_ignores_broken_responses);
  RUN_TEST(test_agent_response_with_unknown_comprehension_required);
  RUN_TEST(test_agent_first_answer_decides);
  RUN_TEST(test_agent_error_response);
  RUN_TEST(test_agent_ignores_broken_error_responses);
  RUN_TEST(test_agent_ignores_other_method_responses);
  RUN_TEST(test_request_with_own_transaction_id_keeps_our_request);
  RUN_TEST(test_agent_ignores_garbage);
  RUN_TEST(test_request_rejects_in_flight_transaction);
  RUN_TEST(test_agent_sends_attributes);
  RUN_TEST(test_agent_retransmits_attributes_unchanged);
  RUN_TEST(test_agent_rejects_attributes_it_cant_build);
  RUN_TEST(test_agent_rejects_requests_that_dont_fit);
  RUN_TEST(test_transaction_corrupted_header_fails);
  RUN_TEST(test_transaction_changed_length_field_still_sends_correct_size);
  RUN_TEST(test_transaction_rebind_after_completion);
  RUN_TEST(test_transaction_buffer_stays_valid);
  RUN_TEST(test_transaction_reused_without_reinit_fits_same_size);
  RUN_TEST(test_transaction_cancelled_gets_no_events);
  RUN_TEST(test_transaction_cancelled_after_completion);
  RUN_TEST(test_agent_indication);
  RUN_TEST(test_agent_ignores_invalid_indications);
  RUN_TEST(test_agent_receives_request);
  RUN_TEST(test_agent_ignores_invalid_requests);
  RUN_TEST(test_agent_request_with_unknown_types);
  RUN_TEST(test_agent_success_response_answers_request);
  RUN_TEST(test_agent_error_response_answers_request);
  RUN_TEST(test_agent_error_response_with_error_code);
  RUN_TEST(test_agent_error_response_with_unlisted_code);
  RUN_TEST(test_agent_error_response_rejects_codes_outside_range);
  RUN_TEST(test_agent_error_response_with_unknown_attributes);
  RUN_TEST(test_answer_rejects_indication_and_in_flight_transaction);
  RUN_TEST(test_answer_transaction_reusable);
  RUN_TEST(test_answer_from_copy_after_datagram_overwritten);
  RUN_TEST(test_two_answers_in_reverse_order);
  RUN_TEST(test_answer_no_space_then_retry);
  RUN_TEST(test_answer_unsupported_attribute_then_retry);
  RUN_TEST(test_response_to_queued_answer_ignored);
  RUN_TEST(test_agent_indications_answer_nothing);
  RUN_TEST(test_agent_indication_not_matched_by_response);
  RUN_TEST(test_agent_sends_indication);
  RUN_TEST(test_agent_sends_requests_and_indications_in_order);
  RUN_TEST(test_agent_indication_transaction_reusable);
  RUN_TEST(test_agent_indication_rejects);
  RUN_TEST(test_agent_indication_cancelled_before_send);
  RUN_TEST(test_agent_rng_fails);
  RUN_TEST(test_agent_end_in_flight);
  RUN_TEST(test_message_view_after_request);
  RUN_TEST(test_message_view_after_request_with_software);
  RUN_TEST(test_message_view_after_indication);
  RUN_TEST(test_message_view_unchanged_on_no_space);
  RUN_TEST(test_message_view_unchanged_on_invalid);
  RUN_TEST(test_transaction_reuse_without_reinit_larger_fails);
  RUN_TEST(test_transaction_reinit_restores_full_buffer);
  RUN_TEST(test_receive_two_responses_without_polling);
  RUN_TEST(test_receive_between_polls_that_return_sends);
  RUN_TEST(test_response_attributes_valid_after_poll);
  RUN_TEST(test_agent_receives_request_of_other_method);
  RUN_TEST(test_agent_passes_on_signed_request);
  RUN_TEST(test_agent_signed_request);
  RUN_TEST(test_agent_signed_indication);
  RUN_TEST(test_agent_signed_success_response);
  RUN_TEST(test_agent_signed_error_response);
  RUN_TEST(test_agent_unsigned_sends_carry_no_integrity);
  RUN_TEST(test_agent_signing_that_doesnt_fit);
  RUN_TEST(test_send_calls_reject_method_above_0xFFF);
  RUN_TEST(test_binding_success_without_address_is_a_response);
}
