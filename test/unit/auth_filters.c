// The auth filters, called around agents that exchange datagrams in
// memory: the application drives the agents, the filters sign and check

#include <unity.h>

#include <byo/stun/auth.h>

#include <string.h>

#include "integrity.h"
#include "message.h"
#include "runner.h"

static stun_agent_t *client;
static stun_agent_t *server;

// transaction and buffer pairs, each kept for the whole test: the agent
// refers to a buffer until its request's last event
static stun_transaction_t request;
static uint8_t request_bytes[256];
static stun_transaction_t answer;
static uint8_t answer_bytes[256];
static stun_transaction_t other_request;
static uint8_t other_request_bytes[256];
static stun_transaction_t other_answer;
static uint8_t other_answer_bytes[256];

// the datagrams "on the wire": events borrow from them until the next
// receive, as stun_agent_receive's do
typedef struct wire {
  uint8_t bytes[512];
  size_t size;
} wire_t;

static wire_t request_wire;
static wire_t other_request_wire;
static wire_t answer_wire;

// the last request the server received, to answer it outside the filters
static stun_message_t last_request;

static stun_const_view_t const USER = {.size = 4,
                                       .data = (uint8_t const *)"user"};
static stun_const_view_t const PASSWORD = {.size = 6,
                                           .data = (uint8_t const *)"secret"};
static stun_const_view_t const SECOND = {.size = 6,
                                         .data = (uint8_t const *)"second"};
static stun_const_view_t const OTHER = {.size = 5,
                                        .data = (uint8_t const *)"other"};
static stun_const_view_t const NOBODY = {.size = 6,
                                         .data = (uint8_t const *)"nobody"};
static stun_const_view_t const EMPTY = {.size = 0, .data = nullptr};

// two credentials for the client role, and the server's key for both
static stun_auth_client_t user_client;
static stun_auth_client_t second_client;
static stun_auth_server_t server_role;

// a counter, so every transaction ID differs
static uint8_t next_random;
static bool fill(void * /*ctx*/, size_t size, uint8_t data[]) {
  for (size_t i = 0; i < size; ++i) {
    data[i] = next_random++;
  }
  return true;
}

// the key for a request's username: the password for "user", "other" for
// "second", empty, which means none, for anything else
static stun_const_view_t server_key(void * /*ctx*/, stun_const_view_t name) {
  if (name.size == USER.size && memcmp(name.data, USER.data, name.size) == 0) {
    return PASSWORD;
  }

  if (name.size == SECOND.size &&
      memcmp(name.data, SECOND.data, name.size) == 0) {
    return OTHER;
  }

  return (stun_const_view_t){};
}

static void begin() {
  next_random = 0;
  user_client = (stun_auth_client_t){.username = USER, .password = PASSWORD};
  second_client = (stun_auth_client_t){.username = SECOND, .password = OTHER};
  server_role = (stun_auth_server_t){.ctx = nullptr, .key = server_key};

  client = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  server = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  TEST_ASSERT_NOT_NULL(client);
  TEST_ASSERT_NOT_NULL(server);
}

static void end() {
  stun_agent_end(client);
  stun_agent_end(server);
}

static stun_attribute_t next_attribute(stun_attribute_iterator_t *walk) {
  auto const next = stun_attribute_next(walk);
  TEST_ASSERT_TRUE_MESSAGE(next.has_value, "no attribute");
  return next.value;
}

static stun_attribute_t const SOFTWARE = {
    .type = STUN_ATTRIBUTE_SOFTWARE,
    .software = {.size = 3, .data = (uint8_t const *)"abc"},
};

// the first SEND of `sending`, off `agent` and onto the wire
static void
poll_send(stun_agent_t *agent, stun_transaction_t *sending, wire_t *wire) {
  auto const event = stun_agent_poll(agent, 0);
  TEST_ASSERT_TRUE(event.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.value.type);
  TEST_ASSERT_EQUAL_PTR(sending, event.value.send.transaction);
  memcpy(wire->bytes, sending->message.data, sending->message.size);
  wire->size = sending->message.size;
}

// hands `wire` to `agent`, expecting an event of the given type
static stun_event_t
receive(stun_agent_t *agent, wire_t const *wire, int expected) {
  auto const event = stun_agent_receive(
      agent, (stun_const_view_t){.size = wire->size, .data = wire->bytes});
  TEST_ASSERT_TRUE(event.has_value);
  TEST_ASSERT_EQUAL(expected, event.value.type);
  return event.value;
}

// a Binding request through `who`, with one SOFTWARE attribute of the
// caller's, up to its first SEND onto `wire`
static void send_request(stun_auth_client_t const *who,
                         stun_agent_t *agent,
                         stun_transaction_t *t,
                         uint8_t bytes[],
                         size_t size,
                         wire_t *wire) {
  stun_transaction_init(t, (stun_view_t){.size = size, .data = bytes}, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_client_request(who, agent, t, STUN_METHOD_BINDING,
                                             1, &SOFTWARE));
  poll_send(agent, t, wire);
}

// the server receives `wire` and checks the request it carries
static stun_auth_check_t server_check(wire_t const *wire) {
  auto const event = receive(server, wire, STUN_EVENT_REQUEST);
  last_request = event.request.message;
  return stun_auth_server_check(&server_role, &event.request.message,
                                event.request.attributes);
}

// the server answers through the filters, onto `wire`: signed with the
// key that checked the request
static void answer_success(stun_auth_request_t const *checked, wire_t *wire) {
  stun_transaction_init(
      &answer,
      (stun_view_t){.size = sizeof(answer_bytes), .data = answer_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_server_success_response(server, &answer, checked,
                                                      1, &SOFTWARE));
  poll_send(server, &answer, wire);
}

static void answer_reject(stun_auth_reject_t const *rejected, wire_t *wire) {
  stun_transaction_init(
      &answer,
      (stun_view_t){.size = sizeof(answer_bytes), .data = answer_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_server_reject(server, &answer, rejected));
  poll_send(server, &answer, wire);
}

// an answer to the last received request, signed with `key` through the
// plain agent: what a server holding that key, or an attacker guessing
// one, would hand back
static void answer_forged(stun_const_view_t key, wire_t *wire) {
  stun_transaction_init(
      &answer,
      (stun_view_t){.size = sizeof(answer_bytes), .data = answer_bytes},
      nullptr);
  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 487,
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_agent_error_response(server, &answer, &last_request,
                                              key, 1, &error));
  poll_send(server, &answer, wire);
}

// the last answer on `wire`, with a MESSAGE-INTEGRITY keyed with `key`
// appended: the agent's answer ends in its FINGERPRINT, after which
// nothing parses, so that goes first; an HMAC keyed with nothing, as no
// one but a holder of a real key could compute one
static void answer_signed_empty_key(wire_t *wire) {
  // drop the FINGERPRINT: 8 bytes, 8 of length
  size_t const length = ((size_t)wire->bytes[2] << 8 | wire->bytes[3]) - 8;
  size_t const size = wire->size - 8;

  uint8_t hmac[STUN_HMAC_SHA1_SIZE];
  stun_integrity_hmac((stun_const_view_t){.size = size, .data = wire->bytes},
                      (stun_const_view_t){}, hmac);

  // the length counts the MESSAGE-INTEGRITY, as it did during the HMAC
  wire->bytes[2] = (uint8_t)((length + 24) >> 8);
  wire->bytes[3] = (uint8_t)(length + 24);

  uint8_t *attribute = wire->bytes + size;
  attribute[0] = 0x00;
  attribute[1] = 0x08; // MESSAGE-INTEGRITY on the wire
  attribute[2] = 0x00;
  attribute[3] = (uint8_t)STUN_HMAC_SHA1_SIZE;
  memcpy(attribute + 4, hmac, STUN_HMAC_SHA1_SIZE);
  wire->size = size + 24;
}

// the client receives `wire` as the answer `expect` was waiting for
static stun_event_t client_receive(wire_t const *wire,
                                   stun_transaction_t *expect) {
  auto const event = receive(client, wire, STUN_EVENT_RESPONSE);
  TEST_ASSERT_EQUAL_PTR(expect, event.response.transaction);
  return event;
}

static stun_auth_verdict_t verify(stun_auth_client_t const *who,
                                  stun_event_t const *response) {
  return stun_auth_client_response(who, &response->response.message,
                                   response->response.attributes);
}

static void test_signed_request_verified() {
  begin();

  send_request(&user_client, client, &request, request_bytes,
               sizeof(request_bytes), &request_wire);

  auto const check = server_check(&request_wire);
  TEST_ASSERT_TRUE(check.accepted);
  TEST_ASSERT_TRUE(stun_message_has(&check.request.message,
                                    STUN_ATTRIBUTE_MESSAGE_INTEGRITY));
  TEST_ASSERT_EQUAL_MEMORY(PASSWORD.data, check.request.key.data,
                           PASSWORD.size);

  // the checks walked a copy, so the application's walk starts at the
  // USERNAME the client filter added, then finds its own attribute
  stun_attribute_iterator_t walk = *check.request.attributes;
  auto const username = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_USERNAME, username.type);
  TEST_ASSERT_EQUAL_MEMORY("user", username.username.data, USER.size);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next_attribute(&walk).type);

  answer_success(&check.request, &answer_wire);

  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_TRUE(stun_message_has(&response.response.message,
                                    STUN_ATTRIBUTE_MESSAGE_INTEGRITY));
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verify(&user_client, &response));

  // and that check left the response's attributes at the first one too
  walk = *response.response.attributes;
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next_attribute(&walk).type);

  end();
}

static void test_unsigned_answer_is_integrity() {
  begin();

  send_request(&user_client, client, &request, request_bytes,
               sizeof(request_bytes), &request_wire);
  TEST_ASSERT_TRUE(server_check(&request_wire).accepted);

  // an unsigned answer: what a server without the key hands back
  answer_forged(EMPTY, &answer_wire);

  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_FALSE(stun_message_has(&response.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));
  TEST_ASSERT_EQUAL(STUN_AUTH_INTEGRITY, verify(&user_client, &response));

  end();
}

static void test_wrong_key_answer_is_integrity() {
  begin();

  send_request(&user_client, client, &request, request_bytes,
               sizeof(request_bytes), &request_wire);
  TEST_ASSERT_TRUE(server_check(&request_wire).accepted);

  // signed, but with a key the request didn't check with, so its
  // MESSAGE-INTEGRITY won't check with the password either
  answer_forged(OTHER, &answer_wire);

  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_TRUE(stun_message_has(&response.response.message,
                                    STUN_ATTRIBUTE_MESSAGE_INTEGRITY));
  TEST_ASSERT_EQUAL(STUN_AUTH_INTEGRITY, verify(&user_client, &response));

  end();
}

static void test_resume_after_integrity_failure() {
  begin();

  send_request(&user_client, client, &request, request_bytes,
               sizeof(request_bytes), &request_wire);
  auto const check = server_check(&request_wire);
  TEST_ASSERT_TRUE(check.accepted);

  answer_forged(EMPTY, &answer_wire);
  auto const forged = client_receive(&answer_wire, &request);
  TEST_ASSERT_EQUAL(STUN_AUTH_INTEGRITY, verify(&user_client, &forged));

  // resumed, the request picks up where it was: its next SEND comes at
  // the time it was due anyway, with the same bytes
  stun_agent_resume(client, &request);
  bool resent = false;
  for (stun_time_ms_t time = 100; time <= 1000 && !resent; time += 100) {
    auto const event = stun_agent_poll(client, time);
    if (event.has_value) {
      TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.value.type);
      TEST_ASSERT_EQUAL_PTR(&request, event.value.send.transaction);
      resent = true;
    }
  }
  TEST_ASSERT_TRUE(resent);
  TEST_ASSERT_EQUAL(request_wire.size, request.message.size);
  TEST_ASSERT_EQUAL_MEMORY(request_wire.bytes, request.message.data,
                           request_wire.size);

  // and a good answer is VERIFIED again
  answer_success(&check.request, &answer_wire);
  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verify(&user_client, &response));

  end();
}

static void test_resumed_request_times_out() {
  begin();

  send_request(&user_client, client, &request, request_bytes,
               sizeof(request_bytes), &request_wire);
  server_check(&request_wire);

  answer_forged(EMPTY, &answer_wire);
  auto const forged = client_receive(&answer_wire, &request);
  TEST_ASSERT_EQUAL(STUN_AUTH_INTEGRITY, verify(&user_client, &forged));

  // resumed but answered with nothing: the rest of the schedule runs
  // out, and RFC 8489 leaves it to an application that resumed to
  // remember the integrity trouble and report it
  stun_agent_resume(client, &request);
  stun_time_ms_t const sends[] = {500, 1500, 3500, 7500, 15500, 31500};
  for (size_t i = 0; i < sizeof(sends) / sizeof(sends[0]); ++i) {
    auto const event = stun_agent_poll(client, sends[i]);
    TEST_ASSERT_TRUE(event.has_value);
    TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.value.type);
  }

  auto const event = stun_agent_poll(client, 39500);
  TEST_ASSERT_TRUE(event.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_FAILURE, event.value.type);
  TEST_ASSERT_EQUAL(STUN_FAILURE_TIMEOUT, event.value.failure.reason);
  TEST_ASSERT_EQUAL_PTR(&request, event.value.failure.transaction);

  // and nothing after it
  TEST_ASSERT_FALSE(stun_agent_poll(client, 39600).has_value);

  end();
}

static void test_empty_client_password_not_verified() {
  begin();

  send_request(&user_client, client, &request, request_bytes,
               sizeof(request_bytes), &request_wire);
  TEST_ASSERT_TRUE(server_check(&request_wire).accepted);

  // an attacker assuming a client's password empty answers with a
  // MESSAGE-INTEGRITY keyed with nothing: the best such a client could
  // ever get, and one anyone could compute
  answer_forged(EMPTY, &answer_wire);
  answer_signed_empty_key(&answer_wire);

  auto const response = client_receive(&answer_wire, &request);

  // the forged attribute parses and checks with the empty key: it is
  // the filter that turns it down, not a broken HMAC
  stun_attribute_iterator_t walk = *response.response.attributes;
  stun_message_integrity_t forged = {};
  bool found = false;
  for (auto next = stun_attribute_next(&walk); next.has_value;
       next = stun_attribute_next(&walk)) {
    if (next.value.type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY) {
      forged = next.value.message_integrity;
      found = true;
    }
  }
  TEST_ASSERT_TRUE(found);
  TEST_ASSERT_TRUE(stun_integrity_check(&forged, EMPTY));

  // an empty password checks nothing, so the filter fails the answer
  // closed, the way the empty password is refused on the request
  stun_auth_client_t const empty = {.username = USER, .password = EMPTY};
  TEST_ASSERT_EQUAL(STUN_AUTH_INTEGRITY, verify(&empty, &response));

  end();
}

static void test_request_without_username_or_integrity_400() {
  begin();

  // unsigned and without a USERNAME, as an application without the
  // client filter sends: its request answers no client check
  stun_transaction_init(
      &request,
      (stun_view_t){.size = sizeof(request_bytes), .data = request_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_agent_request(client, &request, STUN_METHOD_BINDING,
                                       EMPTY, 1, &SOFTWARE));
  poll_send(client, &request, &request_wire);

  auto const check = server_check(&request_wire);
  TEST_ASSERT_FALSE(check.accepted);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_BAD_REQUEST, check.reject.error);

  answer_reject(&check.reject, &answer_wire);

  // the reject's answer is unsigned and carries the 400
  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_FALSE(stun_message_has(&response.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));
  stun_attribute_iterator_t walk = *response.response.attributes;
  auto const error = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, error.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_BAD_REQUEST, error.error_code);

  end();
}

static void test_request_without_integrity_400() {
  begin();

  // a USERNAME, but no MESSAGE-INTEGRITY to check
  stun_attribute_t const attributes[] = {
      {.type = STUN_ATTRIBUTE_USERNAME, .username = USER},
      SOFTWARE,
  };
  stun_transaction_init(
      &request,
      (stun_view_t){.size = sizeof(request_bytes), .data = request_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_agent_request(client, &request, STUN_METHOD_BINDING,
                                       EMPTY, 2, attributes));
  poll_send(client, &request, &request_wire);

  auto const check = server_check(&request_wire);
  TEST_ASSERT_FALSE(check.accepted);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_BAD_REQUEST, check.reject.error);

  end();
}

static void test_unknown_username_401() {
  begin();

  stun_auth_client_t const nobody = {.username = NOBODY, .password = PASSWORD};
  send_request(&nobody, client, &request, request_bytes, sizeof(request_bytes),
               &request_wire);

  auto const check = server_check(&request_wire);
  TEST_ASSERT_FALSE(check.accepted);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_UNAUTHENTICATED, check.reject.error);

  answer_reject(&check.reject, &answer_wire);

  // the client sent signed, so the unsigned 401 fails its request
  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_EQUAL(STUN_AUTH_INTEGRITY, verify(&nobody, &response));

  end();
}

static void test_wrong_password_401() {
  begin();

  // the right USERNAME signed with a password the server doesn't have
  // for it
  stun_auth_client_t const wrong = {.username = USER, .password = OTHER};
  send_request(&wrong, client, &request, request_bytes, sizeof(request_bytes),
               &request_wire);

  auto const check = server_check(&request_wire);
  TEST_ASSERT_FALSE(check.accepted);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_UNAUTHENTICATED, check.reject.error);

  end();
}

static void test_first_username_counts() {
  begin();

  // the added USERNAME is "user" and this caller attribute adds
  // "second" after it, with a key of its own at the server
  stun_attribute_t const second = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = SECOND,
  };

  // signed with "user"'s password: only the first USERNAME is looked up
  // and checked, so the request passes however the second one is keyed
  stun_transaction_init(
      &request,
      (stun_view_t){.size = sizeof(request_bytes), .data = request_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_client_request(&user_client, client, &request,
                                             STUN_METHOD_BINDING, 1, &second));
  poll_send(client, &request, &request_wire);

  auto const accepted = server_check(&request_wire);
  TEST_ASSERT_TRUE(accepted.accepted);

  answer_success(&accepted.request, &answer_wire);
  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verify(&user_client, &response));

  // signed with "second"'s password under "user"'s name: had the last
  // USERNAME counted, the check would pass, but only the first does
  stun_auth_client_t const misleading = {.username = USER, .password = OTHER};
  stun_transaction_init(
      &request,
      (stun_view_t){.size = sizeof(request_bytes), .data = request_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_client_request(&misleading, client, &request,
                                             STUN_METHOD_BINDING, 1, &second));
  poll_send(client, &request, &request_wire);

  auto const rejected = server_check(&request_wire);
  TEST_ASSERT_FALSE(rejected.accepted);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_UNAUTHENTICATED,
                           rejected.reject.error);

  answer_reject(&rejected.reject, &answer_wire);

  // a signed request's unsigned 401 fails it, as ever
  auto const failed = client_receive(&answer_wire, &request);
  TEST_ASSERT_EQUAL(STUN_AUTH_INTEGRITY, verify(&misleading, &failed));

  end();
}

static void test_two_clients_one_agent() {
  begin();

  // "user"'s request, then "second"'s, through the one client agent,
  // neither answered yet
  send_request(&user_client, client, &request, request_bytes,
               sizeof(request_bytes), &request_wire);
  auto const first = server_check(&request_wire);
  TEST_ASSERT_TRUE(first.accepted);
  TEST_ASSERT_EQUAL_MEMORY(PASSWORD.data, first.request.key.data,
                           PASSWORD.size);

  send_request(&second_client, client, &other_request, other_request_bytes,
               sizeof(other_request_bytes), &other_request_wire);

  // a further receive, which the older request outlives
  auto const second = server_check(&other_request_wire);
  TEST_ASSERT_TRUE(second.accepted);
  TEST_ASSERT_EQUAL_MEMORY(OTHER.data, second.request.key.data, OTHER.size);

  // "user"'s answer verifies with "user"'s client and not with
  // "second"'s: the HMAC checks with the one password, never the other
  answer_success(&first.request, &answer_wire);
  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verify(&user_client, &response));
  TEST_ASSERT_EQUAL(STUN_AUTH_INTEGRITY, verify(&second_client, &response));

  answer_success(&second.request, &answer_wire);
  auto const other = client_receive(&answer_wire, &other_request);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verify(&second_client, &other));
  TEST_ASSERT_EQUAL(STUN_AUTH_INTEGRITY, verify(&user_client, &other));

  end();
}

static void test_server_and_client_on_one_agent() {
  begin();

  // one agent, the server's, answers a request and sends one of its own
  // with the same filters, both roles at once

  // a signed request for the server, in flight on the client agent
  send_request(&user_client, client, &request, request_bytes,
               sizeof(request_bytes), &request_wire);
  auto const incoming = server_check(&request_wire);
  TEST_ASSERT_TRUE(incoming.accepted);

  // the server sends its own signed request before answering, so its
  // answer and the response to its request share the agent's schedule
  send_request(&user_client, server, &other_request, other_request_bytes,
               sizeof(other_request_bytes), &other_request_wire);

  // the other side checks it with a server filter of its own and
  // answers, signed with the key that checked it
  auto const theirs = receive(client, &other_request_wire, STUN_EVENT_REQUEST);
  auto const checked = stun_auth_server_check(
      &server_role, &theirs.request.message, theirs.request.attributes);
  TEST_ASSERT_TRUE(checked.accepted);

  stun_transaction_init(&other_answer,
                        (stun_view_t){.size = sizeof(other_answer_bytes),
                                      .data = other_answer_bytes},
                        nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_server_success_response(
                        client, &other_answer, &checked.request, 0, nullptr));
  poll_send(client, &other_answer, &answer_wire);

  // the server's client side checks that answer while its own answer to
  // the first request is still to go
  auto const answered = receive(server, &answer_wire, STUN_EVENT_RESPONSE);
  TEST_ASSERT_EQUAL_PTR(&other_request, answered.response.transaction);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_client_response(&user_client,
                                              &answered.response.message,
                                              answered.response.attributes));

  // and the answer to the first request still goes out and verifies
  answer_success(&incoming.request, &answer_wire);
  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verify(&user_client, &response));

  end();
}

static void test_error_response_signed_with_key() {
  begin();

  send_request(&user_client, client, &request, request_bytes,
               sizeof(request_bytes), &request_wire);
  auto const check = server_check(&request_wire);
  TEST_ASSERT_TRUE(check.accepted);

  // an error to an accepted request, e.g. ICE's 487, signs like a success
  stun_transaction_init(
      &answer,
      (stun_view_t){.size = sizeof(answer_bytes), .data = answer_bytes},
      nullptr);
  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 487,
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_server_error_response(server, &answer,
                                                    &check.request, 1, &error));
  poll_send(server, &answer, &answer_wire);

  auto const response = client_receive(&answer_wire, &request);
  TEST_ASSERT_EQUAL(STUN_CLASS_ERROR, response.response.message.message_class);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verify(&user_client, &response));

  end();
}

static void test_attributes_after_the_username() {
  begin();

  // two caller attributes stay in their order, after the USERNAME the
  // filter added
  stun_attribute_t const attributes[] = {
      SOFTWARE,
      {.type = STUN_ATTRIBUTE_SOFTWARE,
       .software = {.size = 3, .data = (uint8_t const *)"def"}},
  };
  stun_transaction_init(
      &request,
      (stun_view_t){.size = sizeof(request_bytes), .data = request_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_client_request(
                                        &user_client, client, &request,
                                        STUN_METHOD_BINDING, 2, attributes));
  poll_send(client, &request, &request_wire);

  auto const check = server_check(&request_wire);
  TEST_ASSERT_TRUE(check.accepted);

  stun_attribute_iterator_t walk = *check.request.attributes;
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_USERNAME, next_attribute(&walk).type);
  stun_attribute_t first = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, first.type);
  TEST_ASSERT_EQUAL_MEMORY("abc", first.software.data, 3);
  stun_attribute_t last = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, last.type);
  TEST_ASSERT_EQUAL_MEMORY("def", last.software.data, 3);

  end();
}

static void test_client_empty_password_refused() {
  begin();

  stun_auth_client_t const empty = {.username = USER, .password = EMPTY};
  stun_transaction_init(
      &request,
      (stun_view_t){.size = sizeof(request_bytes), .data = request_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_client_request(&empty, client, &request,
                                             STUN_METHOD_BINDING, 0, nullptr));

  // nothing was put in flight
  TEST_ASSERT_FALSE(stun_agent_poll(client, 0).has_value);

  end();
}

static void test_signed_request_that_doesnt_fit() {
  begin();

  // a 28-byte buffer holds a bare request but not the USERNAME,
  // MESSAGE-INTEGRITY and FINGERPRINT a signed one adds
  uint8_t tight[28];
  stun_transaction_init(
      &request, (stun_view_t){.size = sizeof(tight), .data = tight}, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_auth_client_request(&user_client, client, &request,
                                             STUN_METHOD_BINDING, 0, nullptr));

  // the failed request left nothing in flight
  TEST_ASSERT_FALSE(stun_agent_poll(client, 0).has_value);

  // an attribute the agent can't build fails it the same way
  stun_attribute_t const fingerprint = {
      .type = STUN_ATTRIBUTE_FINGERPRINT,
      .fingerprint = 0,
  };
  stun_transaction_init(
      &request,
      (stun_view_t){.size = sizeof(request_bytes), .data = request_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_client_request(&user_client, client, &request,
                                             STUN_METHOD_BINDING, 1,
                                             &fingerprint));
  TEST_ASSERT_FALSE(stun_agent_poll(client, 0).has_value);

  end();
}

void auth_filter_tests() {
  RUN_TEST(test_signed_request_verified);
  RUN_TEST(test_unsigned_answer_is_integrity);
  RUN_TEST(test_wrong_key_answer_is_integrity);
  RUN_TEST(test_resume_after_integrity_failure);
  RUN_TEST(test_resumed_request_times_out);
  RUN_TEST(test_empty_client_password_not_verified);
  RUN_TEST(test_request_without_username_or_integrity_400);
  RUN_TEST(test_request_without_integrity_400);
  RUN_TEST(test_unknown_username_401);
  RUN_TEST(test_wrong_password_401);
  RUN_TEST(test_first_username_counts);
  RUN_TEST(test_two_clients_one_agent);
  RUN_TEST(test_server_and_client_on_one_agent);
  RUN_TEST(test_error_response_signed_with_key);
  RUN_TEST(test_attributes_after_the_username);
  RUN_TEST(test_client_empty_password_refused);
  RUN_TEST(test_signed_request_that_doesnt_fit);
}
