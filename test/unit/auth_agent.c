// Two auth agents over two agents exchanging datagrams in memory

#include <unity.h>

#include <byo/stun/auth.h>

#include <string.h>

#include "message.h"
#include "runner.h"

static stun_agent_t *client;
static stun_agent_t *server;
static stun_auth_agent_t client_auth;
static stun_auth_agent_t server_auth;

static stun_transaction_t client_transaction;
static uint8_t client_bytes[256];
static stun_transaction_t answer_transaction;
static uint8_t answer_bytes[256];

// a second request's transaction and buffers, for two at once
static stun_transaction_t second_transaction;
static uint8_t second_bytes[256];

// the datagrams "on the wire": events borrow from them until the next
// receive, as stun_agent_receive's do
static uint8_t request_wire[512];
static size_t request_size;
static uint8_t second_wire[512];
static size_t second_size;
static uint8_t answer_wire[512];
static size_t answer_size;

// the last received request, to answer it behind the auth agent's back
static stun_message_t forged_request;

static stun_const_view_t const USER = {.size = 4,
                                       .data = (uint8_t const *)"user"};
static stun_const_view_t const PASSWORD = {.size = 6,
                                           .data = (uint8_t const *)"secret"};
static stun_const_view_t const OTHER = {.size = 5,
                                        .data = (uint8_t const *)"other"};
static stun_const_view_t const SECOND = {.size = 6,
                                         .data = (uint8_t const *)"second"};
static stun_const_view_t const NOBODY = {.size = 6,
                                         .data = (uint8_t const *)"nobody"};
static stun_const_view_t const EMPTY = {.size = 0, .data = nullptr};

// the credentials transactions are sent with, and the key the client's
// lookup answers for them
static stun_auth_credentials_t credentials;
static stun_const_view_t response_key;

// marks transactions sent with credentials: the application's own map back
// to what it sent, which the auth agent never touches
static char signed_marker;
// the one sent as "second", keyed with OTHER on both sides
static char second_marker;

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

// the key a transaction was signed with, per the application's map
static stun_const_view_t client_key(void * /*ctx*/,
                                    stun_transaction_t const *transaction) {
  if (transaction->ctx == &signed_marker) {
    return response_key;
  }

  if (transaction->ctx == &second_marker) {
    return OTHER;
  }

  return (stun_const_view_t){};
}

static void begin(bool client_role, bool server_role) {
  next_random = 0;
  credentials =
      (stun_auth_credentials_t){.username = USER, .password = PASSWORD};
  response_key = PASSWORD;

  client = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  server = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  TEST_ASSERT_NOT_NULL(client);
  TEST_ASSERT_NOT_NULL(server);

  stun_auth_lookup_t client_lookup = {};
  client_lookup.client = client_role ? client_key : nullptr;
  stun_auth_lookup_t server_lookup = {};
  server_lookup.server = server_role ? server_key : nullptr;

  client_auth = (stun_auth_agent_t){.agent = client, .lookup = client_lookup};
  server_auth = (stun_auth_agent_t){.agent = server, .lookup = server_lookup};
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

static void poll_send(stun_auth_agent_t *auth, stun_transaction_t *sending) {
  auto const event = stun_auth_agent_poll(auth, 0);
  TEST_ASSERT_TRUE(event.has_value);
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_SEND, event.value.type);
  TEST_ASSERT_EQUAL_PTR(sending, event.value.send.transaction);
}

// A Binding request carrying a SOFTWARE attribute, signed with `with` when
// there are credentials, up to its first SEND on the wire for the server
static void send_request(stun_auth_credentials_t const *with) {
  stun_transaction_init(
      &client_transaction,
      (stun_view_t){.size = sizeof(client_bytes), .data = client_bytes},
      with ? &signed_marker : nullptr);

  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {.size = 3, .data = (uint8_t const *)"abc"},
  };

  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_agent_request(
                                        &client_auth, &client_transaction, with,
                                        STUN_METHOD_BINDING, 1, &software));

  poll_send(&client_auth, &client_transaction);

  memcpy(request_wire, client_transaction.message.data,
         client_transaction.message.size);
  request_size = client_transaction.message.size;
}

static stun_optional_auth_event_t server_receive_from(size_t size,
                                                      uint8_t const wire[]) {
  auto const event = stun_auth_agent_receive(
      &server_auth, (stun_const_view_t){.size = size, .data = wire});
  TEST_ASSERT_TRUE(event.has_value);
  if (event.value.type == STUN_AUTH_EVENT_REQUEST) {
    forged_request = event.value.request.message;
  }
  return event;
}

static stun_optional_auth_event_t server_receive() {
  return server_receive_from(request_size, request_wire);
}

// A signed request sent straight through the wrapped agent, with no
// lookup.client anywhere: signed through stun.h, as an application could
static void send_signed_without_lookup() {
  stun_transaction_init(
      &client_transaction,
      (stun_view_t){.size = sizeof(client_bytes), .data = client_bytes},
      nullptr);

  stun_attribute_t const attributes[] = {
      {.type = STUN_ATTRIBUTE_USERNAME, .username = USER},
      {.type = STUN_ATTRIBUTE_SOFTWARE,
       .software = {.size = 3, .data = (uint8_t const *)"abc"}},
  };

  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_agent_request(client, &client_transaction,
                                       STUN_METHOD_BINDING, PASSWORD,
                                       sizeof(attributes) / sizeof(*attributes),
                                       attributes));

  auto const event = stun_agent_poll(client, 0);
  TEST_ASSERT_TRUE(event.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.value.type);

  memcpy(request_wire, client_transaction.message.data,
         client_transaction.message.size);
  request_size = client_transaction.message.size;
}

// The server's answer, through its SEND and onto the wire for the client
static void init_answer_transaction() {
  stun_transaction_init(
      &answer_transaction,
      (stun_view_t){.size = sizeof(answer_bytes), .data = answer_bytes},
      nullptr);
}

static void send_answer(stun_result_t result) {
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, result);
  poll_send(&server_auth, &answer_transaction);

  memcpy(answer_wire, answer_transaction.message.data,
         answer_transaction.message.size);
  answer_size = answer_transaction.message.size;
}

static void answer_success(stun_auth_request_t const *request) {
  init_answer_transaction();

  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {.size = 3, .data = (uint8_t const *)"abc"},
  };

  send_answer(stun_auth_agent_success_response(
      &server_auth, &answer_transaction, request, 1, &software));
}

static void answer_error(uint16_t code, stun_auth_request_t const *request) {
  init_answer_transaction();

  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = code,
  };

  send_answer(stun_auth_agent_error_response(&server_auth, &answer_transaction,
                                             request, 1, &error));
}

static void answer_reject(stun_auth_reject_t const *reject) {
  init_answer_transaction();
  send_answer(
      stun_auth_agent_reject(&server_auth, &answer_transaction, reject));
}

// An answer to the last received request, unsigned: what a server without
// the key, or an attacker, would hand back
static void answer_forged() {
  stun_transaction_init(
      &answer_transaction,
      (stun_view_t){.size = sizeof(answer_bytes), .data = answer_bytes},
      nullptr);

  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 487,
  };

  // the wrapped agent answers directly, so nothing signs it
  send_answer(stun_agent_error_response(server, &answer_transaction,
                                        &forged_request, (stun_const_view_t){},
                                        1, &error));
}

static stun_optional_auth_event_t client_receive() {
  auto const event = stun_auth_agent_receive(
      &client_auth,
      (stun_const_view_t){.size = answer_size, .data = answer_wire});
  TEST_ASSERT_TRUE(event.has_value);
  return event;
}

// the datagram was an answer that couldn't be trusted: the request ends
// on the spot, saying why
static void client_receive_integrity_failure() {
  auto const event = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_FAILURE, event.value.type);
  TEST_ASSERT_EQUAL(STUN_AUTH_FAILURE_INTEGRITY, event.value.failure.reason);
  TEST_ASSERT_EQUAL_PTR(&client_transaction, event.value.failure.transaction);
}

// an answer that failed put the request back for its next retransmission
static void expect_resend() {
  bool resent = false;
  for (stun_time_ms_t time = 100; time <= 1000 && !resent; time += 100) {
    auto const event = stun_auth_agent_poll(&client_auth, time);
    if (event.has_value) {
      TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_SEND, event.value.type);
      TEST_ASSERT_EQUAL_PTR(&client_transaction, event.value.send.transaction);
      resent = true;
    }
  }
  TEST_ASSERT_TRUE(resent);
}

// a failed request that isn't resumed is over: through the rest of the
// schedule come no retransmission and no second failure
static void expect_request_over() {
  for (stun_time_ms_t time = 100; time <= 40000; time += 500) {
    auto const event = stun_auth_agent_poll(&client_auth, time);
    TEST_ASSERT_FALSE_MESSAGE(event.has_value,
                              "an unresumed request is still alive");
  }
}

static void test_request_and_answer(void) {
  begin(true, true);

  send_request(&credentials);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, event.value.type);
  TEST_ASSERT_EQUAL(STUN_CLASS_REQUEST,
                    event.value.request.message.message_class);
  TEST_ASSERT_EQUAL(STUN_METHOD_BINDING, event.value.request.message.method);

  // the checks walked a copy, so the application's walk starts at the
  // USERNAME the auth agent added, then finds its own attribute
  stun_attribute_iterator_t walk = *event.value.request.attributes;
  auto const username = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_USERNAME, username.type);
  TEST_ASSERT_EQUAL_MEMORY("user", username.username.data, USER.size);
  auto const software = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, software.type);
  TEST_ASSERT_TRUE(stun_message_has(&event.value.request.message,
                                    STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  // the REQUEST carries the key that checked it
  TEST_ASSERT_EQUAL_MEMORY(PASSWORD.data, event.value.request.key.data,
                           PASSWORD.size);

  answer_success(&event.value.request);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_RESPONSE, response.value.type);
  TEST_ASSERT_EQUAL(STUN_CLASS_SUCCESS,
                    response.value.response.message.message_class);
  TEST_ASSERT_EQUAL_PTR(&client_transaction,
                        response.value.response.transaction);
  TEST_ASSERT_TRUE(stun_message_has(&response.value.response.message,
                                    STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  walk = *response.value.response.attributes;
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next_attribute(&walk).type);

  end();
}

static void test_request_without_credentials_rejected(void) {
  begin(false, true);

  send_request(nullptr);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REJECT, event.value.type);

  // a REJECT hands over nothing but the error to answer with
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_BAD_REQUEST,
                           event.value.reject.error);

  answer_reject(&event.value.reject);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_RESPONSE, response.value.type);
  TEST_ASSERT_FALSE(stun_message_has(&response.value.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  stun_attribute_iterator_t walk = *response.value.response.attributes;
  auto const error = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, error.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_BAD_REQUEST, error.error_code);

  end();
}

static void test_unknown_username_rejected(void) {
  begin(true, true);

  stun_auth_credentials_t const unknown = {.username = NOBODY,
                                           .password = PASSWORD};
  send_request(&unknown);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REJECT, event.value.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_UNAUTHENTICATED,
                           event.value.reject.error);

  answer_reject(&event.value.reject);

  // the client sent with credentials, so the unsigned 401 can't be
  // trusted and fails the request on the spot
  client_receive_integrity_failure();
  expect_request_over();

  end();
}

static void test_wrong_password_rejected(void) {
  begin(true, true);

  stun_auth_credentials_t const wrong = {.username = USER, .password = OTHER};
  send_request(&wrong);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REJECT, event.value.type);

  answer_reject(&event.value.reject);

  // its unsigned 401 can't be trusted either
  client_receive_integrity_failure();
  expect_request_over();

  end();
}

static void test_unsigned_answer_fails(void) {
  begin(true, false);

  send_request(&credentials);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, event.value.type);

  // no server role, so the answer goes out unsigned, and a signed
  // request's answer that no key can check can't be trusted
  answer_error(487, &event.value.request);

  client_receive_integrity_failure();
  expect_request_over();

  end();
}

static void test_signed_answer_after_forged(void) {
  begin(true, true);

  send_request(&credentials);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, event.value.type);

  answer_forged();
  client_receive_integrity_failure();

  // resumed, the request picks up where it was: its next SEND comes at
  // the time it was due anyway, with the same bytes
  stun_auth_agent_resume(&client_auth, &client_transaction);
  expect_resend();
  TEST_ASSERT_EQUAL(request_size, client_transaction.message.size);
  TEST_ASSERT_EQUAL_MEMORY(request_wire, client_transaction.message.data,
                           request_size);

  // and a good answer is still a RESPONSE
  answer_success(&event.value.request);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_RESPONSE, response.value.type);
  TEST_ASSERT_EQUAL_PTR(&client_transaction,
                        response.value.response.transaction);

  end();
}

static void test_wrong_key_answer_fails(void) {
  begin(true, true);

  send_request(&credentials);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, event.value.type);

  // the application's map gives another key than the one that signed the
  // request, so the answer's HMAC won't check with it
  response_key = OTHER;

  answer_success(&event.value.request);

  client_receive_integrity_failure();
  expect_request_over();

  end();
}

static void test_empty_key_answer_fails(void) {
  begin(true, true);

  send_request(&credentials);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, event.value.type);

  // the application's map has no key for the transaction, empty saying
  // so: unverifiable, so even the signed answer can't be trusted
  response_key = EMPTY;

  answer_success(&event.value.request);

  client_receive_integrity_failure();
  expect_request_over();

  end();
}

static void test_resume_until_timeout(void) {
  begin(true, true);

  send_request(&credentials);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, event.value.type);

  // forged answers fail the request over and over while the application
  // keeps resuming it; what it runs out on is the schedule's silence,
  // and RFC 8489 leaves it to an application that resumed to remember
  // the integrity trouble and report that
  bool failed = false;
  for (stun_time_ms_t time = 100; time <= 40000 && !failed; time += 50) {
    auto const next = stun_auth_agent_poll(&client_auth, time);
    if (!next.has_value) {
      continue;
    }

    if (next.value.type == STUN_AUTH_EVENT_SEND) {
      answer_forged();
      auto const received = stun_auth_agent_receive(
          &client_auth,
          (stun_const_view_t){.size = answer_size, .data = answer_wire});
      TEST_ASSERT_TRUE(received.has_value);
      TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_FAILURE, received.value.type);
      TEST_ASSERT_EQUAL(STUN_AUTH_FAILURE_INTEGRITY,
                        received.value.failure.reason);
      stun_auth_agent_resume(&client_auth, &client_transaction);
    } else {
      TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_FAILURE, next.value.type);
      TEST_ASSERT_EQUAL(STUN_AUTH_FAILURE_TIMEOUT, next.value.failure.reason);
      TEST_ASSERT_EQUAL_PTR(&client_transaction,
                            next.value.failure.transaction);
      failed = true;
    }
  }

  TEST_ASSERT_TRUE(failed);

  end();
}

static void test_first_username_used(void) {
  begin(true, true);

  // the added USERNAME is "user" and this caller attribute adds "second"
  // after it, with a key of its own at the server
  stun_attribute_t const second = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = SECOND,
  };

  // signed with "user"'s password: only the first USERNAME is looked up
  // and checked, so the request passes however the second one is keyed
  stun_transaction_init(
      &client_transaction,
      (stun_view_t){.size = sizeof(client_bytes), .data = client_bytes},
      &signed_marker);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_agent_request(&client_auth, &client_transaction,
                                            &credentials, STUN_METHOD_BINDING,
                                            1, &second));
  poll_send(&client_auth, &client_transaction);
  memcpy(request_wire, client_transaction.message.data,
         client_transaction.message.size);
  request_size = client_transaction.message.size;

  auto const accepted = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, accepted.value.type);

  answer_success(&accepted.value.request);
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_RESPONSE, client_receive().value.type);

  // signed with "second"'s password under "user"'s name: had the last
  // USERNAME counted, the check would pass, but only the first does
  stun_auth_credentials_t const misleading = {
      .username = USER,
      .password = OTHER,
  };

  stun_transaction_init(
      &client_transaction,
      (stun_view_t){.size = sizeof(client_bytes), .data = client_bytes},
      &signed_marker);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_agent_request(&client_auth, &client_transaction,
                                            &misleading, STUN_METHOD_BINDING, 1,
                                            &second));
  poll_send(&client_auth, &client_transaction);
  memcpy(request_wire, client_transaction.message.data,
         client_transaction.message.size);
  request_size = client_transaction.message.size;

  auto const rejected = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REJECT, rejected.value.type);

  answer_reject(&rejected.value.reject);

  stun_attribute_iterator_t walk;
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = answer_size, .data = answer_wire}, &walk);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  auto const error = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, error.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_UNAUTHENTICATED, error.error_code);

  // a signed request's unsigned 401 fails it, as ever
  client_receive_integrity_failure();
  expect_request_over();

  end();
}

static void test_credentials_need_client_lookup(void) {
  begin(false, true);

  // with no lookup.client the answer could never be checked, so signing
  // the request is refused
  stun_transaction_init(
      &client_transaction,
      (stun_view_t){.size = sizeof(client_bytes), .data = client_bytes},
      nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_agent_request(&client_auth, &client_transaction,
                                            &credentials, STUN_METHOD_BINDING,
                                            0, nullptr));

  end();
}

static void test_signed_answer_without_lookup_fails(void) {
  begin(false, true);

  send_signed_without_lookup();

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, event.value.type);

  // the server signs the answer, but with no lookup.client the client has
  // no password to check it with: an answer to a signed request that
  // cannot be checked fails the request, however good it is
  answer_success(&event.value.request);

  client_receive_integrity_failure();
  expect_request_over();

  end();
}

static void test_empty_password_refused(void) {
  begin(true, true);

  stun_transaction_init(
      &client_transaction,
      (stun_view_t){.size = sizeof(client_bytes), .data = client_bytes},
      nullptr);

  stun_auth_credentials_t const empty = {.username = USER, .password = EMPTY};
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_agent_request(&client_auth, &client_transaction,
                                            &empty, STUN_METHOD_BINDING, 0,
                                            nullptr));

  end();
}

static void test_no_roles_pass_through(void) {
  begin(false, false);

  send_request(nullptr);

  auto const event = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, event.value.type);

  // nothing was prefixed or checked, so the application's walk starts at
  // its own attribute
  stun_attribute_iterator_t walk = *event.value.request.attributes;
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next_attribute(&walk).type);

  // no server role, so nothing checked and nothing signs the answer
  TEST_ASSERT_EQUAL(0, event.value.request.key.size);

  answer_success(&event.value.request);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_RESPONSE, response.value.type);
  TEST_ASSERT_FALSE(stun_message_has(&response.value.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  walk = *response.value.response.attributes;
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next_attribute(&walk).type);

  end();
}

static void test_indication_passes_through(void) {
  begin(true, true);

  // indications carry no credentials: the application sends them through
  // the wrapped agent
  stun_transaction_init(
      &answer_transaction,
      (stun_view_t){.size = sizeof(answer_bytes), .data = answer_bytes},
      nullptr);
  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {.size = 3, .data = (uint8_t const *)"abc"},
  };
  send_answer(stun_agent_indication(server, &answer_transaction,
                                    STUN_METHOD_BINDING, (stun_const_view_t){},
                                    1, &software));

  auto const event = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_INDICATION, event.value.type);
  TEST_ASSERT_EQUAL(STUN_METHOD_BINDING, event.value.indication.message.method);

  stun_attribute_iterator_t walk = *event.value.indication.attributes;
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next_attribute(&walk).type);

  end();
}

static void test_timeout_passes_through(void) {
  begin(true, true);

  send_request(&credentials);

  bool timed_out = false;
  for (stun_time_ms_t time = 0; time <= 40000 && !timed_out; time += 500) {
    auto const event = stun_auth_agent_poll(&client_auth, time);
    if (event.has_value && event.value.type == STUN_AUTH_EVENT_FAILURE) {
      TEST_ASSERT_EQUAL(STUN_AUTH_FAILURE_TIMEOUT, event.value.failure.reason);
      TEST_ASSERT_EQUAL_PTR(&client_transaction,
                            event.value.failure.transaction);
      timed_out = true;
    }
  }
  TEST_ASSERT_TRUE(timed_out);

  end();
}

static void test_two_requests_answered_apart(void) {
  begin(true, true);

  // "user"'s request, then "second"'s, and neither is answered yet
  send_request(&credentials);
  auto const first = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, first.value.type);

  stun_auth_credentials_t const other = {
      .username = SECOND,
      .password = OTHER,
  };
  stun_transaction_init(
      &second_transaction,
      (stun_view_t){.size = sizeof(second_bytes), .data = second_bytes},
      &second_marker);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_agent_request(&client_auth, &second_transaction,
                                            &other, STUN_METHOD_BINDING, 0,
                                            nullptr));
  poll_send(&client_auth, &second_transaction);
  memcpy(second_wire, second_transaction.message.data,
         second_transaction.message.size);
  second_size = second_transaction.message.size;

  // a further receive, which the older request outlives
  auto const second = server_receive_from(second_size, second_wire);
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_REQUEST, second.value.type);

  // the older request gets its answer first, signed with its own user's
  // key: the client only accepts it on its own transaction, checked with
  // that key, so a mixed-up ID or key would leave it silent
  answer_success(&first.value.request);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_RESPONSE, response.value.type);
  TEST_ASSERT_EQUAL_PTR(&client_transaction,
                        response.value.response.transaction);

  answer_success(&second.value.request);

  auto const other_response = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_EVENT_RESPONSE, other_response.value.type);
  TEST_ASSERT_EQUAL_PTR(&second_transaction,
                        other_response.value.response.transaction);

  end();
}

void auth_agent_tests() {
  RUN_TEST(test_request_and_answer);
  RUN_TEST(test_request_without_credentials_rejected);
  RUN_TEST(test_first_username_used);
  RUN_TEST(test_unknown_username_rejected);
  RUN_TEST(test_wrong_password_rejected);
  RUN_TEST(test_empty_password_refused);
  RUN_TEST(test_credentials_need_client_lookup);
  RUN_TEST(test_signed_answer_without_lookup_fails);
  RUN_TEST(test_unsigned_answer_fails);
  RUN_TEST(test_signed_answer_after_forged);
  RUN_TEST(test_two_requests_answered_apart);
  RUN_TEST(test_wrong_key_answer_fails);
  RUN_TEST(test_empty_key_answer_fails);
  RUN_TEST(test_resume_until_timeout);
  RUN_TEST(test_no_roles_pass_through);
  RUN_TEST(test_indication_passes_through);
  RUN_TEST(test_timeout_passes_through);
}
