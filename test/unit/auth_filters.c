// Two agents over datagrams in memory, the application driving each one
// itself and the auth filters doing the credential work

#include <unity.h>

#include <byo/stun/auth.h>

#include <string.h>

#include "integrity.h"
#include "message.h"
#include "runner.h"

// a body for a send through `transaction`, with `attributes` written
static stun_message_builder_t body(stun_transaction_t *transaction,
                                   size_t count,
                                   stun_attribute_t const attributes[]) {
  auto builder = stun_transaction_init(transaction, transaction->message,
                                       transaction->ctx);
  for (size_t i = 0; i < count; ++i) {
    TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                      stun_message_builder_write(&builder, &attributes[i]));
  }
  return builder;
}

static stun_agent_t *client;
static stun_agent_t *server;

static stun_transaction_t client_transaction;
static uint8_t client_bytes[256];
static stun_transaction_t second_transaction;
static uint8_t second_bytes[256];
static stun_transaction_t answer_transaction;
static uint8_t answer_bytes[256];
static stun_transaction_t reply_transaction;
static uint8_t reply_bytes[256];

// the datagrams "on the wire": events borrow from them until the next
// receive on their agent, as stun_agent_receive's do
static uint8_t request_wire[512];
static size_t request_size;
static uint8_t second_wire[512];
static size_t second_size;
static uint8_t answer_wire[512];
static size_t answer_size;
static uint8_t reply_wire[512];
static size_t reply_size;

// the last request the server received, to answer it however the checks
// were not asked to
static stun_message_t last_request;

static stun_const_view_t const USER = {.size = 4,
                                       .data = (uint8_t const *)"user"};
static stun_const_view_t const PASSWORD = {.size = 6,
                                           .data = (uint8_t const *)"secret"};
static stun_const_view_t const SECOND = {.size = 6,
                                         .data = (uint8_t const *)"second"};
static stun_const_view_t const OTHER = {.size = 5,
                                        .data = (uint8_t const *)"other"};
static stun_const_view_t const EMPTY = {.size = 0, .data = nullptr};

// the algorithm the last short-term server check verified with
static stun_integrity_t checked;

static stun_auth_short_term_client_t const user_client = {
    .username = USER,
    .password = PASSWORD,
    .algorithm = STUN_INTEGRITY_SHA1};
static stun_auth_short_term_client_t const second_client = {
    .username = SECOND,
    .password = OTHER,
    .algorithm = STUN_INTEGRITY_SHA1};

// the application's own table: PASSWORD for "user", OTHER for "second",
// none for anyone else
static stun_const_view_t key_for(stun_const_view_t name) {
  if (name.size == USER.size && memcmp(name.data, USER.data, name.size) == 0) {
    return PASSWORD;
  }

  if (name.size == SECOND.size &&
      memcmp(name.data, SECOND.data, name.size) == 0) {
    return OTHER;
  }

  return (stun_const_view_t){};
}

// a counter, so every transaction ID differs
static uint8_t next_random;
static bool fill(void * /*ctx*/, size_t size, uint8_t data[]) {
  for (size_t i = 0; i < size; ++i) {
    data[i] = next_random++;
  }
  return true;
}

static stun_retransmit_config_t retransmit;

static void begin() {
  next_random = 0;
  retransmit = (stun_retransmit_config_t){
      .rto = STUN_RETRANSMIT_DEFAULT_RTO,
      .attempts = STUN_RETRANSMIT_DEFAULT_ATTEMPTS,
      .last_wait = STUN_RETRANSMIT_DEFAULT_LAST_WAIT};
  client = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  server = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  TEST_ASSERT_NOT_NULL(client);
  TEST_ASSERT_NOT_NULL(server);
}

static void end() {
  stun_agent_end(client);
  stun_agent_end(server);
}

static stun_message_builder_t
init(stun_transaction_t *t, uint8_t bytes[], size_t size) {
  return stun_transaction_init(t, (stun_view_t){.size = size, .data = bytes},
                               nullptr);
}

// the first SEND of `transaction` on `from`, copied onto the wire
static void send_to_wire(stun_agent_t *from,
                         stun_transaction_t *transaction,
                         uint8_t wire[],
                         size_t *size) {
  auto const event = stun_agent_poll(from, 0);
  TEST_ASSERT_TRUE(event.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.value.type);
  TEST_ASSERT_EQUAL_PTR(transaction, event.value.send.transaction);

  memcpy(wire, transaction->message.data, transaction->message.size);
  *size = transaction->message.size;
}

// A Binding request carrying a SOFTWARE attribute, authenticated with
// `with`, up onto `wire`
static void send_request(stun_auth_short_term_client_t const *with,
                         stun_transaction_t *transaction,
                         uint8_t bytes[],
                         size_t size,
                         uint8_t wire[],
                         size_t *wire_size) {
  init(transaction, bytes, size);

  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {.size = 3, .data = (uint8_t const *)"abc"},
  };

  auto b10 = body(transaction, 1, &software);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_short_term_client_request(

                                        with, client, transaction,
                                        STUN_METHOD_BINDING, retransmit, &b10));
  send_to_wire(client, transaction, wire, wire_size);
}

static void send_user_request() {
  send_request(&user_client, &client_transaction, client_bytes,
               sizeof(client_bytes), request_wire, &request_size);
}

// A request straight through the agent, as a peer that signs nothing, or
// not everything, would send it
static void send_signed(stun_const_view_t key,
                        uint8_t algorithms,
                        size_t count,
                        stun_attribute_t const attributes[]) {
  init(&client_transaction, client_bytes, sizeof(client_bytes));
  auto const b1 = body(&client_transaction, count, attributes);
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_agent_request(
          client, &client_transaction, STUN_METHOD_BINDING, retransmit,
          (stun_integrity_t){.key = key,
                             .algorithms = key.size > 0 ? algorithms : 0},
          &b1));
  send_to_wire(client, &client_transaction, request_wire, &request_size);
}

static void send_plain(stun_const_view_t key,
                       size_t count,
                       stun_attribute_t const attributes[]) {
  send_signed(key, STUN_INTEGRITY_SHA1, count, attributes);
}

static stun_event_t
receive_on(stun_agent_t *to, size_t size, uint8_t const wire[]) {
  auto const received =
      stun_agent_receive(to, (stun_const_view_t){.size = size, .data = wire});
  TEST_ASSERT_TRUE(received.has_value);
  return received.value;
}

// the server takes a request from the wire
static stun_event_t server_receive_request(size_t size, uint8_t const wire[]) {
  auto const received = receive_on(server, size, wire);
  TEST_ASSERT_EQUAL(STUN_EVENT_REQUEST, received.type);
  last_request = received.request.message;
  return received;
}

static stun_event_t client_receive() {
  return receive_on(client, answer_size, answer_wire);
}

// what the server does with a request it wants authenticated: the
// username, the key looked up under it, the check. Everything that reads
// the request's attributes happens here, before the next receive
static stun_const_view_t accept(stun_event_t request) {
  stun_const_view_t name;
  TEST_ASSERT_TRUE(stun_auth_username(request.request.attributes, &name));

  stun_const_view_t const key = key_for(name);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_short_term_server_check(
                        request.request.attributes, key, &checked));
  return key;
}

// the server's success for `request`, signed with `key` and `algorithms`,
// onto the wire
static void answer_success_with(stun_message_t const *request,
                                stun_const_view_t key,
                                uint8_t algorithms) {
  init(&answer_transaction, answer_bytes, sizeof(answer_bytes));

  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {.size = 3, .data = (uint8_t const *)"abc"},
  };

  auto const b2 = body(&answer_transaction, 1, &software);
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_agent_success_response(
          server, &answer_transaction, request,
          (stun_integrity_t){.key = key,
                             .algorithms = key.size > 0 ? algorithms : 0},
          &b2));
  send_to_wire(server, &answer_transaction, answer_wire, &answer_size);
}

static void answer_success(stun_message_t const *request,
                           stun_const_view_t key) {
  answer_success_with(request, key, STUN_INTEGRITY_SHA1);
}

// an error answer sent unsigned, as a server without the key, or an
// attacker, would hand back
static void answer_forged() {
  init(&answer_transaction, answer_bytes, sizeof(answer_bytes));

  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 487,
  };

  auto const b3 = body(&answer_transaction, 1, &error);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_agent_error_response(server, &answer_transaction,
                                              &last_request,
                                              (stun_integrity_t){}, &b3));
  send_to_wire(server, &answer_transaction, answer_wire, &answer_size);
}

// a message on the wire with its FINGERPRINT, past which nothing parses,
// dropped, and an integrity attribute of `type` keyed with `key` added by
// hand, as the agent wouldn't sign it: with an empty key, keyed unlike the
// one before it, or a truncated MESSAGE-INTEGRITY-SHA256 of `hmac_size`
// bytes
static void sign_by_hand(uint8_t wire[],
                         size_t *wire_size,
                         uint8_t type,
                         stun_const_view_t key,
                         size_t hmac_size) {
  // the FINGERPRINT is 8 bytes, 8 of length
  size_t const length = ((size_t)wire[2] << 8 | wire[3]) - 8;
  size_t const size = *wire_size - 8;
  stun_const_view_t const covered = {.size = size, .data = wire};

  uint8_t hmac[STUN_HMAC_SHA256_SIZE];
  if (type == 0x08) {
    stun_integrity_hmac(covered, key, hmac);
  } else {
    stun_integrity_hmac_sha256(covered, key, hmac_size, hmac);
  }

  // the length counts the attribute, as it did for the HMAC
  wire[2] = (uint8_t)((length + 4 + hmac_size) >> 8);
  wire[3] = (uint8_t)(length + 4 + hmac_size);

  uint8_t *const attribute = wire + size;
  attribute[0] = 0x00;
  attribute[1] = type;
  attribute[2] = 0x00;
  attribute[3] = (uint8_t)hmac_size;
  memcpy(attribute + 4, hmac, hmac_size);
  *wire_size = size + 4 + hmac_size;
}

// the last answer on the wire, with a MESSAGE-INTEGRITY keyed with nothing
// added: the agent refuses to sign with an empty key
static void answer_signed_with_nothing() {
  sign_by_hand(answer_wire, &answer_size, 0x08, EMPTY, STUN_HMAC_SHA1_SIZE);
}

static stun_attribute_t next_attribute(stun_attribute_iterator_t *walk) {
  auto const next = stun_attribute_next(walk);
  TEST_ASSERT_TRUE_MESSAGE(next.has_value, "no attribute");
  return next.value;
}

static stun_auth_verdict_t verdict(stun_auth_short_term_client_t const *with,
                                   stun_event_t response) {
  return stun_auth_short_term_client_check(with, response.response.attributes);
}

// a resumed request comes back on the schedule it was already on
static void expect_resend() {
  bool resent = false;
  for (stun_time_ms_t time = 100; time <= 1000 && !resent; time += 100) {
    auto const event = stun_agent_poll(client, time);
    if (event.has_value) {
      TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.value.type);
      TEST_ASSERT_EQUAL_PTR(&client_transaction, event.value.send.transaction);
      resent = true;
    }
  }
  TEST_ASSERT_TRUE(resent);
}

static void test_signed_request_verified() {
  begin();

  send_user_request();

  auto const request = server_receive_request(request_size, request_wire);
  stun_const_view_t name;
  TEST_ASSERT_TRUE(stun_auth_username(request.request.attributes, &name));
  TEST_ASSERT_EQUAL_MEMORY(USER.data, name.data, USER.size);

  stun_const_view_t const key = key_for(name);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_short_term_server_check(
                        request.request.attributes, key, &checked));
  TEST_ASSERT_EQUAL(STUN_INTEGRITY_SHA1, checked.algorithms);

  // the checks walked copies, so the application's walk still starts at
  // its own attribute, before the USERNAME the filter added
  stun_attribute_iterator_t walk = *request.request.attributes;
  auto const software = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, software.type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_USERNAME, next_attribute(&walk).type);

  answer_success(&request.request.message, key);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL_PTR(&client_transaction, response.response.transaction);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verdict(&user_client, response));

  end();
}

static void test_wrong_password_not_verified() {
  begin();

  send_user_request();

  auto const request = server_receive_request(request_size, request_wire);
  accept(request);

  // an answer signed with a password other than the one the request went
  // out under: the agent hands the response over, the filter turns it down
  answer_success(&request.request.message, OTHER);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&user_client, response));

  end();
}

static void test_missing_integrity_not_verified() {
  begin();

  send_user_request();

  auto const request = server_receive_request(request_size, request_wire);
  accept(request);

  answer_forged();

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_FALSE(stun_message_has(&response.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&user_client, response));

  end();
}

static void test_client_empty_password_refused() {
  begin();

  init(&client_transaction, client_bytes, sizeof(client_bytes));

  stun_auth_short_term_client_t const empty = {.username = USER,
                                               .password = EMPTY,
                                               .algorithm =
                                                   STUN_INTEGRITY_SHA1};
  auto b11 = body(&client_transaction, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_short_term_client_request(
                        &empty, client, &client_transaction,
                        STUN_METHOD_BINDING, retransmit, &b11));

  end();
}

static void test_empty_password_never_verifies() {
  begin();

  send_user_request();

  server_receive_request(request_size, request_wire);

  // the answer an attacker hands a client whose password is empty: an
  // HMAC keyed with nothing, which anyone could compute
  answer_forged();
  answer_signed_with_nothing();

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);

  // the forged MESSAGE-INTEGRITY does check with an empty key: it is the
  // filter that turns the answer down, not a broken HMAC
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

  stun_auth_short_term_client_t const empty = {.username = USER,
                                               .password = EMPTY,
                                               .algorithm =
                                                   STUN_INTEGRITY_SHA1};
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&empty, response));

  end();
}

static void test_resume_then_verified() {
  begin();

  send_user_request();

  auto const request = server_receive_request(request_size, request_wire);
  stun_const_view_t const key = accept(request);

  answer_forged();
  auto const bad = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, bad.type);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&user_client, bad));

  // over an unreliable transport the application puts the request back:
  // same message, same schedule
  stun_agent_resume(client, &client_transaction);
  expect_resend();
  TEST_ASSERT_EQUAL_size_t(request_size, client_transaction.message.size);
  TEST_ASSERT_EQUAL_MEMORY(request_wire, client_transaction.message.data,
                           request_size);

  // and an answer that checks is still a RESPONSE that verifies
  answer_success(&request.request.message, key);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL_PTR(&client_transaction, response.response.transaction);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verdict(&user_client, response));

  end();
}

static void test_two_clients_one_agent() {
  begin();

  send_request(&user_client, &client_transaction, client_bytes,
               sizeof(client_bytes), request_wire, &request_size);
  send_request(&second_client, &second_transaction, second_bytes,
               sizeof(second_bytes), second_wire, &second_size);

  // each request is checked before the next receive, which doesn't leave
  // the first one's attributes behind
  auto const first = server_receive_request(request_size, request_wire);
  stun_const_view_t const first_key = accept(first);
  stun_message_t const first_message = first.request.message;

  auto const second = server_receive_request(second_size, second_wire);
  stun_const_view_t const second_key = accept(second);
  stun_message_t const second_message = second.request.message;

  // the answer to the first verifies with its own client and not the
  // other's, whichever transaction it lands on
  answer_success(&first_message, first_key);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL_PTR(&client_transaction, response.response.transaction);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verdict(&user_client, response));
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&second_client, response));

  answer_success(&second_message, second_key);

  auto const other = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, other.type);
  TEST_ASSERT_EQUAL_PTR(&second_transaction, other.response.transaction);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verdict(&second_client, other));
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&user_client, other));

  end();
}

static void test_request_without_username() {
  begin();

  send_plain(EMPTY, 0, nullptr);

  auto const request = server_receive_request(request_size, request_wire);
  stun_const_view_t name;
  TEST_ASSERT_FALSE(stun_auth_username(request.request.attributes, &name));
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    stun_auth_short_term_server_check(
                        request.request.attributes, PASSWORD, &checked));

  end();
}

static void test_request_without_integrity() {
  begin();

  stun_attribute_t const username = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = USER,
  };
  send_plain(EMPTY, 1, &username);

  auto const request = server_receive_request(request_size, request_wire);
  stun_const_view_t name;
  TEST_ASSERT_TRUE(stun_auth_username(request.request.attributes, &name));
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    stun_auth_short_term_server_check(
                        request.request.attributes, PASSWORD, &checked));

  end();
}

static void test_first_username_counts() {
  begin();

  // "user"'s request, signed with "user"'s password, with a USERNAME of
  // the caller's before the credential's: only the first is looked up,
  // and the signature checks on its own, however the names read
  stun_attribute_t const another = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = SECOND,
  };

  init(&client_transaction, client_bytes, sizeof(client_bytes));
  auto b12 = body(&client_transaction, 1, &another);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_short_term_client_request(
                        &user_client, client, &client_transaction,
                        STUN_METHOD_BINDING, retransmit, &b12));
  send_to_wire(client, &client_transaction, request_wire, &request_size);

  auto const request = server_receive_request(request_size, request_wire);
  stun_const_view_t name;
  TEST_ASSERT_TRUE(stun_auth_username(request.request.attributes, &name));
  TEST_ASSERT_EQUAL_MEMORY(SECOND.data, name.data, SECOND.size);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_short_term_server_check(
                        request.request.attributes, PASSWORD, &checked));

  answer_success(&request.request.message, PASSWORD);
  client_receive();

  // the same request checked with the looked-up name's key: the
  // signature is real under "user"'s password, which is not what
  // "second" is keyed with, so the first USERNAME's key turns it down
  stun_auth_short_term_client_t const misleading = {.username = USER,
                                                    .password = PASSWORD,
                                                    .algorithm =
                                                        STUN_INTEGRITY_SHA1};
  init(&client_transaction, client_bytes, sizeof(client_bytes));
  auto b13 = body(&client_transaction, 1, &another);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_short_term_client_request(
                        &misleading, client, &client_transaction,
                        STUN_METHOD_BINDING, retransmit, &b13));
  send_to_wire(client, &client_transaction, request_wire, &request_size);

  auto const later = server_receive_request(request_size, request_wire);
  TEST_ASSERT_TRUE(stun_auth_username(later.request.attributes, &name));
  TEST_ASSERT_EQUAL_MEMORY(SECOND.data, name.data, SECOND.size);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_short_term_server_check(later.request.attributes,
                                                      key_for(name), &checked));

  end();
}

static void test_request_check_keys() {
  begin();

  send_user_request();

  auto const request = server_receive_request(request_size, request_wire);
  stun_const_view_t name;
  TEST_ASSERT_TRUE(stun_auth_username(request.request.attributes, &name));

  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_short_term_server_check(
                        request.request.attributes, key_for(name), &checked));
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_short_term_server_check(
                        request.request.attributes, OTHER, &checked));
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_short_term_server_check(
                        request.request.attributes, EMPTY, &checked));

  end();
}

static void test_reject_unsigned_error() {
  begin();

  send_plain(EMPTY, 0, nullptr);

  auto const request = server_receive_request(request_size, request_wire);
  stun_const_view_t name;
  TEST_ASSERT_FALSE(stun_auth_username(request.request.attributes, &name));

  auto b17 = init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_short_term_server_reject(
                        server, &answer_transaction, &b17,
                        &request.request.message, STUN_AUTH_BAD_REQUEST));
  send_to_wire(server, &answer_transaction, answer_wire, &answer_size);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_FALSE(stun_message_has(&response.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  stun_attribute_iterator_t walk = *response.response.attributes;
  auto const error = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, error.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_BAD_REQUEST, error.error_code);

  end();
}

// a key that doesn't check is answered 401, and a verified request isn't
// one to reject
static void test_reject_unauthenticated() {
  begin();

  send_user_request();

  auto const request = server_receive_request(request_size, request_wire);
  auto const verdict = stun_auth_short_term_server_check(
      request.request.attributes, OTHER, &checked);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED, verdict);

  auto refused = init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_short_term_server_reject(
                        server, &answer_transaction, &refused,
                        &request.request.message, STUN_AUTH_VERIFIED));

  auto body = init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_short_term_server_reject(
                                        server, &answer_transaction, &body,
                                        &request.request.message, verdict));
  send_to_wire(server, &answer_transaction, answer_wire, &answer_size);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_FALSE(stun_message_has(&response.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  stun_attribute_iterator_t walk = *response.response.attributes;
  auto const error = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, error.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_UNAUTHENTICATED, error.error_code);

  end();
}

// a rejection answers with the attributes the caller wrote, before its
// ERROR-CODE
static void test_reject_carries_callers_attribute() {
  begin();

  send_plain(EMPTY, 0, nullptr);

  auto const request = server_receive_request(request_size, request_wire);

  auto b18 = init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {.size = 3, .data = (uint8_t const *)"abc"},
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&b18, &software));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_short_term_server_reject(
                        server, &answer_transaction, &b18,
                        &request.request.message, STUN_AUTH_BAD_REQUEST));
  send_to_wire(server, &answer_transaction, answer_wire, &answer_size);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);

  stun_attribute_iterator_t walk = *response.response.attributes;
  auto const carried = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, carried.type);
  TEST_ASSERT_EQUAL_size_t(3, carried.software.size);
  TEST_ASSERT_EQUAL_MEMORY("abc", carried.software.data, 3);
  auto const error = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, error.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_BAD_REQUEST, error.error_code);

  end();
}

static void test_client_and_server_one_agent() {
  begin();

  send_user_request();

  // a request from the peer, on its own client filter
  init(&second_transaction, second_bytes, sizeof(second_bytes));
  auto b14 = body(&second_transaction, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_short_term_client_request(
                        &second_client, server, &second_transaction,
                        STUN_METHOD_BINDING, retransmit, &b14));
  send_to_wire(server, &second_transaction, second_wire, &second_size);

  // the same agent answers it as a server, before its own answer arrives:
  // both roles, one receive
  auto const incoming = receive_on(client, second_size, second_wire);
  TEST_ASSERT_EQUAL(STUN_EVENT_REQUEST, incoming.type);
  stun_const_view_t name;
  TEST_ASSERT_TRUE(stun_auth_username(incoming.request.attributes, &name));
  stun_const_view_t const peer_key = key_for(name);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_short_term_server_check(
                        incoming.request.attributes, peer_key, &checked));
  stun_message_t const peer_request = incoming.request.message;

  auto const ours = server_receive_request(request_size, request_wire);
  stun_const_view_t const our_key = accept(ours);
  answer_success(&ours.request.message, our_key);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL_PTR(&client_transaction, response.response.transaction);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verdict(&user_client, response));

  // the answer the client agent signed as a server reaches the peer, and
  // verifies with the client filter there
  init(&reply_transaction, reply_bytes, sizeof(reply_bytes));
  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {.size = 3, .data = (uint8_t const *)"abc"},
  };
  auto const b4 = body(&reply_transaction, 1, &software);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_agent_success_response(
                        client, &reply_transaction, &peer_request,
                        (stun_integrity_t){.key = peer_key,
                                           .algorithms = STUN_INTEGRITY_SHA1},
                        &b4));
  send_to_wire(client, &reply_transaction, reply_wire, &reply_size);

  auto const reply = receive_on(server, reply_size, reply_wire);
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, reply.type);
  TEST_ASSERT_EQUAL_PTR(&second_transaction, reply.response.transaction);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verdict(&second_client, reply));

  end();
}

static void test_client_request_limits() {
  begin();

  // 60 bytes hold exactly the header, USERNAME, MESSAGE-INTEGRITY and
  // FINGERPRINT: nothing the caller adds fits on top
  uint8_t exact[60];
  stun_transaction_t tight;
  init(&tight, exact, sizeof(exact));

  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {.size = 3, .data = (uint8_t const *)"abc"},
  };
  auto b15 = body(&tight, 1, &software);
  TEST_ASSERT_EQUAL(
      STUN_RESULT_NO_SPACE,
      stun_auth_short_term_client_request(
          &user_client, client, &tight, STUN_METHOD_BINDING, retransmit, &b15));

  // exactly enough without one
  stun_transaction_t bare;
  init(&bare, exact, sizeof(exact));
  auto b16 = body(&bare, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_short_term_client_request(
                                        &user_client, client, &bare,
                                        STUN_METHOD_BINDING, retransmit, &b16));
  send_to_wire(client, &bare, request_wire, &request_size);
  TEST_ASSERT_EQUAL_size_t(sizeof(exact), request_size);

  // an attribute the builder can't build is refused as it is written
  uint8_t roomy[128];
  stun_transaction_t broken;
  init(&broken, roomy, sizeof(roomy));
  auto broken_body = body(&broken, 0, nullptr);
  TEST_ASSERT_EQUAL(
      STUN_RESULT_INVALID,
      stun_message_builder_write(
          &broken_body, &(stun_attribute_t){.type = STUN_ATTRIBUTE_UNKNOWN,
                                            .unknown = {.wire_type = 0x7FFF}}));

  // the failures left nothing in flight
  send_user_request();
  server_receive_request(request_size, request_wire);

  end();
}

// an iterator walked to the end has nothing left to collect, and what
// the message carries on its own says nothing about what the checks
// were given to read
static stun_auth_short_term_client_t const sha256_client = {
    .username = USER,
    .password = PASSWORD,
    .algorithm = STUN_INTEGRITY_SHA256};

static void send_sha256_request() {
  send_request(&sha256_client, &client_transaction, client_bytes,
               sizeof(client_bytes), request_wire, &request_size);
}

static void test_sha256_request_verified() {
  begin();

  send_sha256_request();

  auto const request = server_receive_request(request_size, request_wire);
  TEST_ASSERT_TRUE(stun_message_has(&request.request.message,
                                    STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256));
  TEST_ASSERT_FALSE(stun_message_has(&request.request.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));
  auto const key = accept(request);
  TEST_ASSERT_EQUAL(STUN_INTEGRITY_SHA256, checked.algorithms);
  TEST_ASSERT_EQUAL_size_t(key.size, checked.key.size);
  TEST_ASSERT_EQUAL_PTR(key.data, checked.key.data);

  answer_success_with(&request.request.message, key, checked.algorithms);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED, verdict(&sha256_client, response));

  end();
}

static void test_answer_in_other_algorithm_not_verified() {
  begin();

  // a SHA-256 request answered with MESSAGE-INTEGRITY, under the right key
  send_sha256_request();
  auto request = server_receive_request(request_size, request_wire);
  auto key = accept(request);
  answer_success_with(&request.request.message, key, STUN_INTEGRITY_SHA1);
  auto response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&sha256_client, response));

  // and a SHA-1 request answered with MESSAGE-INTEGRITY-SHA256
  send_user_request();
  request = server_receive_request(request_size, request_wire);
  key = accept(request);
  answer_success_with(&request.request.message, key, STUN_INTEGRITY_SHA256);
  response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&user_client, response));

  end();
}

static void test_answer_signed_with_both_not_verified() {
  begin();

  // MESSAGE-INTEGRITY and MESSAGE-INTEGRITY-SHA256, both keyed right
  send_user_request();
  auto const request = server_receive_request(request_size, request_wire);
  auto const key = accept(request);
  answer_success_with(&request.request.message, key,
                      STUN_INTEGRITY_SHA1 | STUN_INTEGRITY_SHA256);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&user_client, response));

  end();
}

static void test_server_checks_sha256_of_both() {
  begin();

  // a MESSAGE-INTEGRITY keyed right, then a MESSAGE-INTEGRITY-SHA256 keyed
  // wrong: the SHA-256 one decides
  send_user_request();
  sign_by_hand(request_wire, &request_size, 0x1C, OTHER, STUN_HMAC_SHA256_SIZE);
  auto request = server_receive_request(request_size, request_wire);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_short_term_server_check(
                        request.request.attributes, PASSWORD, &checked));

  // both keyed right
  stun_attribute_t const username = {.type = STUN_ATTRIBUTE_USERNAME,
                                     .username = USER};
  send_signed(PASSWORD, STUN_INTEGRITY_SHA1 | STUN_INTEGRITY_SHA256, 1,
              &username);
  request = server_receive_request(request_size, request_wire);
  checked.algorithms = STUN_INTEGRITY_SHA1;
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_short_term_server_check(
                        request.request.attributes, PASSWORD, &checked));
  TEST_ASSERT_EQUAL(STUN_INTEGRITY_SHA256, checked.algorithms);

  end();
}

static void test_truncated_sha256_refused() {
  begin();

  // a request signed by hand with a 16-byte MESSAGE-INTEGRITY-SHA256
  stun_attribute_t const username = {.type = STUN_ATTRIBUTE_USERNAME,
                                     .username = USER};
  send_plain(EMPTY, 1, &username);
  sign_by_hand(request_wire, &request_size, 0x1C, PASSWORD,
               STUN_HMAC_SHA256_MIN_SIZE);
  auto const request = server_receive_request(request_size, request_wire);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_short_term_server_check(
                        request.request.attributes, PASSWORD, &checked));

  // and an answer so signed
  send_sha256_request();
  auto const second = server_receive_request(request_size, request_wire);
  accept(second);
  answer_forged();
  sign_by_hand(answer_wire, &answer_size, 0x1C, PASSWORD,
               STUN_HMAC_SHA256_MIN_SIZE);
  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED, verdict(&sha256_client, response));

  end();
}

static void test_client_unknown_algorithm_refused() {
  begin();

  init(&client_transaction, client_bytes, sizeof(client_bytes));
  stun_auth_short_term_client_t const none = {.username = USER,
                                              .password = PASSWORD};
  auto b = body(&client_transaction, 0, nullptr);
  size_t const before = b.size;
  TEST_ASSERT_EQUAL(
      STUN_RESULT_INVALID,
      stun_auth_short_term_client_request(&none, client, &client_transaction,
                                          STUN_METHOD_BINDING, retransmit, &b));
  // nothing went into the body
  TEST_ASSERT_EQUAL_size_t(before, b.size);

  end();
}

static void test_walked_request_checks_nothing() {
  begin();

  send_user_request();

  auto const request = server_receive_request(request_size, request_wire);
  stun_attribute_iterator_t walked = *request.request.attributes;
  while (stun_attribute_next(&walked).has_value) {
  }

  stun_const_view_t name;
  TEST_ASSERT_FALSE(stun_auth_username(&walked, &name));
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST, stun_auth_short_term_server_check(
                                               &walked, PASSWORD, &checked));

  end();
}

static void test_walked_response_checks_nothing() {
  begin();

  send_user_request();

  auto const request = server_receive_request(request_size, request_wire);
  stun_const_view_t const key = accept(request);

  answer_success(&request.request.message, key);

  auto const response = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, response.type);

  stun_attribute_iterator_t walked = *response.response.attributes;
  while (stun_attribute_next(&walked).has_value) {
  }

  // the answer was signed and came back, but with nothing collected
  // there is no HMAC to check, and that is INTEGRITY rather than a crash
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED,
                    stun_auth_short_term_client_check(&user_client, &walked));

  end();
}

void auth_filter_tests() {
  RUN_TEST(test_signed_request_verified);
  RUN_TEST(test_wrong_password_not_verified);
  RUN_TEST(test_missing_integrity_not_verified);
  RUN_TEST(test_client_empty_password_refused);
  RUN_TEST(test_empty_password_never_verifies);
  RUN_TEST(test_resume_then_verified);
  RUN_TEST(test_two_clients_one_agent);
  RUN_TEST(test_request_without_username);
  RUN_TEST(test_request_without_integrity);
  RUN_TEST(test_first_username_counts);
  RUN_TEST(test_request_check_keys);
  RUN_TEST(test_reject_unsigned_error);
  RUN_TEST(test_reject_unauthenticated);
  RUN_TEST(test_reject_carries_callers_attribute);
  RUN_TEST(test_client_and_server_one_agent);
  RUN_TEST(test_client_request_limits);
  RUN_TEST(test_sha256_request_verified);
  RUN_TEST(test_answer_in_other_algorithm_not_verified);
  RUN_TEST(test_answer_signed_with_both_not_verified);
  RUN_TEST(test_server_checks_sha256_of_both);
  RUN_TEST(test_truncated_sha256_refused);
  RUN_TEST(test_client_unknown_algorithm_refused);
  RUN_TEST(test_walked_request_checks_nothing);
  RUN_TEST(test_walked_response_checks_nothing);
}
