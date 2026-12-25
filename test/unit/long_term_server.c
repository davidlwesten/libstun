// The long-term server: what a request has to carry to be accepted, and
// what the answers its verdicts call for

#include <unity.h>

#include <byo/stun/auth.h>

#include <string.h>

#include "message.h"
#include "nonce.h"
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

static stun_transaction_t request_transaction;
static uint8_t request_bytes[256];
static stun_transaction_t answer_transaction;
static uint8_t answer_bytes[256];

// the datagrams "on the wire": events borrow from them until the next
// receive on their agent
static uint8_t request_wire[512];
static size_t request_size;
static uint8_t answer_wire[512];
static size_t answer_size;

// the last request the server received, to answer however the check says
static stun_message_t last_request;

static stun_const_view_t const REALM = {
    .size = 11,
    .data = (uint8_t const *)"example.org",
};

static stun_const_view_t const FOREIGN_REALM = {
    .size = 16,
    .data = (uint8_t const *)"evil.example.org",
};

static stun_const_view_t const SECRET = {
    .size = 12,
    .data = (uint8_t const *)"nonce secret",
};

static stun_const_view_t const ANOTHER = {
    .size = 14,
    .data = (uint8_t const *)"another secret",
};

static stun_time_ms_t const NOW = 1000;
static stun_time_ms_t const LIFETIME = 60000;

static stun_auth_long_term_server_t const LONG_TERM = {
    .realm = REALM,
    .secret = SECRET,
    .lifetime = LIFETIME,
};

static stun_const_view_t const USER = {.size = 4,
                                       .data = (uint8_t const *)"user"};
static stun_const_view_t const PASSWORD = {
    .size = 8,
    .data = (uint8_t const *)"password",
};
static stun_const_view_t const WRONG = {
    .size = 5,
    .data = (uint8_t const *)"wrong",
};

static stun_const_view_t const EMPTY = {.size = 0, .data = nullptr};

static stun_auth_long_term_server_t const SECRETLESS = {
    .realm = REALM,
    .secret = EMPTY,
    .lifetime = LIFETIME,
};

static stun_auth_long_term_server_t const ZERO_LIFE = {
    .realm = REALM,
    .secret = SECRET,
    .lifetime = 0,
};

// a counter, so every transaction ID and every salt differs
static uint8_t next_random;

static bool fill(void * /*ctx*/, size_t size, uint8_t data[]) {
  for (size_t i = 0; i < size; ++i) {
    data[i] = next_random++;
  }

  return true;
}

static stun_rng_t const RNG = {.fill = fill};

static void begin() {
  next_random = 0;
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
  auto const event = stun_agent_poll(from, NOW);
  TEST_ASSERT_TRUE(event.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_SEND, event.value.type);
  TEST_ASSERT_EQUAL_PTR(transaction, event.value.send.transaction);

  memcpy(wire, transaction->message.data, transaction->message.size);
  *size = transaction->message.size;
}

// A Binding request up onto the wire, signed with `key`, carrying
// `attributes` before its MESSAGE-INTEGRITY
static void send_request(stun_const_view_t key,
                         size_t count,
                         stun_attribute_t const attributes[]) {
  init(&request_transaction, request_bytes, sizeof(request_bytes));
  auto const b1 = body(&request_transaction, count, attributes);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_agent_request(client, &request_transaction,
                                       STUN_METHOD_BINDING, key, &b1));
  send_to_wire(client, &request_transaction, request_wire, &request_size);
}

static stun_event_t server_receive_request() {
  auto const received = stun_agent_receive(
      server, (stun_const_view_t){.size = request_size, .data = request_wire});
  TEST_ASSERT_TRUE(received.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_REQUEST, received.value.type);
  last_request = received.value.request.message;
  return received.value;
}

// the long-term key for a triple, in a view over a static buffer: good
// until the next call
static uint8_t key_bytes[STUN_LONG_TERM_KEY_SIZE];

static stun_const_view_t key_for(stun_const_view_t name,
                                 stun_const_view_t realm,
                                 stun_const_view_t password) {
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_long_term_key(name, realm, password, key_bytes));
  return (stun_const_view_t){.size = sizeof(key_bytes), .data = key_bytes};
}

// a nonce made for `secret` and expiring at `expiry`, in a view over
// `bytes`
static stun_const_view_t make_nonce(uint8_t bytes[STUN_AUTH_NONCE_SIZE],
                                    stun_const_view_t secret,
                                    stun_time_ms_t expiry) {
  stun_view_t out = {.size = STUN_AUTH_NONCE_SIZE, .data = bytes};
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_nonce_make(secret, expiry, RNG, out));
  return (stun_const_view_t){.size = STUN_AUTH_NONCE_SIZE, .data = bytes};
}

static stun_attribute_t username_of(stun_const_view_t name) {
  return (stun_attribute_t){.type = STUN_ATTRIBUTE_USERNAME, .username = name};
}

static stun_attribute_t realm_of(stun_const_view_t name) {
  return (stun_attribute_t){.type = STUN_ATTRIBUTE_REALM, .realm = name};
}

static stun_attribute_t nonce_of(stun_const_view_t value) {
  return (stun_attribute_t){.type = STUN_ATTRIBUTE_NONCE, .nonce = value};
}

// what the application does between the two server calls: the first
// USERNAME, and the key it looks up under it
static stun_const_view_t looked_up_key(stun_event_t request) {
  stun_const_view_t name = EMPTY;
  if (!stun_auth_long_term_username(request.request.attributes, &name)) {
    return EMPTY;
  }

  if (name.size == USER.size && memcmp(name.data, USER.data, name.size) == 0) {
    return key_for(USER, REALM, PASSWORD);
  }

  return EMPTY;
}

static stun_attribute_t next_attribute(stun_attribute_iterator_t *walk) {
  auto const next = stun_attribute_next(walk);
  TEST_ASSERT_TRUE_MESSAGE(next.has_value, "no attribute");
  return next.value;
}

// the answer the reject sent, received back on the client
static stun_event_t client_receive_answer() {
  send_to_wire(server, &answer_transaction, answer_wire, &answer_size);

  auto const received = stun_agent_receive(
      client, (stun_const_view_t){.size = answer_size, .data = answer_wire});
  TEST_ASSERT_TRUE(received.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, received.value.type);
  return received.value;
}

static stun_event_t reject_answer(stun_auth_verdict_t outcome) {
  auto answer_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_auth_long_term_reject(&LONG_TERM, server, &answer_transaction,
                                 &answer_body, &last_request, outcome, NOW));
  return client_receive_answer();
}

static void test_long_term_request_accepted() {
  begin();

  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_const_view_t const nonce =
      make_nonce(nonce_bytes, SECRET, NOW + LIFETIME);

  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(nonce),
  };
  send_request(key_for(USER, REALM, PASSWORD), 3, attributes);

  auto const request = server_receive_request();
  stun_const_view_t name = EMPTY;
  TEST_ASSERT_TRUE(
      stun_auth_long_term_username(request.request.attributes, &name));
  TEST_ASSERT_EQUAL_MEMORY(USER.data, name.data, USER.size);

  stun_const_view_t const key = looked_up_key(request);
  TEST_ASSERT_EQUAL(
      STUN_AUTH_ACCEPTED,
      stun_auth_long_term_check(&LONG_TERM, request.request.message,
                                request.request.attributes, key, NOW));

  // the checks walked copies, so the application's walk still starts at
  // the first attribute
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_USERNAME,
                    next_attribute(request.request.attributes).type);

  end();
}

static void test_long_term_unsigned_challenged() {
  begin();

  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_const_view_t const nonce =
      make_nonce(nonce_bytes, SECRET, NOW + LIFETIME);

  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(nonce),
  };
  // everything a request needs except the signing: this is what comes in
  // before a client has a key, and what a challenge answers
  send_request(EMPTY, 3, attributes);

  auto const request = server_receive_request();
  stun_const_view_t const key = key_for(USER, REALM, PASSWORD);
  TEST_ASSERT_EQUAL(
      STUN_AUTH_UNAUTHENTICATED,
      stun_auth_long_term_check(&LONG_TERM, request.request.message,
                                request.request.attributes, key, NOW));

  end();
}

static void test_missing_credential_attribute() {
  begin();

  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_const_view_t const nonce =
      make_nonce(nonce_bytes, SECRET, NOW + LIFETIME);
  stun_const_view_t const key = key_for(USER, REALM, PASSWORD);

  // MESSAGE-INTEGRITY came without its USERNAME: 400, whatever the key
  send_request(key, 2, (stun_attribute_t[]){realm_of(REALM), nonce_of(nonce)});
  auto const request = server_receive_request();
  stun_const_view_t name = EMPTY;
  TEST_ASSERT_FALSE(
      stun_auth_long_term_username(request.request.attributes, &name));
  TEST_ASSERT_EQUAL(
      STUN_AUTH_BAD_REQUEST,
      stun_auth_long_term_check(&LONG_TERM, request.request.message,
                                request.request.attributes, key, NOW));

  // without its REALM
  send_request(key, 2,
               (stun_attribute_t[]){username_of(USER), nonce_of(nonce)});
  auto const no_realm = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_BAD_REQUEST,
      stun_auth_long_term_check(&LONG_TERM, no_realm.request.message,
                                no_realm.request.attributes, key, NOW));

  // and without its NONCE: a challenge it is not, since it did sign
  send_request(key, 2,
               (stun_attribute_t[]){username_of(USER), realm_of(REALM)});
  auto const no_nonce = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_BAD_REQUEST,
      stun_auth_long_term_check(&LONG_TERM, no_nonce.request.message,
                                no_nonce.request.attributes, key, NOW));

  end();
}

static void test_key_problems() {
  begin();

  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_const_view_t const nonce =
      make_nonce(nonce_bytes, SECRET, NOW + LIFETIME);

  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(nonce),
  };

  // signed under another password: the key the username gives fails it
  send_request(key_for(USER, REALM, WRONG), 3, attributes);
  auto const wrong_key = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_UNAUTHENTICATED,
      stun_auth_long_term_check(&LONG_TERM, wrong_key.request.message,
                                wrong_key.request.attributes,
                                key_for(USER, REALM, PASSWORD), NOW));

  // and a username with no key at all: an empty key checks nothing
  stun_const_view_t const empty_key = EMPTY;
  auto const no_key = wrong_key.request.message;
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_check(&LONG_TERM, no_key,
                                              wrong_key.request.attributes,
                                              empty_key, NOW));

  // a REALM other than the server's fails through the HMAC: the key was
  // derived under the server's, and there is no separate rule
  stun_attribute_t const foreign[] = {
      username_of(USER),
      realm_of(FOREIGN_REALM),
      nonce_of(nonce),
  };
  send_request(key_for(USER, FOREIGN_REALM, PASSWORD), 3, foreign);
  auto const other_realm = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_UNAUTHENTICATED,
      stun_auth_long_term_check(&LONG_TERM, other_realm.request.message,
                                other_realm.request.attributes,
                                key_for(USER, REALM, PASSWORD), NOW));

  end();
}

static void test_stale_nonce() {
  begin();

  stun_const_view_t const key = key_for(USER, REALM, PASSWORD);

  // every one of these is a good request as far as the HMAC goes: the
  // nonce only comes into question once the message has checked
  uint8_t expired_bytes[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const expired[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(make_nonce(expired_bytes, SECRET, NOW)),
  };
  send_request(key, 3, expired);
  auto const request = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_STALE_NONCE,
      stun_auth_long_term_check(&LONG_TERM, request.request.message,
                                request.request.attributes, key, NOW));

  // one made for another secret
  uint8_t foreign_bytes[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const foreign[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(make_nonce(foreign_bytes, ANOTHER, NOW + LIFETIME)),
  };
  send_request(key, 3, foreign);
  auto const other = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_STALE_NONCE,
                    stun_auth_long_term_check(&LONG_TERM, other.request.message,
                                              other.request.attributes, key,
                                              NOW));

  // and garbled ones: of ours they are nothing, length and all
  stun_attribute_t const garbled[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(
          (stun_const_view_t){.size = 8, .data = (uint8_t const *)"nonsense"}),
  };
  send_request(key, 3, garbled);
  auto const third = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_STALE_NONCE,
                    stun_auth_long_term_check(&LONG_TERM, third.request.message,
                                              third.request.attributes, key,
                                              NOW));

  end();
}

static void test_long_term_check_order() {
  begin();

  // no MESSAGE-INTEGRITY outranks everything: it's the challenge, not a
  // refusal over what the request failed to carry
  send_request(EMPTY, 0, nullptr);
  auto const bare = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_check(&LONG_TERM, bare.request.message,
                                              bare.request.attributes,
                                              key_for(USER, REALM, PASSWORD),
                                              NOW));

  // a key that fails the HMAC outranks the nonce: a message that never
  // checked is unauthenticated before any of what it carries is weighed
  uint8_t expired_bytes[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(make_nonce(expired_bytes, SECRET, NOW)),
  };
  send_request(key_for(USER, REALM, WRONG), 3, attributes);
  auto const stale = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_check(&LONG_TERM, stale.request.message,
                                              stale.request.attributes,
                                              key_for(USER, REALM, PASSWORD),
                                              NOW));

  end();
}

static void test_reject_bad_request() {
  begin();

  // signed, but with no USERNAME to go with the signature: that's what
  // the check hands over as BAD_REQUEST
  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const attributes[] = {
      realm_of(REALM),
      nonce_of(make_nonce(nonce_bytes, SECRET, NOW + LIFETIME)),
  };
  send_request(key_for(USER, REALM, PASSWORD), 2, attributes);
  server_receive_request();

  auto const answer = reject_answer(STUN_AUTH_BAD_REQUEST);
  TEST_ASSERT_FALSE(stun_message_has(&answer.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  auto const error = next_attribute(answer.response.attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, error.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_BAD_REQUEST, error.error_code);

  // 400 says the request was malformed, and offers nothing to retry with
  for (auto next = stun_attribute_next(answer.response.attributes);
       next.has_value; next = stun_attribute_next(answer.response.attributes)) {
    TEST_ASSERT_TRUE(next.value.type != STUN_ATTRIBUTE_REALM &&
                     next.value.type != STUN_ATTRIBUTE_NONCE);
  }

  end();
}

static void test_reject_challenge() {
  begin();

  send_request(EMPTY, 0, nullptr);
  server_receive_request();

  auto const answer = reject_answer(STUN_AUTH_UNAUTHENTICATED);
  TEST_ASSERT_FALSE(stun_message_has(&answer.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  auto const error = next_attribute(answer.response.attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, error.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_UNAUTHENTICATED, error.error_code);

  auto const realm = next_attribute(answer.response.attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_REALM, realm.type);
  TEST_ASSERT_EQUAL_MEMORY(REALM.data, realm.realm.data, REALM.size);

  auto const nonce = next_attribute(answer.response.attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_NONCE, nonce.type);

  // the fresh nonce is the server's own, good for exactly its lifetime
  TEST_ASSERT_TRUE(stun_auth_nonce_check(SECRET, nonce.nonce, LIFETIME, NOW));
  TEST_ASSERT_TRUE(
      stun_auth_nonce_check(SECRET, nonce.nonce, LIFETIME, NOW + LIFETIME - 1));
  TEST_ASSERT_FALSE(
      stun_auth_nonce_check(SECRET, nonce.nonce, LIFETIME, NOW + LIFETIME));

  // and on a clock wound back to where its own origin may be after a
  // restart, its expiry lies more than a lifetime ahead: too far to place,
  // and refused
  TEST_ASSERT_FALSE(stun_auth_nonce_check(SECRET, nonce.nonce, LIFETIME, 0));

  // and a request that comes back carrying it, signed under the realm it
  // names, is accepted
  uint8_t nonce_copy[STUN_AUTH_NONCE_SIZE];
  memcpy(nonce_copy, nonce.nonce.data, sizeof(nonce_copy));

  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(
          (stun_const_view_t){.size = sizeof(nonce_copy), .data = nonce_copy}),
  };
  send_request(key_for(USER, REALM, PASSWORD), 3, attributes);

  auto const request = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_ACCEPTED,
      stun_auth_long_term_check(&LONG_TERM, request.request.message,
                                request.request.attributes,
                                key_for(USER, REALM, PASSWORD), NOW));

  end();
}

static void test_reject_stale_nonce() {
  begin();

  // a request whose nonce has run out
  uint8_t expired_bytes[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(make_nonce(expired_bytes, SECRET, NOW)),
  };
  send_request(key_for(USER, REALM, PASSWORD), 3, attributes);
  server_receive_request();

  auto const answer = reject_answer(STUN_AUTH_STALE_NONCE);
  TEST_ASSERT_FALSE(stun_message_has(&answer.response.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  auto const error = next_attribute(answer.response.attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, error.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_STALE_NONCE, error.error_code);

  auto const realm = next_attribute(answer.response.attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_REALM, realm.type);

  auto const nonce = next_attribute(answer.response.attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_NONCE, nonce.type);
  TEST_ASSERT_TRUE(stun_auth_nonce_check(SECRET, nonce.nonce, LIFETIME, NOW));

  end();
}

static void test_secretless_server() {
  begin();

  // a server with no secret has handed out no nonce to recognise, and has
  // no challenge to answer with
  send_request(EMPTY, 0, nullptr);
  auto const bare = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_check(&SECRETLESS, bare.request.message,
                                              bare.request.attributes,
                                              key_for(USER, REALM, PASSWORD),
                                              NOW));

  auto bare_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_long_term_reject(
                        &SECRETLESS, server, &answer_transaction, &bare_body,
                        &last_request, STUN_AUTH_UNAUTHENTICATED, NOW));

  // even a fully signed request with a nonce that is somebody's falls at
  // the nonce check: no secret made it for this server
  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(make_nonce(nonce_bytes, SECRET, NOW + LIFETIME)),
  };
  send_request(key_for(USER, REALM, PASSWORD), 3, attributes);
  auto const signed_request = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_STALE_NONCE,
      stun_auth_long_term_check(&SECRETLESS, signed_request.request.message,
                                signed_request.request.attributes,
                                key_for(USER, REALM, PASSWORD), NOW));

  auto signed_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_long_term_reject(
                        &SECRETLESS, server, &answer_transaction, &signed_body,
                        &last_request, STUN_AUTH_STALE_NONCE, NOW));

  // and neither rejection sent anything: there was no challenge to send
  TEST_ASSERT_FALSE(stun_agent_poll(server, NOW).has_value);

  end();
}

static void test_reject_accepted_refused() {
  begin();

  send_request(EMPTY, 0, nullptr);
  server_receive_request();

  auto answer_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_long_term_reject(
                        &LONG_TERM, server, &answer_transaction, &answer_body,
                        &last_request, STUN_AUTH_ACCEPTED, NOW));

  // an accepted request is answered through the core calls, so nothing
  // went out and nothing is in flight
  TEST_ASSERT_FALSE(stun_agent_poll(server, NOW).has_value);

  end();
}

static void test_zero_lifetime() {
  begin();

  // a lifetime of 0 leaves no window a nonce could be in: every one is
  // stale the moment it arrives, and a challenge would carry a nonce
  // already expired
  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(make_nonce(nonce_bytes, SECRET, NOW + LIFETIME)),
  };
  send_request(key_for(USER, REALM, PASSWORD), 3, attributes);
  auto const request = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_STALE_NONCE,
      stun_auth_long_term_check(&ZERO_LIFE, request.request.message,
                                request.request.attributes,
                                key_for(USER, REALM, PASSWORD), NOW));

  auto stale_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_long_term_reject(
                        &ZERO_LIFE, server, &answer_transaction, &stale_body,
                        &last_request, STUN_AUTH_STALE_NONCE, NOW));

  auto unauth_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_long_term_reject(
                        &ZERO_LIFE, server, &answer_transaction, &unauth_body,
                        &last_request, STUN_AUTH_UNAUTHENTICATED, NOW));

  // only the challenge is out of reach: a malformed request still gets
  // its 400, which names no nonce
  auto malformed_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_reject(
                                        &ZERO_LIFE, server, &answer_transaction,
                                        &malformed_body, &last_request,
                                        STUN_AUTH_BAD_REQUEST, NOW));

  end();
}

// a server whose lifetime is the whole clock: a challenge's expiry
// saturates rather than wrapping into the past
static void test_huge_lifetime() {
  begin();

  stun_auth_long_term_server_t const forever = {
      .realm = REALM,
      .secret = SECRET,
      .lifetime = UINT64_MAX,
  };

  send_request(EMPTY, 0, nullptr);
  server_receive_request();

  auto answer_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_long_term_reject(
                        &forever, server, &answer_transaction, &answer_body,
                        &last_request, STUN_AUTH_UNAUTHENTICATED, NOW));

  auto const answer = client_receive_answer();
  stun_const_view_t challenged = EMPTY;
  stun_attribute_iterator_t walk = *answer.response.attributes;
  for (auto next = stun_attribute_next(&walk); next.has_value;
       next = stun_attribute_next(&walk)) {
    if (next.value.type == STUN_ATTRIBUTE_NONCE) {
      challenged = next.value.nonce;
    }
  }
  TEST_ASSERT_EQUAL(STUN_AUTH_NONCE_SIZE, challenged.size);

  uint8_t nonce_copy[STUN_AUTH_NONCE_SIZE];
  memcpy(nonce_copy, challenged.data, sizeof(nonce_copy));

  // the nonce a wrapping expiry would have issued stale on the spot:
  // signed with it, the request is accepted
  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(
          (stun_const_view_t){.size = sizeof(nonce_copy), .data = nonce_copy}),
  };
  send_request(key_for(USER, REALM, PASSWORD), 3, attributes);

  auto const request = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_ACCEPTED,
                    stun_auth_long_term_check(&forever, request.request.message,
                                              request.request.attributes,
                                              key_for(USER, REALM, PASSWORD),
                                              NOW));

  end();
}

static void test_long_term_walked_iterator() {
  begin();

  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_const_view_t const nonce =
      make_nonce(nonce_bytes, SECRET, NOW + LIFETIME);

  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(nonce),
  };
  send_request(key_for(USER, REALM, PASSWORD), 3, attributes);

  auto const request = server_receive_request();
  stun_attribute_iterator_t walked = *request.request.attributes;
  while (stun_attribute_next(&walked).has_value) {
  }

  // the walk has nothing left to collect, MESSAGE-INTEGRITY included:
  // a challenge, not an assert or a read through nothing
  stun_const_view_t const key = key_for(USER, REALM, PASSWORD);
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_check(&LONG_TERM,
                                              request.request.message, &walked,
                                              key, NOW));

  end();
}

void long_term_server_tests() {
  RUN_TEST(test_long_term_request_accepted);
  RUN_TEST(test_long_term_unsigned_challenged);
  RUN_TEST(test_missing_credential_attribute);
  RUN_TEST(test_key_problems);
  RUN_TEST(test_stale_nonce);
  RUN_TEST(test_long_term_check_order);
  RUN_TEST(test_reject_bad_request);
  RUN_TEST(test_reject_challenge);
  RUN_TEST(test_reject_stale_nonce);
  RUN_TEST(test_reject_accepted_refused);
  RUN_TEST(test_secretless_server);
  RUN_TEST(test_zero_lifetime);
  RUN_TEST(test_huge_lifetime);
  RUN_TEST(test_long_term_walked_iterator);
}
