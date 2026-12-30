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
static stun_duration_ms_t const LIFETIME = 60000;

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

// a counter, so every transaction ID and every salt differs
static uint8_t next_random;

static bool fill(void * /*ctx*/, size_t size, uint8_t data[]) {
  for (size_t i = 0; i < size; ++i) {
    data[i] = next_random++;
  }

  return true;
}

static stun_rng_t const RNG = {.fill = fill};

// what a legacy server offers
static stun_const_view_t const NO_ALGORITHMS = {};

// what the last verified check said to sign the answer with
static stun_integrity_t checked;
static uint8_t checked_key[STUN_LONG_TERM_KEY_SHA256_SIZE];

// the key a check's lookup finds, none when empty, and what it was asked
static struct looked {
  stun_const_view_t key;
  size_t calls;
  stun_const_view_t username;
  stun_password_algorithm_t algorithm;
} looked;

static bool lookup(void * /*ctx*/,
                   stun_const_view_t username,
                   stun_password_algorithm_t algorithm,
                   uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE],
                   size_t *size) {
  ++looked.calls;
  looked.username = username;
  looked.algorithm = algorithm;
  if (looked.key.size == 0) {
    return false;
  }

  memcpy(key, looked.key.data, looked.key.size);
  *size = looked.key.size;
  return true;
}

// a lookup that finds `key`
static stun_auth_key_lookup_t giving(stun_const_view_t key) {
  looked = (struct looked){.key = key};
  return (stun_auth_key_lookup_t){.fn = lookup};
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
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_agent_request(
          client, &request_transaction, STUN_METHOD_BINDING, retransmit,
          (stun_integrity_t){.key = key,
                             .algorithms =
                                 key.size > 0 ? STUN_INTEGRITY_SHA1 : 0},
          &b1));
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
static uint8_t key_bytes[STUN_LONG_TERM_KEY_SHA256_SIZE];

static stun_const_view_t key_for(stun_const_view_t name,
                                 stun_const_view_t realm,
                                 stun_const_view_t password) {
  size_t size;
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_long_term_key(STUN_PASSWORD_ALGORITHM_MD5, name, realm,
                                       password, key_bytes, &size));
  return (stun_const_view_t){.size = size, .data = key_bytes};
}

// a nonce made for `secret` and expiring at `expiry`, in a view over
// `bytes`
static stun_const_view_t make_nonce(uint8_t bytes[STUN_AUTH_NONCE_SIZE],
                                    stun_const_view_t secret,
                                    stun_time_ms_t expiry) {
  stun_view_t out = {.size = STUN_AUTH_NONCE_SIZE, .data = bytes};
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_nonce_make(secret, NO_ALGORITHMS,
                                                         expiry, RNG, out));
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
  if (!stun_auth_username(request.request.attributes, &name)) {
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
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_long_term_server_reject(
                        &LONG_TERM, server, &answer_transaction, &answer_body,
                        &last_request, outcome, NOW));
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
  TEST_ASSERT_TRUE(stun_auth_username(request.request.attributes, &name));
  TEST_ASSERT_EQUAL_MEMORY(USER.data, name.data, USER.size);

  stun_const_view_t const key = looked_up_key(request);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, request.request.attributes, giving(key),
                        NOW, checked_key, &checked));

  // looked up once, for the request's username, and the answer is signed
  // with the key the lookup wrote into the lent buffer
  TEST_ASSERT_EQUAL_size_t(1, looked.calls);
  TEST_ASSERT_EQUAL_size_t(USER.size, looked.username.size);
  TEST_ASSERT_EQUAL_MEMORY(USER.data, looked.username.data, USER.size);
  TEST_ASSERT_EQUAL_UINT16(STUN_PASSWORD_ALGORITHM_MD5, looked.algorithm);
  TEST_ASSERT_EQUAL_PTR(checked_key, checked.key.data);
  TEST_ASSERT_EQUAL_size_t(key.size, checked.key.size);
  TEST_ASSERT_EQUAL_MEMORY(key.data, checked_key, key.size);
  TEST_ASSERT_EQUAL(STUN_INTEGRITY_SHA1, checked.algorithms);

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
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, request.request.attributes, giving(key),
                        NOW, checked_key, &checked));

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
  TEST_ASSERT_FALSE(stun_auth_username(request.request.attributes, &name));
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, request.request.attributes, giving(key),
                        NOW, checked_key, &checked));

  // without its REALM
  send_request(key, 2,
               (stun_attribute_t[]){username_of(USER), nonce_of(nonce)});
  auto const no_realm = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, no_realm.request.attributes, giving(key),
                        NOW, checked_key, &checked));
  // a malformed request costs no lookup
  TEST_ASSERT_EQUAL_size_t(0, looked.calls);

  // and without its NONCE: a challenge it is not, since it did sign
  send_request(key, 2,
               (stun_attribute_t[]){username_of(USER), realm_of(REALM)});
  auto const no_nonce = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, no_nonce.request.attributes, giving(key),
                        NOW, checked_key, &checked));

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
      stun_auth_long_term_server_check(&LONG_TERM, wrong_key.request.attributes,
                                       giving(key_for(USER, REALM, PASSWORD)),
                                       NOW, checked_key, &checked));

  // and a username with no key at all: an empty key checks nothing
  stun_const_view_t const empty_key = EMPTY;
  auto const no_key = wrong_key.request.message;
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, wrong_key.request.attributes,
                        giving(empty_key), NOW, checked_key, &checked));

  // a REALM other than the server's fails through the HMAC: the key was
  // derived under the server's, and there is no separate rule
  stun_attribute_t const foreign[] = {
      username_of(USER),
      realm_of(FOREIGN_REALM),
      nonce_of(nonce),
  };
  send_request(key_for(USER, FOREIGN_REALM, PASSWORD), 3, foreign);
  auto const other_realm = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, other_realm.request.attributes,
                        giving(key_for(USER, REALM, PASSWORD)), NOW,
                        checked_key, &checked));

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
  TEST_ASSERT_EQUAL(STUN_AUTH_STALE_NONCE,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, request.request.attributes, giving(key),
                        NOW, checked_key, &checked));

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
                    stun_auth_long_term_server_check(
                        &LONG_TERM, other.request.attributes, giving(key), NOW,
                        checked_key, &checked));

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
                    stun_auth_long_term_server_check(
                        &LONG_TERM, third.request.attributes, giving(key), NOW,
                        checked_key, &checked));

  end();
}

static void test_long_term_check_order() {
  begin();

  // no MESSAGE-INTEGRITY outranks everything: it's the challenge, not a
  // refusal over what the request failed to carry
  send_request(EMPTY, 0, nullptr);
  auto const bare = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_UNAUTHENTICATED,
      stun_auth_long_term_server_check(&LONG_TERM, bare.request.attributes,
                                       giving(key_for(USER, REALM, PASSWORD)),
                                       NOW, checked_key, &checked));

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
  TEST_ASSERT_EQUAL(
      STUN_AUTH_UNAUTHENTICATED,
      stun_auth_long_term_server_check(&LONG_TERM, stale.request.attributes,
                                       giving(key_for(USER, REALM, PASSWORD)),
                                       NOW, checked_key, &checked));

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
  TEST_ASSERT_TRUE(
      stun_auth_nonce_check(SECRET, NO_ALGORITHMS, nonce.nonce, LIFETIME, NOW));
  TEST_ASSERT_TRUE(stun_auth_nonce_check(SECRET, NO_ALGORITHMS, nonce.nonce,
                                         LIFETIME, NOW + LIFETIME - 1));
  TEST_ASSERT_FALSE(stun_auth_nonce_check(SECRET, NO_ALGORITHMS, nonce.nonce,
                                          LIFETIME, NOW + LIFETIME));

  // and on a clock wound back to where its own origin may be after a
  // restart, its expiry lies more than a lifetime ahead: too far to place,
  // and refused
  TEST_ASSERT_FALSE(
      stun_auth_nonce_check(SECRET, NO_ALGORITHMS, nonce.nonce, LIFETIME, 0));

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
      STUN_AUTH_VERIFIED,
      stun_auth_long_term_server_check(&LONG_TERM, request.request.attributes,
                                       giving(key_for(USER, REALM, PASSWORD)),
                                       NOW, checked_key, &checked));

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
  TEST_ASSERT_TRUE(
      stun_auth_nonce_check(SECRET, NO_ALGORITHMS, nonce.nonce, LIFETIME, NOW));

  end();
}

static void test_reject_accepted_refused() {
  begin();

  send_request(EMPTY, 0, nullptr);
  server_receive_request();

  auto answer_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_long_term_server_reject(
                        &LONG_TERM, server, &answer_transaction, &answer_body,
                        &last_request, STUN_AUTH_VERIFIED, NOW));

  // an accepted request is answered through the core calls, so nothing
  // went out and nothing is in flight
  TEST_ASSERT_FALSE(stun_agent_poll(server, NOW).has_value);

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
                    stun_auth_long_term_server_reject(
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
  TEST_ASSERT_EQUAL(
      STUN_AUTH_VERIFIED,
      stun_auth_long_term_server_check(&forever, request.request.attributes,
                                       giving(key_for(USER, REALM, PASSWORD)),
                                       NOW, checked_key, &checked));

  end();
}

// a server offering SHA-256, then MD5
static stun_auth_long_term_server_t const OFFERING = {
    .realm = REALM,
    .secret = SECRET,
    .lifetime = LIFETIME,
    .algorithms = STUN_AUTH_ALGORITHM_SHA256 | STUN_AUTH_ALGORITHM_MD5,
};

// the PASSWORD-ALGORITHMS value OFFERING sends
static uint8_t const OFFERED_BYTES[] = {0, 2, 0, 0, 0, 1, 0, 0};
static stun_const_view_t const OFFERED = {.size = sizeof(OFFERED_BYTES),
                                          .data = OFFERED_BYTES};

static stun_attribute_t algorithms_of(stun_const_view_t list) {
  return (stun_attribute_t){.type = STUN_ATTRIBUTE_PASSWORD_ALGORITHMS,
                            .password_algorithms = list};
}

static stun_attribute_t algorithm_of(stun_password_algorithm_t algorithm) {
  return (stun_attribute_t){.type = STUN_ATTRIBUTE_PASSWORD_ALGORITHM,
                            .password_algorithm = algorithm};
}

// the key for USER under `algorithm`, in `bytes`
static stun_const_view_t
user_key(stun_password_algorithm_t algorithm,
         uint8_t bytes[STUN_LONG_TERM_KEY_SHA256_SIZE]) {
  size_t size;
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_long_term_key(algorithm, USER, REALM,
                                                       PASSWORD, bytes, &size));
  return (stun_const_view_t){.size = size, .data = bytes};
}

// a request signed with `key` and `algorithms` alone, as an RFC 8489
// client sends it
static void send_signed(stun_const_view_t key,
                        uint8_t algorithms,
                        size_t count,
                        stun_attribute_t const attributes[]) {
  init(&request_transaction, request_bytes, sizeof(request_bytes));
  auto const b1 = body(&request_transaction, count, attributes);
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_agent_request(
          client, &request_transaction, STUN_METHOD_BINDING, retransmit,
          (stun_integrity_t){.key = key, .algorithms = algorithms}, &b1));
  send_to_wire(client, &request_transaction, request_wire, &request_size);
}

// the server's check of a request carrying OFFERING's nonce, `chosen` and
// `list`, signed with MESSAGE-INTEGRITY-SHA256 under the key `chosen`
// derives, MD5's for one there's no deriving with
static stun_auth_verdict_t check_offered(stun_password_algorithm_t chosen,
                                         stun_const_view_t list) {
  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_view_t const out = {.size = sizeof(nonce_bytes), .data = nonce_bytes};
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_auth_nonce_make(SECRET, OFFERED, NOW + LIFETIME, RNG, out));

  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of((stun_const_view_t){.size = sizeof(nonce_bytes),
                                   .data = nonce_bytes}),
      algorithms_of(list),
      algorithm_of(chosen),
  };
  stun_password_algorithm_t const derived =
      chosen == STUN_PASSWORD_ALGORITHM_SHA256 ? STUN_PASSWORD_ALGORITHM_SHA256
                                               : STUN_PASSWORD_ALGORITHM_MD5;
  uint8_t key_bytes[STUN_LONG_TERM_KEY_SHA256_SIZE];
  stun_const_view_t const key = user_key(derived, key_bytes);
  send_signed(key, STUN_INTEGRITY_SHA256, 5, attributes);

  auto const request = server_receive_request();
  auto const verdict =
      stun_auth_long_term_server_check(&OFFERING, request.request.attributes,
                                       giving(key), NOW, checked_key, &checked);
  if (verdict == STUN_AUTH_VERIFIED) {
    TEST_ASSERT_EQUAL_UINT16(chosen, looked.algorithm);
  }

  return verdict;
}

static void test_long_term_sha256_accepted() {
  begin();

  checked.algorithms = STUN_INTEGRITY_SHA1;
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    check_offered(STUN_PASSWORD_ALGORITHM_SHA256, OFFERED));
  TEST_ASSERT_EQUAL(STUN_INTEGRITY_SHA256, checked.algorithms);

  end();
}

static void test_long_term_md5_with_algorithms_answered_with_sha256() {
  begin();

  // an MD5 key, but the algorithms used: the answer is signed with
  // MESSAGE-INTEGRITY-SHA256 all the same
  checked.algorithms = STUN_INTEGRITY_SHA1;
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    check_offered(STUN_PASSWORD_ALGORITHM_MD5, OFFERED));
  TEST_ASSERT_EQUAL(STUN_INTEGRITY_SHA256, checked.algorithms);

  end();
}

static void test_long_term_offered_algorithms_downgrades() {
  begin();

  // the list with SHA-256 stripped, as an attacker would leave it
  uint8_t const md5_only[] = {0, 1, 0, 0};
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    check_offered(STUN_PASSWORD_ALGORITHM_MD5,
                                  (stun_const_view_t){.size = sizeof(md5_only),
                                                      .data = md5_only}));

  // the list reordered
  uint8_t const reordered[] = {0, 1, 0, 0, 0, 2, 0, 0};
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    check_offered(STUN_PASSWORD_ALGORITHM_SHA256,
                                  (stun_const_view_t){.size = sizeof(reordered),
                                                      .data = reordered}));

  // an algorithm the server doesn't offer
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST, check_offered(0x1234, OFFERED));

  end();
}

static void test_long_term_offered_algorithms_need_both() {
  begin();

  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_view_t const out = {.size = sizeof(nonce_bytes), .data = nonce_bytes};
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_auth_nonce_make(SECRET, OFFERED, NOW + LIFETIME, RNG, out));
  stun_const_view_t const nonce = {.size = sizeof(nonce_bytes),
                                   .data = nonce_bytes};
  uint8_t key_bytes[STUN_LONG_TERM_KEY_SHA256_SIZE];
  stun_const_view_t const key =
      user_key(STUN_PASSWORD_ALGORITHM_MD5, key_bytes);

  // PASSWORD-ALGORITHM alone
  stun_attribute_t const algorithm_alone[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(nonce),
      algorithm_of(STUN_PASSWORD_ALGORITHM_MD5),
  };
  send_signed(key, STUN_INTEGRITY_SHA256, 4, algorithm_alone);
  auto request = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    stun_auth_long_term_server_check(
                        &OFFERING, request.request.attributes, giving(key), NOW,
                        checked_key, &checked));

  // PASSWORD-ALGORITHMS alone
  stun_attribute_t const list_alone[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(nonce),
      algorithms_of(OFFERED),
  };
  send_signed(key, STUN_INTEGRITY_SHA256, 4, list_alone);
  request = server_receive_request();
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    stun_auth_long_term_server_check(
                        &OFFERING, request.request.attributes, giving(key), NOW,
                        checked_key, &checked));

  end();
}

static void test_long_term_legacy_client_of_offering_server() {
  begin();

  // OFFERING's nonce, but a client that ignored the list: MD5 and
  // MESSAGE-INTEGRITY, answered as a legacy one
  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_view_t const out = {.size = sizeof(nonce_bytes), .data = nonce_bytes};
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_auth_nonce_make(SECRET, OFFERED, NOW + LIFETIME, RNG, out));
  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of((stun_const_view_t){.size = sizeof(nonce_bytes),
                                   .data = nonce_bytes}),
  };
  send_request(key_for(USER, REALM, PASSWORD), 3, attributes);

  auto const request = server_receive_request();
  checked.algorithms = STUN_INTEGRITY_SHA256;
  TEST_ASSERT_EQUAL(
      STUN_AUTH_VERIFIED,
      stun_auth_long_term_server_check(&OFFERING, request.request.attributes,
                                       giving(looked_up_key(request)), NOW,
                                       checked_key, &checked));
  TEST_ASSERT_EQUAL_UINT16(STUN_PASSWORD_ALGORITHM_MD5, looked.algorithm);
  TEST_ASSERT_EQUAL(STUN_INTEGRITY_SHA1, checked.algorithms);

  // a nonce a legacy server made is stale to one that now offers
  // algorithms
  uint8_t legacy_bytes[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const legacy[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(make_nonce(legacy_bytes, SECRET, NOW + LIFETIME)),
  };
  send_request(key_for(USER, REALM, PASSWORD), 3, legacy);
  auto const stale = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_STALE_NONCE,
      stun_auth_long_term_server_check(&OFFERING, stale.request.attributes,
                                       giving(looked_up_key(stale)), NOW,
                                       checked_key, &checked));

  end();
}

static void test_long_term_algorithm_needs_the_cookie() {
  begin();

  // a PASSWORD-ALGORITHM under a legacy server's nonce counts for nothing:
  // the key is MD5's
  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const attributes[] = {
      username_of(USER),
      realm_of(REALM),
      nonce_of(make_nonce(nonce_bytes, SECRET, NOW + LIFETIME)),
      algorithm_of(STUN_PASSWORD_ALGORITHM_SHA256),
  };
  send_request(key_for(USER, REALM, PASSWORD), 4, attributes);

  auto const request = server_receive_request();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_VERIFIED,
      stun_auth_long_term_server_check(&LONG_TERM, request.request.attributes,
                                       giving(looked_up_key(request)), NOW,
                                       checked_key, &checked));
  TEST_ASSERT_EQUAL_UINT16(STUN_PASSWORD_ALGORITHM_MD5, looked.algorithm);
  TEST_ASSERT_EQUAL(STUN_INTEGRITY_SHA1, checked.algorithms);

  end();
}

static void test_long_term_offering_reject_lists_algorithms() {
  begin();

  send_request(EMPTY, 0, nullptr);
  server_receive_request();

  auto answer_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_long_term_server_reject(
                        &OFFERING, server, &answer_transaction, &answer_body,
                        &last_request, STUN_AUTH_UNAUTHENTICATED, NOW));
  auto const answer = client_receive_answer();

  // ERROR-CODE, REALM, a NONCE with the password algorithms bit, and the
  // list
  stun_attribute_iterator_t walk = *answer.response.attributes;
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, next_attribute(&walk).type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_REALM, next_attribute(&walk).type);
  auto const nonce = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_NONCE, nonce.type);
  TEST_ASSERT_EQUAL_UINT32(STUN_AUTH_FEATURE_PASSWORD_ALGORITHMS,
                           stun_auth_nonce_features(nonce.nonce));
  TEST_ASSERT_TRUE(
      stun_auth_nonce_check(SECRET, OFFERED, nonce.nonce, LIFETIME, NOW));
  auto const list = next_attribute(&walk);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_PASSWORD_ALGORITHMS, list.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(OFFERED_BYTES),
                           list.password_algorithms.size);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(OFFERED_BYTES, list.password_algorithms.data,
                               sizeof(OFFERED_BYTES));

  end();
}

// the PASSWORD-ALGORITHMS value of `server`'s 401 to a bare request
static stun_const_view_t
listed_by(stun_auth_long_term_server_t const *offering) {
  send_request(EMPTY, 0, nullptr);
  server_receive_request();

  auto answer_body =
      init(&answer_transaction, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_long_term_server_reject(
                        offering, server, &answer_transaction, &answer_body,
                        &last_request, STUN_AUTH_UNAUTHENTICATED, NOW));
  auto const answer = client_receive_answer();

  stun_attribute_iterator_t walk = *answer.response.attributes;
  for (auto next = stun_attribute_next(&walk); next.has_value;
       next = stun_attribute_next(&walk)) {
    if (next.value.type == STUN_ATTRIBUTE_PASSWORD_ALGORITHMS) {
      return next.value.password_algorithms;
    }
  }

  return EMPTY;
}

static void test_long_term_offer_one_algorithm() {
  uint8_t const sha256[] = {0, 2, 0, 0};
  uint8_t const md5[] = {0, 1, 0, 0};
  struct {
    uint8_t algorithms;
    uint8_t const *list;
  } const cases[] = {
      {STUN_AUTH_ALGORITHM_SHA256, sha256},
      {STUN_AUTH_ALGORITHM_MD5, md5},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    begin();

    stun_auth_long_term_server_t const offering = {
        .realm = REALM,
        .secret = SECRET,
        .lifetime = LIFETIME,
        .algorithms = cases[i].algorithms,
    };
    auto const list = listed_by(&offering);
    TEST_ASSERT_EQUAL_size_t(4, list.size);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(cases[i].list, list.data, 4);

    end();
  }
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
                    stun_auth_long_term_server_check(&LONG_TERM, &walked,
                                                     giving(key), NOW,
                                                     checked_key, &checked));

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
  RUN_TEST(test_huge_lifetime);
  RUN_TEST(test_long_term_walked_iterator);
  RUN_TEST(test_long_term_sha256_accepted);
  RUN_TEST(test_long_term_md5_with_algorithms_answered_with_sha256);
  RUN_TEST(test_long_term_offered_algorithms_downgrades);
  RUN_TEST(test_long_term_offered_algorithms_need_both);
  RUN_TEST(test_long_term_legacy_client_of_offering_server);
  RUN_TEST(test_long_term_algorithm_needs_the_cookie);
  RUN_TEST(test_long_term_offering_reject_lists_algorithms);
  RUN_TEST(test_long_term_offer_one_algorithm);
}
