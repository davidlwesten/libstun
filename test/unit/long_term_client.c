// The long-term client: a bare first request, what challenges teach it,
// and which answers it takes as proof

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

static stun_agent_t *client_agent;
static stun_agent_t *server_agent;

// the client's transactions, and the buffers each request is built in
static stun_transaction_t first;
static uint8_t first_bytes[256];
static stun_transaction_t second;
static uint8_t second_bytes[256];

// the server's answer transactions
static stun_transaction_t answer;
static uint8_t answer_bytes[256];

// the datagrams "on the wire": events borrow from them until the next
// receive on their agent
static uint8_t request_wire[512];
static size_t request_size;
static uint8_t answer_wire[512];
static size_t answer_size;

static stun_message_t last_request;

static stun_const_view_t const REALM = {
    .size = 11,
    .data = (uint8_t const *)"example.org",
};

static stun_const_view_t const SECRET = {
    .size = 12,
    .data = (uint8_t const *)"nonce secret",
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

static stun_const_view_t const OTHER = {
    .size = 17,
    .data = (uint8_t const *)"other.example.org",
};

static stun_const_view_t const SOFTWARE = {
    .size = 9,
    .data = (uint8_t const *)"byo-stun1",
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
  client_agent = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  server_agent = stun_agent_begin((stun_config_t){.rng = {.fill = fill}});
  TEST_ASSERT_NOT_NULL(client_agent);
  TEST_ASSERT_NOT_NULL(server_agent);
}

static void end() {
  stun_agent_end(client_agent);
  stun_agent_end(server_agent);
}

static stun_message_builder_t
init(stun_transaction_t *t, uint8_t bytes[], size_t size) {
  return stun_transaction_init(t, (stun_view_t){.size = size, .data = bytes},
                               nullptr);
}

// the first SEND of `transaction` on `from`, copied onto a wire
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

static stun_event_t server_receive_from(uint8_t const wire[], size_t size) {
  auto const received = stun_agent_receive(
      server_agent, (stun_const_view_t){.size = size, .data = wire});
  TEST_ASSERT_TRUE(received.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_REQUEST, received.value.type);
  last_request = received.value.request.message;
  return received.value;
}

static stun_event_t server_receive() {
  return server_receive_from(request_wire, request_size);
}

// whatever the server has queued as an answer, received back on the
// client as a response to what it sent
static stun_event_t client_receive_from(uint8_t const wire[], size_t size) {
  auto const received = stun_agent_receive(
      client_agent, (stun_const_view_t){.size = size, .data = wire});
  TEST_ASSERT_TRUE(received.has_value);
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, received.value.type);
  return received.value;
}

static stun_event_t client_receive() {
  send_to_wire(server_agent, &answer, answer_wire, &answer_size);
  return client_receive_from(answer_wire, answer_size);
}

static stun_const_view_t const EMPTY = {.size = 0, .data = nullptr};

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

static stun_const_view_t make_nonce(uint8_t bytes[STUN_AUTH_NONCE_SIZE],
                                    stun_const_view_t secret,
                                    stun_time_ms_t expiry) {
  stun_view_t out = {.size = STUN_AUTH_NONCE_SIZE, .data = bytes};
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_nonce_make(secret, NO_ALGORITHMS,
                                                         expiry, RNG, out));
  return (stun_const_view_t){.size = STUN_AUTH_NONCE_SIZE, .data = bytes};
}

// the server's side of a request it was answered with an error: the
// check's verdict turned into the reject
static void server_reject(stun_auth_verdict_t outcome) {
  auto answer_body = init(&answer, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_long_term_server_reject(
                        &LONG_TERM, server_agent, &answer, &answer_body,
                        &last_request, outcome, NOW));
}

// the server's side of a request it accepts: a signed success
static void server_succeed() {
  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b1 = body(&answer, 0, nullptr);
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_agent_success_response(
          server_agent, &answer, &last_request,
          (stun_integrity_t){.key = key_for(USER, REALM, PASSWORD),
                             .algorithms = STUN_INTEGRITY_SHA1},
          &b1));
}

// the first exchange over which the client learns the realm and nonce
static void learn(stun_auth_long_term_client_t *client,
                  stun_transaction_t *transaction) {
  init(transaction, first_bytes, sizeof(first_bytes));
  auto b10 = body(transaction, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        client, client_agent, transaction,
                                        STUN_METHOD_BINDING, retransmit, &b10));
  send_to_wire(client_agent, transaction, request_wire, &request_size);

  server_receive();
  server_reject(STUN_AUTH_UNAUTHENTICATED);

  auto const challenge = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_RETRY,
                    stun_auth_long_term_client_check(
                        client, transaction, challenge.response.message,
                        challenge.response.attributes));
}

static uint8_t learned_buf[256];

// where a client keeps the nonce it learned, after the realm, which starts
// the buffer
static uint8_t *nonce_in(stun_auth_long_term_client_t const *client) {
  return learned_buf + client->realm_size;
}

static stun_auth_long_term_client_t make_client() {
  stun_auth_long_term_client_t client = {
      .username = USER,
      .password = PASSWORD,
      .learned = {.size = sizeof(learned_buf), .data = learned_buf},
  };
  memset(learned_buf, 0, sizeof(learned_buf));
  return client;
}

static void test_long_term_handshake() {
  begin();

  stun_auth_long_term_client_t client = make_client();

  // the first request goes out bare, so the 401 has something to teach
  init(&first, first_bytes, sizeof(first_bytes));
  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = SOFTWARE,
  };
  auto b11 = body(&first, 1, &software);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b11));
  send_to_wire(client_agent, &first, request_wire, &request_size);

  auto const bare = server_receive();
  TEST_ASSERT_FALSE(stun_message_has(&bare.request.message,
                                     STUN_ATTRIBUTE_MESSAGE_INTEGRITY));
  TEST_ASSERT_FALSE(
      stun_message_has(&bare.request.message, STUN_ATTRIBUTE_USERNAME));
  TEST_ASSERT_TRUE(
      stun_message_has(&bare.request.message, STUN_ATTRIBUTE_SOFTWARE));

  server_reject(STUN_AUTH_UNAUTHENTICATED);

  auto const challenge = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_RETRY,
                    stun_auth_long_term_client_check(
                        &client, &first, challenge.response.message,
                        challenge.response.attributes));
  TEST_ASSERT_EQUAL(REALM.size, client.realm_size);
  TEST_ASSERT_EQUAL_MEMORY(REALM.data, learned_buf, REALM.size);
  TEST_ASSERT_EQUAL(STUN_AUTH_NONCE_SIZE, client.nonce_size);

  // the retry carries the credentials and the caller's attributes, and
  // signs with the derived key
  init(&first, first_bytes, sizeof(first_bytes));
  auto b12 = body(&first, 1, &software);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b12));
  send_to_wire(client_agent, &first, request_wire, &request_size);

  auto const signed_request = server_receive();
  TEST_ASSERT_TRUE(stun_message_has(&signed_request.request.message,
                                    STUN_ATTRIBUTE_USERNAME));
  TEST_ASSERT_TRUE(
      stun_message_has(&signed_request.request.message, STUN_ATTRIBUTE_REALM));
  TEST_ASSERT_TRUE(
      stun_message_has(&signed_request.request.message, STUN_ATTRIBUTE_NONCE));
  TEST_ASSERT_TRUE(stun_message_has(&signed_request.request.message,
                                    STUN_ATTRIBUTE_SOFTWARE));

  stun_const_view_t name = EMPTY;
  TEST_ASSERT_TRUE(
      stun_auth_username(signed_request.request.attributes, &name));
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, signed_request.request.attributes,
                        giving(key_for(USER, REALM, PASSWORD)), NOW,
                        checked_key, &checked));

  server_succeed();

  auto const success = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_long_term_client_check(
                        &client, &first, success.response.message,
                        success.response.attributes));

  end();
}

static void test_long_term_challenge_unchanged() {
  begin();

  stun_auth_long_term_client_t client = make_client();
  learn(&client, &first);

  uint8_t before[STUN_AUTH_NONCE_SIZE];
  memcpy(before, nonce_in(&client), sizeof(before));

  // the signed request goes out, and comes back refused by a server
  // repeating its challenge verbatim: same realm, same nonce
  init(&second, second_bytes, sizeof(second_bytes));
  auto b13 = body(&second, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &second,
                                        STUN_METHOD_BINDING, retransmit, &b13));
  send_to_wire(client_agent, &second, request_wire, &request_size);

  server_receive();

  stun_attribute_t const repeat[] = {
      {
          .type = STUN_ATTRIBUTE_ERROR_CODE,
          .error_code = STUN_ERROR_CODE_UNAUTHENTICATED,
      },
      {
          .type = STUN_ATTRIBUTE_REALM,
          .realm = {.size = client.realm_size, .data = learned_buf},
      },
      {
          .type = STUN_ATTRIBUTE_NONCE,
          .nonce = {.size = client.nonce_size, .data = nonce_in(&client)},
      },
  };
  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b2 = body(&answer, 3, repeat);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_agent_error_response(
                                        server_agent, &answer, &last_request,
                                        (stun_integrity_t){}, &b2));

  auto const refused = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_client_check(
                        &client, &second, refused.response.message,
                        refused.response.attributes));

  // nothing was learned: the state is what the first challenge filled in
  TEST_ASSERT_EQUAL(REALM.size, client.realm_size);
  TEST_ASSERT_EQUAL(STUN_AUTH_NONCE_SIZE, client.nonce_size);
  TEST_ASSERT_EQUAL_MEMORY(before, nonce_in(&client), client.nonce_size);

  end();
}

static void test_long_term_no_space() {
  begin();

  // a realm that doesn't fit the buffer lent for it: nothing is learned,
  // so the client stays as bare as it started
  stun_auth_long_term_client_t client = make_client();
  client.learned.size = 4;

  init(&first, first_bytes, sizeof(first_bytes));
  auto b14 = body(&first, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b14));
  send_to_wire(client_agent, &first, request_wire, &request_size);

  server_receive();
  server_reject(STUN_AUTH_UNAUTHENTICATED);

  auto const challenge = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_NO_SPACE,
                    stun_auth_long_term_client_check(
                        &client, &first, challenge.response.message,
                        challenge.response.attributes));
  TEST_ASSERT_EQUAL(0, client.realm_size);
  TEST_ASSERT_EQUAL(0, client.nonce_size);

  end();
}

static void test_long_term_two_in_flight() {
  begin();

  stun_auth_long_term_client_t client = make_client();
  learn(&client, &first);

  uint8_t old_nonce[STUN_AUTH_NONCE_SIZE];
  memcpy(old_nonce, nonce_in(&client), sizeof(old_nonce));

  // two signed requests, both in flight, each answered as it arrives
  uint8_t second_wire[512];
  size_t second_size;
  uint8_t first_answer[512];
  size_t first_answer_size;

  init(&first, first_bytes, sizeof(first_bytes));
  auto b15 = body(&first, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b15));
  send_to_wire(client_agent, &first, request_wire, &request_size);
  server_receive();

  // the first comes back 438 with a fresh nonce: the client learns it
  uint8_t fresh[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const stale[] = {
      {
          .type = STUN_ATTRIBUTE_ERROR_CODE,
          .error_code = STUN_ERROR_CODE_STALE_NONCE,
      },
      {
          .type = STUN_ATTRIBUTE_REALM,
          .realm = REALM,
      },
      {
          .type = STUN_ATTRIBUTE_NONCE,
          .nonce = make_nonce(fresh, SECRET, NOW + LIFETIME),
      },
  };
  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b3 = body(&answer, 3, stale);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_agent_error_response(
                                        server_agent, &answer, &last_request,
                                        (stun_integrity_t){}, &b3));
  send_to_wire(server_agent, &answer, first_answer, &first_answer_size);

  init(&second, second_bytes, sizeof(second_bytes));
  auto b16 = body(&second, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &second,
                                        STUN_METHOD_BINDING, retransmit, &b16));
  send_to_wire(client_agent, &second, second_wire, &second_size);
  server_receive_from(second_wire, second_size);

  auto const refused = client_receive_from(first_answer, first_answer_size);
  TEST_ASSERT_EQUAL(STUN_AUTH_RETRY,
                    stun_auth_long_term_client_check(
                        &client, &first, refused.response.message,
                        refused.response.attributes));
  TEST_ASSERT_EQUAL(STUN_AUTH_NONCE_SIZE, client.nonce_size);
  TEST_ASSERT_TRUE(memcmp(old_nonce, nonce_in(&client), sizeof(old_nonce)) !=
                   0);

  // the second comes back a signed success: still checked with the key
  // the request signed with, whatever the other transaction learned
  server_succeed();
  auto const success = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_long_term_client_check(
                        &client, &second, success.response.message,
                        success.response.attributes));

  end();
}

static void test_long_term_unsigned_answer() {
  begin();

  // a success that answers the bare first request: nothing signed it,
  // so nothing checks, and an answer nothing signed proves nothing
  stun_auth_long_term_client_t client = make_client();

  init(&first, first_bytes, sizeof(first_bytes));
  auto b17 = body(&first, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b17));
  send_to_wire(client_agent, &first, request_wire, &request_size);

  server_receive();
  server_succeed();

  auto const success = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED,
                    stun_auth_long_term_client_check(
                        &client, &first, success.response.message,
                        success.response.attributes));

  end();
}

static void test_long_term_bad_request() {
  begin();

  stun_auth_long_term_client_t client = make_client();
  learn(&client, &first);

  // a 400 to the signed request: the server calls it malformed, and a
  // retry of a well-formed request changes nothing
  init(&second, second_bytes, sizeof(second_bytes));
  auto b18 = body(&second, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &second,
                                        STUN_METHOD_BINDING, retransmit, &b18));
  send_to_wire(client_agent, &second, request_wire, &request_size);

  server_receive();
  server_reject(STUN_AUTH_BAD_REQUEST);

  auto const refused = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_BAD_REQUEST,
                    stun_auth_long_term_client_check(
                        &client, &second, refused.response.message,
                        refused.response.attributes));

  end();
}

static void test_long_term_two_bare_in_flight() {
  begin();

  // nothing learned yet, so both requests go out bare: the 401 to the
  // first teaches the client, but the second carried no credentials and
  // its answer is checked against what it carried, not against what the
  // client knows by then
  stun_auth_long_term_client_t client = make_client();

  init(&first, first_bytes, sizeof(first_bytes));
  auto b19 = body(&first, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b19));
  send_to_wire(client_agent, &first, request_wire, &request_size);
  server_receive();
  server_reject(STUN_AUTH_UNAUTHENTICATED);

  uint8_t first_answer[512];
  size_t first_answer_size;
  send_to_wire(server_agent, &answer, first_answer, &first_answer_size);

  uint8_t second_wire[512];
  size_t second_size;
  init(&second, second_bytes, sizeof(second_bytes));
  auto b20 = body(&second, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &second,
                                        STUN_METHOD_BINDING, retransmit, &b20));
  send_to_wire(client_agent, &second, second_wire, &second_size);
  server_receive_from(second_wire, second_size);

  auto const challenge = client_receive_from(first_answer, first_answer_size);
  TEST_ASSERT_EQUAL(STUN_AUTH_RETRY,
                    stun_auth_long_term_client_check(
                        &client, &first, challenge.response.message,
                        challenge.response.attributes));
  TEST_ASSERT_TRUE(client.realm_size > 0);

  // the success answering the bare second request, signed under a key of
  // all zeroes: the request carried nothing to check an answer with,
  // whatever else the client has learned in the meantime
  stun_const_view_t const zero = {
      .size = STUN_LONG_TERM_KEY_MD5_SIZE,
      .data = (uint8_t const[STUN_LONG_TERM_KEY_MD5_SIZE]){0},
  };
  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b4 = body(&answer, 0, nullptr);
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_agent_success_response(
          server_agent, &answer, &last_request,
          (stun_integrity_t){.key = zero, .algorithms = STUN_INTEGRITY_SHA1},
          &b4));

  auto const success = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED,
                    stun_auth_long_term_client_check(
                        &client, &second, success.response.message,
                        success.response.attributes));

  end();
}

static void test_long_term_wrong_password() {
  begin();

  // against the real long-term server: the bare request is challenged
  // and retried once, and the refusal that comes back names the same
  // realm the retry carried, so it's the end of the road, not another
  // try — a fresh nonce each time is nothing a retry hasn't heard
  stun_auth_long_term_client_t client = make_client();
  client.password = WRONG;

  init(&first, first_bytes, sizeof(first_bytes));
  auto b21 = body(&first, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b21));
  send_to_wire(client_agent, &first, request_wire, &request_size);
  server_receive();
  server_reject(STUN_AUTH_UNAUTHENTICATED);

  auto const challenge = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_RETRY,
                    stun_auth_long_term_client_check(
                        &client, &first, challenge.response.message,
                        challenge.response.attributes));

  init(&first, first_bytes, sizeof(first_bytes));
  auto b22 = body(&first, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b22));
  send_to_wire(client_agent, &first, request_wire, &request_size);

  auto const refused_request = server_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_server_check(
                        &LONG_TERM, refused_request.request.attributes,
                        giving(key_for(USER, REALM, PASSWORD)), NOW,
                        checked_key, &checked));
  server_reject(STUN_AUTH_UNAUTHENTICATED);

  auto const refused = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_client_check(
                        &client, &first, refused.response.message,
                        refused.response.attributes));

  end();
}

static void test_long_term_empty_challenge() {
  begin();

  // a challenge's REALM and NONCE, empty, say as little as ones that
  // aren't there at all
  stun_auth_long_term_client_t client = make_client();

  uint8_t fresh[STUN_AUTH_NONCE_SIZE];
  make_nonce(fresh, SECRET, NOW + LIFETIME);
  stun_const_view_t const nothing = EMPTY;
  stun_const_view_t const nonce =
      (stun_const_view_t){.size = sizeof(fresh), .data = fresh};

  stun_attribute_t const empty_realm[] = {
      {
          .type = STUN_ATTRIBUTE_ERROR_CODE,
          .error_code = STUN_ERROR_CODE_UNAUTHENTICATED,
      },
      {
          .type = STUN_ATTRIBUTE_REALM,
          .realm = nothing,
      },
      {
          .type = STUN_ATTRIBUTE_NONCE,
          .nonce = nonce,
      },
  };

  init(&first, first_bytes, sizeof(first_bytes));
  auto b23 = body(&first, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b23));
  send_to_wire(client_agent, &first, request_wire, &request_size);
  server_receive();

  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b5 = body(&answer, 3, empty_realm);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_agent_error_response(
                                        server_agent, &answer, &last_request,
                                        (stun_integrity_t){}, &b5));

  auto const challenged = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_client_check(
                        &client, &first, challenged.response.message,
                        challenged.response.attributes));
  TEST_ASSERT_EQUAL(0, client.realm_size);
  TEST_ASSERT_EQUAL(0, client.nonce_size);

  // the same for a 438 whose nonce is empty: nothing to store, nothing
  // to retry under
  stun_attribute_t const empty_nonce[] = {
      {
          .type = STUN_ATTRIBUTE_ERROR_CODE,
          .error_code = STUN_ERROR_CODE_STALE_NONCE,
      },
      {
          .type = STUN_ATTRIBUTE_REALM,
          .realm = REALM,
      },
      {
          .type = STUN_ATTRIBUTE_NONCE,
          .nonce = nothing,
      },
  };

  init(&first, first_bytes, sizeof(first_bytes));
  auto b24 = body(&first, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &first,
                                        STUN_METHOD_BINDING, retransmit, &b24));
  send_to_wire(client_agent, &first, request_wire, &request_size);
  server_receive();

  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b6 = body(&answer, 3, empty_nonce);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_agent_error_response(
                                        server_agent, &answer, &last_request,
                                        (stun_integrity_t){}, &b6));

  auto const stale = client_receive();
  TEST_ASSERT_EQUAL(
      STUN_AUTH_UNAUTHENTICATED,
      stun_auth_long_term_client_check(&client, &first, stale.response.message,
                                       stale.response.attributes));
  TEST_ASSERT_EQUAL(0, client.realm_size);
  TEST_ASSERT_EQUAL(0, client.nonce_size);

  end();
}

static void test_long_term_new_realm() {
  begin();

  stun_auth_long_term_client_t client = make_client();
  learn(&client, &first);

  // the signed request meets a 401 under another realm: what the request
  // authenticates under changed, which is news enough for a retry
  init(&second, second_bytes, sizeof(second_bytes));
  auto b25 = body(&second, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &second,
                                        STUN_METHOD_BINDING, retransmit, &b25));
  send_to_wire(client_agent, &second, request_wire, &request_size);
  server_receive();

  uint8_t fresh[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const moved[] = {
      {
          .type = STUN_ATTRIBUTE_ERROR_CODE,
          .error_code = STUN_ERROR_CODE_UNAUTHENTICATED,
      },
      {
          .type = STUN_ATTRIBUTE_REALM,
          .realm = OTHER,
      },
      {
          .type = STUN_ATTRIBUTE_NONCE,
          .nonce = make_nonce(fresh, SECRET, NOW + LIFETIME),
      },
  };
  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b7 = body(&answer, 3, moved);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_agent_error_response(
                                        server_agent, &answer, &last_request,
                                        (stun_integrity_t){}, &b7));

  auto const challenged = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_RETRY,
                    stun_auth_long_term_client_check(
                        &client, &second, challenged.response.message,
                        challenged.response.attributes));
  TEST_ASSERT_EQUAL(OTHER.size, client.realm_size);
  TEST_ASSERT_EQUAL_MEMORY(OTHER.data, learned_buf, OTHER.size);

  end();
}

static void test_long_term_empty_password() {
  begin();

  // an empty password could sign nothing worth checking, so the request
  // goes nowhere, the bare ones included
  stun_auth_long_term_client_t client = make_client();
  client.password = EMPTY;

  init(&first, first_bytes, sizeof(first_bytes));
  auto b26 = body(&first, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_auth_long_term_client_request(
                        &client, client_agent, &first, STUN_METHOD_BINDING,
                        retransmit, &b26));

  TEST_ASSERT_FALSE(stun_agent_poll(client_agent, NOW).has_value);

  end();
}

static void test_long_term_stale_repeat() {
  begin();

  stun_auth_long_term_client_t client = make_client();
  learn(&client, &first);

  // the signed request comes back 438, and its "fresh" nonce is the very
  // one that was just sent: answering again with it would earn the same
  // refusal, forever, so this is the end rather than a retry
  init(&second, second_bytes, sizeof(second_bytes));
  auto b27 = body(&second, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &second,
                                        STUN_METHOD_BINDING, retransmit, &b27));
  send_to_wire(client_agent, &second, request_wire, &request_size);
  server_receive();

  stun_attribute_t const repeat[] = {
      {
          .type = STUN_ATTRIBUTE_ERROR_CODE,
          .error_code = STUN_ERROR_CODE_STALE_NONCE,
      },
      {
          .type = STUN_ATTRIBUTE_REALM,
          .realm = REALM,
      },
      {
          .type = STUN_ATTRIBUTE_NONCE,
          .nonce = {.size = client.nonce_size, .data = nonce_in(&client)},
      },
  };
  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b8 = body(&answer, 3, repeat);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_agent_error_response(
                                        server_agent, &answer, &last_request,
                                        (stun_integrity_t){}, &b8));

  auto const refused = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    stun_auth_long_term_client_check(
                        &client, &second, refused.response.message,
                        refused.response.attributes));
  TEST_ASSERT_EQUAL(STUN_AUTH_NONCE_SIZE, client.nonce_size);
  TEST_ASSERT_EQUAL_MEMORY(REALM.data, learned_buf, REALM.size);

  // a 438 with a nonce that is genuinely new is another matter: RETRY,
  // and the new nonce stands in for the old
  uint8_t old_nonce[STUN_AUTH_NONCE_SIZE];
  memcpy(old_nonce, nonce_in(&client), sizeof(old_nonce));

  init(&second, second_bytes, sizeof(second_bytes));
  auto b28 = body(&second, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &second,
                                        STUN_METHOD_BINDING, retransmit, &b28));
  send_to_wire(client_agent, &second, request_wire, &request_size);
  server_receive();

  uint8_t fresh[STUN_AUTH_NONCE_SIZE];
  stun_attribute_t const moved[] = {
      {
          .type = STUN_ATTRIBUTE_ERROR_CODE,
          .error_code = STUN_ERROR_CODE_STALE_NONCE,
      },
      {
          .type = STUN_ATTRIBUTE_REALM,
          .realm = REALM,
      },
      {
          .type = STUN_ATTRIBUTE_NONCE,
          .nonce = make_nonce(fresh, SECRET, NOW + LIFETIME),
      },
  };
  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b9 = body(&answer, 3, moved);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_agent_error_response(
                                        server_agent, &answer, &last_request,
                                        (stun_integrity_t){}, &b9));

  auto const challenged = client_receive();
  TEST_ASSERT_EQUAL(STUN_AUTH_RETRY,
                    stun_auth_long_term_client_check(
                        &client, &second, challenged.response.message,
                        challenged.response.attributes));
  TEST_ASSERT_TRUE(memcmp(old_nonce, nonce_in(&client), sizeof(old_nonce)) !=
                   0);

  end();
}

static void test_long_term_answer_walked_iterator() {
  begin();

  // a learned client, a signed request, and an answer signed just right:
  // the answer proves its request to a check given the walk, and
  // nothing to a check given none
  stun_auth_long_term_client_t client = make_client();
  learn(&client, &first);

  init(&second, second_bytes, sizeof(second_bytes));
  auto b29 = body(&second, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        &client, client_agent, &second,
                                        STUN_METHOD_BINDING, retransmit, &b29));
  send_to_wire(client_agent, &second, request_wire, &request_size);
  server_receive();
  server_succeed();

  auto const success = client_receive();
  TEST_ASSERT_EQUAL(STUN_EVENT_RESPONSE, success.type);

  stun_attribute_iterator_t walked = *success.response.attributes;
  while (stun_attribute_next(&walked).has_value) {
  }

  // the walk has nothing left to collect, MESSAGE-INTEGRITY included:
  // INTEGRITY, not an assert or a read through nothing
  TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED,
                    stun_auth_long_term_client_check(
                        &client, &second, success.response.message, &walked));

  end();
}

// a server offering SHA-256, then MD5, and one offering MD5 alone
static stun_auth_long_term_server_t const OFFERING = {
    .realm = REALM,
    .secret = SECRET,
    .lifetime = LIFETIME,
    .algorithms = STUN_AUTH_ALGORITHM_SHA256 | STUN_AUTH_ALGORITHM_MD5,
};

static stun_auth_long_term_server_t const MD5_ONLY = {
    .realm = REALM,
    .secret = SECRET,
    .lifetime = LIFETIME,
    .algorithms = STUN_AUTH_ALGORITHM_MD5,
};

// the client's request on `transaction`, onto the wire and into the server
static stun_event_t send_through(stun_auth_long_term_client_t const *client,
                                 stun_transaction_t *transaction) {
  init(transaction, first_bytes, sizeof(first_bytes));
  auto b = body(transaction, 0, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_auth_long_term_client_request(
                                        client, client_agent, transaction,
                                        STUN_METHOD_BINDING, retransmit, &b));
  send_to_wire(client_agent, transaction, request_wire, &request_size);
  return server_receive();
}

// `server`'s 401 to the last request, back on the client
static stun_auth_verdict_t
challenged_by(stun_auth_long_term_server_t const *server,
              stun_auth_long_term_client_t *client,
              stun_transaction_t *transaction) {
  auto answer_body = init(&answer, answer_bytes, sizeof(answer_bytes));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_auth_long_term_server_reject(
                        server, server_agent, &answer, &answer_body,
                        &last_request, STUN_AUTH_UNAUTHENTICATED, NOW));
  auto const challenge = client_receive();
  return stun_auth_long_term_client_check(client, transaction,
                                          challenge.response.message,
                                          challenge.response.attributes);
}

// a 401 with `nonce` and, when it isn't empty, `list`, as an attacker or a
// broken server would hand it back
static stun_auth_verdict_t challenged_with(stun_auth_long_term_client_t *client,
                                           stun_transaction_t *transaction,
                                           stun_const_view_t nonce,
                                           stun_const_view_t list) {
  stun_attribute_t const attributes[] = {
      {.type = STUN_ATTRIBUTE_ERROR_CODE,
       .error_code = STUN_ERROR_CODE_UNAUTHENTICATED},
      {.type = STUN_ATTRIBUTE_REALM, .realm = REALM},
      {.type = STUN_ATTRIBUTE_NONCE, .nonce = nonce},
      {.type = STUN_ATTRIBUTE_PASSWORD_ALGORITHMS, .password_algorithms = list},
  };
  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b = body(&answer, list.size > 0 ? 4 : 3, attributes);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_agent_error_response(
                                        server_agent, &answer, &last_request,
                                        (stun_integrity_t){}, &b));
  auto const challenge = client_receive();
  return stun_auth_long_term_client_check(client, transaction,
                                          challenge.response.message,
                                          challenge.response.attributes);
}

// the key for USER under `algorithm`
static stun_const_view_t
user_key(stun_password_algorithm_t algorithm,
         uint8_t bytes[STUN_LONG_TERM_KEY_SHA256_SIZE]) {
  size_t size;
  TEST_ASSERT_EQUAL(STUN_RESULT_OK, stun_long_term_key(algorithm, USER, REALM,
                                                       PASSWORD, bytes, &size));
  return (stun_const_view_t){.size = size, .data = bytes};
}

// the server's success to the last request, signed with `key` and
// `algorithms`, back on the client
static stun_auth_verdict_t answered_with(stun_auth_long_term_client_t *client,
                                         stun_transaction_t *transaction,
                                         stun_const_view_t key,
                                         uint8_t algorithms) {
  init(&answer, answer_bytes, sizeof(answer_bytes));
  auto b = body(&answer, 0, nullptr);
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_agent_success_response(
          server_agent, &answer, &last_request,
          (stun_integrity_t){.key = key, .algorithms = algorithms}, &b));
  auto const success = client_receive();
  return stun_auth_long_term_client_check(client, transaction,
                                          success.response.message,
                                          success.response.attributes);
}

// the handshake with `server`, up to the server verifying the signed
// retry, which used `expected` to derive its key
static stun_const_view_t
handshake_with(stun_auth_long_term_server_t const *server,
               stun_auth_long_term_client_t *client,
               stun_password_algorithm_t expected,
               uint8_t key_bytes[STUN_LONG_TERM_KEY_SHA256_SIZE]) {
  send_through(client, &first);
  TEST_ASSERT_EQUAL(STUN_AUTH_RETRY, challenged_by(server, client, &first));
  // an entry for each algorithm offered
  size_t const offered = (size_t)__builtin_popcount(server->algorithms) * 4;
  TEST_ASSERT_EQUAL_size_t(offered, client->algorithms_size);

  auto const request = send_through(client, &first);
  auto const message = request.request.message;
  TEST_ASSERT_TRUE(
      stun_message_has(&message, STUN_ATTRIBUTE_PASSWORD_ALGORITHMS));
  TEST_ASSERT_TRUE(
      stun_message_has(&message, STUN_ATTRIBUTE_PASSWORD_ALGORITHM));
  TEST_ASSERT_TRUE(
      stun_message_has(&message, STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256));
  TEST_ASSERT_FALSE(
      stun_message_has(&message, STUN_ATTRIBUTE_MESSAGE_INTEGRITY));

  stun_const_view_t const key = user_key(expected, key_bytes);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    stun_auth_long_term_server_check(
                        server, request.request.attributes, giving(key), NOW,
                        checked_key, &checked));
  TEST_ASSERT_EQUAL_UINT16(expected, looked.algorithm);
  TEST_ASSERT_EQUAL(STUN_INTEGRITY_SHA256, checked.algorithms);
  return key;
}

static void test_long_term_sha256_handshake() {
  begin();

  stun_auth_long_term_client_t client = make_client();
  uint8_t key_bytes[STUN_LONG_TERM_KEY_SHA256_SIZE];
  auto const key = handshake_with(&OFFERING, &client,
                                  STUN_PASSWORD_ALGORITHM_SHA256, key_bytes);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    answered_with(&client, &first, key, STUN_INTEGRITY_SHA256));

  end();
}

static void test_long_term_md5_with_algorithms() {
  begin();

  // MD5 the only one offered: an MD5 key, signed with
  // MESSAGE-INTEGRITY-SHA256 all the same
  stun_auth_long_term_client_t client = make_client();
  uint8_t key_bytes[STUN_LONG_TERM_KEY_SHA256_SIZE];
  auto const key = handshake_with(&MD5_ONLY, &client,
                                  STUN_PASSWORD_ALGORITHM_MD5, key_bytes);
  TEST_ASSERT_EQUAL_size_t(STUN_LONG_TERM_KEY_MD5_SIZE, key.size);
  TEST_ASSERT_EQUAL(STUN_AUTH_VERIFIED,
                    answered_with(&client, &first, key, STUN_INTEGRITY_SHA256));

  end();
}

static void test_long_term_answer_in_other_attribute() {
  // the right key, but MESSAGE-INTEGRITY, or both, to a SHA-256 request
  uint8_t const others[] = {STUN_INTEGRITY_SHA1,
                            STUN_INTEGRITY_SHA1 | STUN_INTEGRITY_SHA256};
  for (size_t i = 0; i < sizeof(others); ++i) {
    begin();

    stun_auth_long_term_client_t client = make_client();
    uint8_t key_bytes[STUN_LONG_TERM_KEY_SHA256_SIZE];
    auto const key = handshake_with(&OFFERING, &client,
                                    STUN_PASSWORD_ALGORITHM_SHA256, key_bytes);
    TEST_ASSERT_EQUAL(STUN_AUTH_UNVERIFIED,
                      answered_with(&client, &first, key, others[i]));

    end();
  }
}

static void test_long_term_stripped_list_refused() {
  begin();

  // a nonce whose cookie says there was a list, the list gone
  stun_auth_long_term_client_t client = make_client();
  send_through(&client, &first);

  uint8_t const list_bytes[] = {0, 2, 0, 0, 0, 1, 0, 0};
  stun_const_view_t const list = {.size = sizeof(list_bytes),
                                  .data = list_bytes};
  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_view_t const out = {.size = sizeof(nonce_bytes), .data = nonce_bytes};
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_auth_nonce_make(SECRET, list, NOW + LIFETIME, RNG, out));
  stun_const_view_t const nonce = {.size = sizeof(nonce_bytes),
                                   .data = nonce_bytes};

  TEST_ASSERT_EQUAL(STUN_AUTH_UNAUTHENTICATED,
                    challenged_with(&client, &first, nonce, EMPTY));
  TEST_ASSERT_EQUAL_size_t(0, client.realm_size);

  end();
}

static void test_long_term_unsupported_list_refused() {
  begin();

  stun_auth_long_term_client_t client = make_client();
  send_through(&client, &first);

  // only an algorithm this client can't derive with
  uint8_t const list_bytes[] = {0x12, 0x34, 0, 0};
  stun_const_view_t const list = {.size = sizeof(list_bytes),
                                  .data = list_bytes};
  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  stun_view_t const out = {.size = sizeof(nonce_bytes), .data = nonce_bytes};
  TEST_ASSERT_EQUAL(
      STUN_RESULT_OK,
      stun_auth_nonce_make(SECRET, list, NOW + LIFETIME, RNG, out));

  TEST_ASSERT_EQUAL(
      STUN_AUTH_UNAUTHENTICATED,
      challenged_with(
          &client, &first,
          (stun_const_view_t){.size = sizeof(nonce_bytes), .data = nonce_bytes},
          list));

  end();
}

static void test_long_term_username_anonymity_refused() {
  begin();

  stun_auth_long_term_client_t client = make_client();
  send_through(&client, &first);

  // bits 0 and 1: password algorithms and username anonymity
  uint8_t const nonce_bytes[] = "obMatJos2wAAAsomething";
  uint8_t const list_bytes[] = {0, 2, 0, 0};
  TEST_ASSERT_EQUAL(
      STUN_AUTH_UNAUTHENTICATED,
      challenged_with(
          &client, &first,
          (stun_const_view_t){.size = sizeof(nonce_bytes) - 1,
                              .data = nonce_bytes},
          (stun_const_view_t){.size = sizeof(list_bytes), .data = list_bytes}));

  end();
}

static void test_long_term_list_no_space() {
  begin();

  // room for one entry, and the server lists two
  stun_auth_long_term_client_t client = make_client();
  client.learned.size = REALM.size + STUN_AUTH_NONCE_SIZE + 4;
  send_through(&client, &first);
  TEST_ASSERT_EQUAL(STUN_AUTH_NO_SPACE,
                    challenged_by(&OFFERING, &client, &first));
  TEST_ASSERT_EQUAL_size_t(0, client.realm_size);
  TEST_ASSERT_EQUAL_size_t(0, client.algorithms_size);

  end();
}

void long_term_client_tests() {
  RUN_TEST(test_long_term_handshake);
  RUN_TEST(test_long_term_challenge_unchanged);
  RUN_TEST(test_long_term_no_space);
  RUN_TEST(test_long_term_two_in_flight);
  RUN_TEST(test_long_term_two_bare_in_flight);
  RUN_TEST(test_long_term_wrong_password);
  RUN_TEST(test_long_term_empty_challenge);
  RUN_TEST(test_long_term_stale_repeat);
  RUN_TEST(test_long_term_new_realm);
  RUN_TEST(test_long_term_unsigned_answer);
  RUN_TEST(test_long_term_bad_request);
  RUN_TEST(test_long_term_empty_password);
  RUN_TEST(test_long_term_answer_walked_iterator);
  RUN_TEST(test_long_term_sha256_handshake);
  RUN_TEST(test_long_term_md5_with_algorithms);
  RUN_TEST(test_long_term_answer_in_other_attribute);
  RUN_TEST(test_long_term_stripped_list_refused);
  RUN_TEST(test_long_term_unsupported_list_refused);
  RUN_TEST(test_long_term_username_anonymity_refused);
  RUN_TEST(test_long_term_list_no_space);
}
