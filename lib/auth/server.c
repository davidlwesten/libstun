#include <byo/stun/auth.h>

#include "../agent.h"
#include "../attributes/attributes.h"
#include "internal.h"
#include "nonce.h"

#include <assert.h>
#include <stdint.h>
#include <string.h>

// the checks read the walk of `attributes`, never the message's header
// bit: the walk is what was actually parsed, and all of it
bool stun_auth_username(stun_attribute_iterator_t const *attributes,
                        stun_const_view_t *username) {
  assert(attributes);
  assert(username);

  stun_auth_found_t const found = stun_auth_collect(attributes);

  if (!found.has_username) {
    return false;
  }

  *username = found.username;
  return true;
}

stun_auth_verdict_t
stun_auth_short_term_server_check(stun_attribute_iterator_t const *attributes,
                                  stun_const_view_t key,
                                  stun_integrity_t *integrity) {
  assert(attributes);
  assert(integrity);

  stun_auth_found_t const found = stun_auth_collect(attributes);

  if (!found.has_username ||
      (!found.has_integrity && !found.has_integrity_sha256)) {
    return STUN_AUTH_BAD_REQUEST;
  }

  if (!stun_auth_integrity_checks(&found, key)) {
    return STUN_AUTH_UNAUTHENTICATED;
  }

  *integrity = (stun_integrity_t){
      .key = key,
      .algorithms = found.has_integrity_sha256 ? STUN_INTEGRITY_SHA256
                                               : STUN_INTEGRITY_SHA1,
  };
  return STUN_AUTH_VERIFIED;
}

// an unsigned error answer: signing speaks with an established identity,
// and a rejected request established none
static stun_result_t reject(stun_agent_t *agent,
                            stun_transaction_t *transaction,
                            stun_message_builder_t *body,
                            stun_message_t const *message,
                            uint16_t error) {
  stun_attribute_t const error_code = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = error,
  };
  auto const result = stun_message_builder_write(body, &error_code);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  return stun_agent_error_response(agent, transaction, message,
                                   (stun_integrity_t){}, body);
}

stun_result_t
stun_auth_short_term_server_reject(stun_agent_t *agent,
                                   stun_transaction_t *transaction,
                                   stun_message_builder_t *body,
                                   stun_message_t const *message,
                                   stun_auth_verdict_t verdict) {
  assert(agent);
  assert(transaction);
  assert(body);
  assert(message);

  switch (verdict) {
  case STUN_AUTH_BAD_REQUEST:
    return reject(agent, transaction, body, message,
                  STUN_ERROR_CODE_BAD_REQUEST);
  case STUN_AUTH_UNAUTHENTICATED:
    return reject(agent, transaction, body, message,
                  STUN_ERROR_CODE_UNAUTHENTICATED);
  default:
    return STUN_RESULT_INVALID;
  }
}

// each bit and the algorithm it offers, in the order the list gives them
static struct {
  uint8_t bit;
  stun_password_algorithm_t algorithm;
} const OFFERS[] = {
    {STUN_AUTH_ALGORITHM_SHA256, STUN_PASSWORD_ALGORITHM_SHA256},
    {STUN_AUTH_ALGORITHM_MD5, STUN_PASSWORD_ALGORITHM_MD5},
};

static constexpr size_t OFFER_COUNT = sizeof(OFFERS) / sizeof(OFFERS[0]);

// every entry offered, none with parameters
static constexpr size_t OFFERED_SIZE =
    OFFER_COUNT * STUN_WIRE_PASSWORD_ALGORITHM_MIN_SIZE;

// the PASSWORD-ALGORITHMS value the server sends, in `out`; empty for a
// legacy server
static stun_const_view_t offered(stun_auth_long_term_server_t const *server,
                                 uint8_t out[static OFFERED_SIZE]) {
  stun_password_algorithm_t algorithms[OFFER_COUNT];
  size_t count = 0;
  for (size_t i = 0; i < OFFER_COUNT; ++i) {
    if ((server->algorithms & OFFERS[i].bit) != 0) {
      algorithms[count++] = OFFERS[i].algorithm;
    }
  }

  if (count == 0) {
    return (stun_const_view_t){.size = 0, .data = out};
  }

  return stun_attribute_encode_password_algorithms(
      count, algorithms, (stun_view_t){.size = OFFERED_SIZE, .data = out});
}

static bool offers(stun_auth_long_term_server_t const *server,
                   stun_password_algorithm_t algorithm) {
  for (size_t i = 0; i < OFFER_COUNT; ++i) {
    if (OFFERS[i].algorithm == algorithm) {
      return (server->algorithms & OFFERS[i].bit) != 0;
    }
  }

  return false;
}

// whether the request is on the RFC 8489 path rather than the legacy one:
// its NONCE offered algorithms, and it carries either attribute of them
static bool uses_password_algorithms(stun_auth_found_t const *found) {
  return (stun_auth_nonce_features(found->nonce) &
          STUN_AUTH_FEATURE_PASSWORD_ALGORITHMS) != 0 &&
         (found->has_password_algorithm || found->has_password_algorithms);
}

stun_auth_verdict_t
stun_auth_long_term_server_check(stun_auth_long_term_server_t const *server,
                                 stun_attribute_iterator_t const *attributes,
                                 stun_auth_key_lookup_t lookup,
                                 stun_time_ms_t now,
                                 uint8_t key[STUN_LONG_TERM_KEY_SHA256_SIZE],
                                 stun_integrity_t *integrity) {
  assert(server);
  assert(attributes);
  assert(lookup.fn);
  assert(integrity);

  stun_auth_found_t const found = stun_auth_collect(attributes);

  // a request with nothing to check is one to challenge, not one to
  // refuse over its manners
  if (!found.has_integrity && !found.has_integrity_sha256) {
    return STUN_AUTH_UNAUTHENTICATED;
  }

  // an integrity attribute came, so the credentials that go with it have
  // to: without one there is nothing to have authenticated, but the
  // request is malformed, not unauthenticated
  if (!found.has_username || !found.has_realm || !found.has_nonce) {
    return STUN_AUTH_BAD_REQUEST;
  }

  uint8_t offered_bytes[OFFERED_SIZE];
  stun_const_view_t const list = offered(server, offered_bytes);

  // a request with neither is a legacy client's, served as RFC 5389 has
  // it; one with either has to carry both, the list unchanged and the
  // algorithm from it, or what it was offered was tampered with
  bool const uses_algorithms = uses_password_algorithms(&found);
  if (uses_algorithms &&
      (!found.has_password_algorithm || !found.has_password_algorithms ||
       found.password_algorithms.size != list.size ||
       memcmp(found.password_algorithms.data, list.data, list.size) != 0 ||
       !offers(server, found.password_algorithm))) {
    return STUN_AUTH_BAD_REQUEST;
  }

  // the key the request's algorithm derives, MD5 for a legacy client's
  stun_password_algorithm_t const algorithm =
      uses_algorithms ? found.password_algorithm : STUN_PASSWORD_ALGORITHM_MD5;
  size_t key_size = 0;
  if (!lookup.fn(lookup.ctx, found.username, algorithm, key, &key_size)) {
    return STUN_AUTH_UNAUTHENTICATED;
  }

  assert(key_size <= STUN_LONG_TERM_KEY_SHA256_SIZE);
  stun_const_view_t const looked_up = {.size = key_size, .data = key};
  if (!stun_auth_integrity_checks(&found, looked_up)) {
    return STUN_AUTH_UNAUTHENTICATED;
  }

  // past here the message is the server's own; a NONCE that isn't, however
  // it got that way, is one to answer with a fresh one, and a server with
  // no secret has made none for it to be
  if (!stun_auth_nonce_check(server->secret, list, found.nonce,
                             server->lifetime, now)) {
    return STUN_AUTH_STALE_NONCE;
  }

  *integrity = (stun_integrity_t){
      .key = looked_up,
      .algorithms =
          uses_algorithms ? STUN_INTEGRITY_SHA256 : STUN_INTEGRITY_SHA1,
  };
  return STUN_AUTH_VERIFIED;
}

stun_result_t
stun_auth_long_term_server_reject(stun_auth_long_term_server_t const *server,
                                  stun_agent_t *agent,
                                  stun_transaction_t *transaction,
                                  stun_message_builder_t *body,
                                  stun_message_t const *message,
                                  stun_auth_verdict_t verdict,
                                  stun_time_ms_t now) {
  assert(server);
  assert(agent);
  assert(transaction);
  assert(body);
  assert(message);

  uint16_t error;
  switch (verdict) {
  case STUN_AUTH_BAD_REQUEST:
    return reject(agent, transaction, body, message,
                  STUN_ERROR_CODE_BAD_REQUEST);
  case STUN_AUTH_UNAUTHENTICATED:
    error = STUN_ERROR_CODE_UNAUTHENTICATED;
    break;
  case STUN_AUTH_STALE_NONCE:
    error = STUN_ERROR_CODE_STALE_NONCE;
    break;
  default:
    // a verified request is answered through the core calls, with the key
    return STUN_RESULT_INVALID;
  }

  // a lifetime big enough to overflow the addition would ask for a nonce
  // that expires before it was issued: the horizon it reaches is as far
  // as the clock counts
  stun_time_ms_t const expiry =
      server->lifetime > UINT64_MAX - now ? UINT64_MAX : now + server->lifetime;

  uint8_t offered_bytes[OFFERED_SIZE];
  stun_const_view_t const list = offered(server, offered_bytes);

  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  auto result = stun_auth_nonce_make(
      server->secret, list, expiry, stun_agent_rng(agent),
      (stun_view_t){.size = sizeof(nonce_bytes), .data = nonce_bytes});
  if (result != STUN_RESULT_OK) {
    return result;
  }

  stun_attribute_t const error_code = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = error,
  };
  result = stun_message_builder_write(body, &error_code);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  // the challenge: what to authenticate under, and a fresh NONCE to do
  // it with, good for the server's lifetime
  stun_attribute_t const realm = {
      .type = STUN_ATTRIBUTE_REALM,
      .realm = server->realm,
  };
  result = stun_message_builder_write(body, &realm);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  stun_attribute_t const nonce = {
      .type = STUN_ATTRIBUTE_NONCE,
      .nonce = {.size = sizeof(nonce_bytes), .data = nonce_bytes},
  };
  result = stun_message_builder_write(body, &nonce);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  if (list.size > 0) {
    stun_attribute_t const algorithms = {
        .type = STUN_ATTRIBUTE_PASSWORD_ALGORITHMS,
        .password_algorithms = list,
    };
    result = stun_message_builder_write(body, &algorithms);
    if (result != STUN_RESULT_OK) {
      return result;
    }
  }

  // unsigned, as every rejection is
  return stun_agent_error_response(agent, transaction, message,
                                   (stun_integrity_t){}, body);
}
