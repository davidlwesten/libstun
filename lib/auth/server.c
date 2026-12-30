#include <byo/stun/auth.h>

#include "../agent.h"
#include "internal.h"
#include "nonce.h"

#include <assert.h>
#include <stdint.h>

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

  // an empty key signs nothing, and no HMAC checks with it
  if (key.size == 0) {
    return STUN_AUTH_UNAUTHENTICATED;
  }

  // the stronger one when there are both, as RFC 8489 says, and a truncated
  // one is a usage's to allow, never ours
  if (found.has_integrity_sha256) {
    if (found.integrity_sha256.hmac.size != STUN_HMAC_SHA256_SIZE ||
        !stun_integrity_sha256_check(&found.integrity_sha256, key)) {
      return STUN_AUTH_UNAUTHENTICATED;
    }

    *integrity =
        (stun_integrity_t){.key = key, .algorithms = STUN_INTEGRITY_SHA256};
    return STUN_AUTH_VERIFIED;
  }

  if (!stun_integrity_check(&found.integrity, key)) {
    return STUN_AUTH_UNAUTHENTICATED;
  }

  *integrity =
      (stun_integrity_t){.key = key, .algorithms = STUN_INTEGRITY_SHA1};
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

stun_auth_verdict_t
stun_auth_long_term_server_check(stun_auth_long_term_server_t const *server,
                                 stun_attribute_iterator_t const *attributes,
                                 stun_const_view_t key,
                                 stun_time_ms_t now) {
  assert(server);
  assert(attributes);

  stun_auth_found_t const found = stun_auth_collect(attributes);

  // a request with nothing to check is one to challenge, not one to
  // refuse over its manners
  if (!found.has_integrity) {
    return STUN_AUTH_UNAUTHENTICATED;
  }

  // MESSAGE-INTEGRITY came, so the credentials that go with it have to:
  // without one there is nothing to have authenticated, but the request
  // is malformed, not unauthenticated
  if (!found.has_username || !found.has_realm || !found.has_nonce) {
    return STUN_AUTH_BAD_REQUEST;
  }

  // an empty key signs nothing, and no MESSAGE-INTEGRITY checks with it
  if (key.size == 0 || !stun_integrity_check(&found.integrity, key)) {
    return STUN_AUTH_UNAUTHENTICATED;
  }

  // past here the message is the server's own; a NONCE that isn't, however
  // it got that way, is one to answer with a fresh one, and a server with
  // no secret has made none for it to be
  if (!stun_auth_nonce_check(server->secret, found.nonce, server->lifetime,
                             now)) {
    return STUN_AUTH_STALE_NONCE;
  }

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

  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  auto result = stun_auth_nonce_make(
      server->secret, expiry, stun_agent_rng(agent),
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

  // unsigned, as every rejection is
  return stun_agent_error_response(agent, transaction, message,
                                   (stun_integrity_t){}, body);
}
