#include <byo/stun/auth.h>

#include "../agent.h"
#include "../message.h"
#include "internal.h"
#include "nonce.h"

#include <assert.h>
#include <stdint.h>

// the checks read the walk of `attributes`, never the message's header
// bit: the walk is what was actually parsed, and all of it
bool stun_auth_request_username([[maybe_unused]] stun_message_t message,
                                stun_attribute_iterator_t const *attributes,
                                stun_const_view_t *username) {
  assert(attributes);
  assert(username);

  stun_auth_found_t const found = stun_auth_collect(attributes);

  // a username to look a key up under, and something to check with it
  if (!found.has_username || !found.has_integrity) {
    return false;
  }

  *username = found.username;
  return true;
}

bool stun_auth_request_check([[maybe_unused]] stun_message_t message,
                             stun_attribute_iterator_t const *attributes,
                             stun_const_view_t key) {
  assert(attributes);

  // an empty key signs nothing, and no MESSAGE-INTEGRITY checks with it
  if (key.size == 0) {
    return false;
  }

  stun_auth_found_t const found = stun_auth_collect(attributes);

  return found.has_integrity && stun_integrity_check(&found.integrity, key);
}

stun_result_t stun_auth_server_reject(stun_agent_t *agent,
                                      stun_transaction_t *transaction,
                                      stun_message_t const *message,
                                      uint16_t error) {
  assert(agent);
  assert(transaction);
  assert(message);

  auto body = stun_message_builder_reset(transaction->message);
  stun_attribute_t const error_code = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = error,
  };
  auto const result = stun_message_builder_write(&body, &error_code);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  // unsigned: signing an answer speaks with an established identity, and
  // a rejected request established none
  return stun_agent_error_response(agent, transaction, message,
                                   (stun_const_view_t){}, &body);
}

bool stun_auth_long_term_username(stun_attribute_iterator_t const *attributes,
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
stun_auth_long_term_check(stun_auth_long_term_server_t const *server,
                          [[maybe_unused]] stun_message_t message,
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

  return STUN_AUTH_ACCEPTED;
}

stun_result_t
stun_auth_long_term_reject(stun_auth_long_term_server_t const *server,
                           stun_agent_t *agent,
                           stun_transaction_t *transaction,
                           stun_message_t const *message,
                           stun_auth_verdict_t outcome,
                           stun_time_ms_t now) {
  assert(server);
  assert(agent);
  assert(transaction);
  assert(message);

  uint16_t error;
  switch (outcome) {
  case STUN_AUTH_BAD_REQUEST:
    error = STUN_ERROR_CODE_BAD_REQUEST;
    break;
  case STUN_AUTH_UNAUTHENTICATED:
    error = STUN_ERROR_CODE_UNAUTHENTICATED;
    break;
  case STUN_AUTH_STALE_NONCE:
    error = STUN_ERROR_CODE_STALE_NONCE;
    break;
  default:
    // an accepted request is answered through the core calls, with the key
    return STUN_RESULT_INVALID;
  }

  auto body = stun_message_builder_reset(transaction->message);
  stun_attribute_t const error_code = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = error,
  };
  auto result = stun_message_builder_write(&body, &error_code);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  // unsigned: signing an answer speaks with an established identity, and
  // a rejected request established none
  if (outcome == STUN_AUTH_BAD_REQUEST) {
    return stun_agent_error_response(agent, transaction, message,
                                     (stun_const_view_t){}, &body);
  }

  // the challenge needs a nonce still good where it lands, and a server
  // with a lifetime of 0 has none to give
  if (server->lifetime == 0) {
    return STUN_RESULT_INVALID;
  }

  // a lifetime big enough to overflow the addition would ask for a nonce
  // that expires before it was issued: the horizon it reaches is as far
  // as the clock counts
  stun_time_ms_t const expiry =
      server->lifetime > UINT64_MAX - now ? UINT64_MAX : now + server->lifetime;

  uint8_t nonce_bytes[STUN_AUTH_NONCE_SIZE];
  result = stun_auth_nonce_make(
      server->secret, expiry, stun_agent_rng(agent),
      (stun_view_t){.size = sizeof(nonce_bytes), .data = nonce_bytes});
  if (result != STUN_RESULT_OK) {
    return result;
  }

  // the challenge: what to authenticate under, and a fresh NONCE to do
  // it with, good for the server's lifetime
  stun_attribute_t const realm = {
      .type = STUN_ATTRIBUTE_REALM,
      .realm = server->realm,
  };
  result = stun_message_builder_write(&body, &realm);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  stun_attribute_t const nonce = {
      .type = STUN_ATTRIBUTE_NONCE,
      .nonce = {.size = sizeof(nonce_bytes), .data = nonce_bytes},
  };
  result = stun_message_builder_write(&body, &nonce);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  return stun_agent_error_response(agent, transaction, message,
                                   (stun_const_view_t){}, &body);
}
