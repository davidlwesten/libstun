#include <byo/stun/auth.h>

#include "internal.h"

#include <assert.h>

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

  stun_attribute_t const error_code = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = error,
  };

  // unsigned: signing an answer speaks with an established identity, and
  // a rejected request established none
  return stun_agent_error_response(agent, transaction, message,
                                   (stun_const_view_t){}, 1, &error_code);
}
