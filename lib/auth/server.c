#include <byo/stun/auth.h>

#include "internal.h"

#include <assert.h>

stun_auth_check_t
stun_auth_server_check(stun_auth_server_t const *server,
                       stun_message_t const *message,
                       stun_attribute_iterator_t *attributes) {
  assert(server);
  assert(server->key);
  assert(message);
  assert(attributes);

  stun_auth_found_t const found = stun_auth_collect(attributes);

  // a username to look up, and something to check
  if (!found.has_username ||
      !stun_message_has(message, STUN_ATTRIBUTE_MESSAGE_INTEGRITY)) {
    return (stun_auth_check_t){
        .reject = {.message = *message, .error = STUN_ERROR_CODE_BAD_REQUEST},
    };
  }

  stun_const_view_t const key = server->key(server->ctx, found.username);

  // an empty key signs nothing, and no MESSAGE-INTEGRITY checks with it
  if (key.size == 0 || !stun_integrity_check(&found.integrity, key)) {
    return (stun_auth_check_t){
        .reject =
            {
                .message = *message,
                .error = STUN_ERROR_CODE_UNAUTHENTICATED,
            },
    };
  }

  return (stun_auth_check_t){
      .accepted = true,
      .request =
          {
              .message = *message,
              .attributes = attributes,
              .key = key,
          },
  };
}

stun_result_t
stun_auth_server_success_response(stun_agent_t *agent,
                                  stun_transaction_t *transaction,
                                  stun_auth_request_t const *request,
                                  size_t count,
                                  stun_attribute_t const attributes[]) {
  assert(agent);
  assert(request);

  return stun_agent_success_response(agent, transaction, &request->message,
                                     request->key, count, attributes);
}

stun_result_t
stun_auth_server_error_response(stun_agent_t *agent,
                                stun_transaction_t *transaction,
                                stun_auth_request_t const *request,
                                size_t count,
                                stun_attribute_t const attributes[]) {
  assert(agent);
  assert(request);

  return stun_agent_error_response(agent, transaction, &request->message,
                                   request->key, count, attributes);
}

stun_result_t stun_auth_server_reject(stun_agent_t *agent,
                                      stun_transaction_t *transaction,
                                      stun_auth_reject_t const *reject) {
  assert(agent);
  assert(reject);

  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = reject->error,
  };

  // unsigned: signing an answer speaks with an established identity, and
  // a rejected request established none
  return stun_agent_error_response(agent, transaction, &reject->message,
                                   (stun_const_view_t){}, 1, &error);
}
