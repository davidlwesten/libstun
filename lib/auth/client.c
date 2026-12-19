#include <byo/stun/auth.h>

#include "../agent.h"
#include "../message.h"
#include "internal.h"

#include <assert.h>

stun_result_t stun_auth_client_request(stun_auth_client_t const *client,
                                       stun_agent_t *agent,
                                       stun_transaction_t *transaction,
                                       stun_method_type_t method,
                                       size_t count,
                                       stun_attribute_t const attributes[]) {
  assert(client);
  assert(agent);
  assert(transaction);

  if (client->password.size == 0) {
    // an empty key is "don't sign" to the builder, and nothing could
    // check the request later
    return STUN_RESULT_INVALID;
  }

  stun_attribute_t const username = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = client->username,
  };

  // USERNAME first, then the caller's attributes, signed with the
  // password as the message ends
  stun_message_builder_t builder;
  auto result = stun_agent_send_start(agent, transaction, STUN_CLASS_REQUEST,
                                      method, nullptr, &builder);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  result = stun_message_builder_write_all(&builder, 1, &username);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  return stun_agent_send_finish(agent, transaction, &builder, client->password,
                                count, attributes);
}

stun_auth_verdict_t
stun_auth_client_response(stun_auth_client_t const *client,
                          stun_message_t const *message,
                          stun_attribute_iterator_t *attributes) {
  assert(client);
  assert(message);
  assert(attributes);

  // an HMAC keyed with an empty password is one anyone can compute: as
  // on the request and the server check, an empty password checks
  // nothing, so fail closed rather than take a forgery as VERIFIED
  if (client->password.size == 0) {
    return STUN_AUTH_INTEGRITY;
  }

  stun_auth_found_t const found = stun_auth_collect(attributes);

  if (stun_message_has(message, STUN_ATTRIBUTE_MESSAGE_INTEGRITY) &&
      stun_integrity_check(&found.integrity, client->password)) {
    return STUN_AUTH_VERIFIED;
  }

  // an answer that can't be trusted: whether to put the request back is
  // the application's, since only it knows the transport RFC 8489 tells
  // apart
  return STUN_AUTH_INTEGRITY;
}
