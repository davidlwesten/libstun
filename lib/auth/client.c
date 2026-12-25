#include <byo/stun/auth.h>

#include "../agent.h"
#include "internal.h"

#include <assert.h>
#include <string.h>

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
    // an empty key is "don't sign" to the builder, and nothing could check
    // the request later
    return STUN_RESULT_INVALID;
  }

  stun_attribute_t const username = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = client->username,
  };

  // USERNAME first, then the caller's attributes, signed with the password
  // as the message ends
  stun_message_builder_t builder;
  auto result = stun_agent_send_start(agent, transaction, STUN_CLASS_REQUEST,
                                      method, nullptr, &builder);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  result = stun_message_builder_write(&builder, &username);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  return stun_agent_send_finish(agent, transaction, &builder, client->password,
                                STUN_TRANSPORT_RELIABLE, count, attributes);
}

stun_auth_verdict_t
stun_auth_client_response(stun_auth_client_t const *client,
                          [[maybe_unused]] stun_message_t message,
                          stun_attribute_iterator_t const *attributes) {
  assert(client);
  assert(attributes);

  // an HMAC keyed with an empty password is one anyone can compute: an
  // empty password checks nothing, whatever a response was signed with
  if (client->password.size == 0) {
    return STUN_AUTH_INTEGRITY;
  }

  stun_auth_found_t const found = stun_auth_collect(attributes);

  if (!found.has_integrity ||
      !stun_integrity_check(&found.integrity, client->password)) {
    return STUN_AUTH_INTEGRITY;
  }

  return STUN_AUTH_VERIFIED;
}

// the ERROR-CODE of an error response, 0 for anything else
static uint16_t error_code_of(stun_message_t message,
                              stun_attribute_iterator_t const *attributes) {
  if (message.message_class != STUN_CLASS_ERROR) {
    return 0;
  }

  stun_attribute_iterator_t walk = *attributes;
  for (;;) {
    auto const next = stun_attribute_next(&walk);
    if (!next.has_value) {
      return 0;
    }

    if (next.value.type == STUN_ATTRIBUTE_ERROR_CODE) {
      return next.value.error_code;
    }
  }
}

// whether a 401 changes what the request authenticated under, which is
// its realm against the request's own. The password is invisible here,
// and the nonce is salted, so a differing one says nothing a retry
// hasn't already heard: only the realm carries news
static bool realm_is_news(stun_const_view_t sent,
                          stun_auth_found_t const *challenge) {
  stun_attribute_iterator_t walk;
  if (stun_message_parse(sent, &walk).status != STUN_MESSAGE_PARSE_VALID) {
    return true; // unreadable, so give the challenge the benefit of it
  }

  for (;;) {
    auto const next = stun_attribute_next(&walk);
    if (!next.has_value) {
      return true; // no REALM: the request went out bare, news to it
    }

    if (next.value.type == STUN_ATTRIBUTE_REALM) {
      return next.value.realm.size != challenge->realm.size ||
             memcmp(next.value.realm.data, challenge->realm.data,
                    next.value.realm.size) != 0;
    }
  }
}

// the key the sent request's own credentials and the client's password
// give, true when the request was signed; false when it went out bare,
// or carried nothing to derive under, or the password is empty and the
// key one anyone can compute
static bool sent_key_of(stun_const_view_t sent,
                        stun_const_view_t password,
                        uint8_t key[static STUN_LONG_TERM_KEY_SIZE]) {
  if (password.size == 0) {
    return false;
  }

  stun_attribute_iterator_t walk;
  if (stun_message_parse(sent, &walk).status != STUN_MESSAGE_PARSE_VALID) {
    return false;
  }

  stun_const_view_t username = {.size = 0, .data = nullptr};
  stun_const_view_t realm = {.size = 0, .data = nullptr};
  bool has_username = false;
  bool has_realm = false;
  bool was_signed = false;

  for (;;) {
    auto const next = stun_attribute_next(&walk);
    if (!next.has_value) {
      break;
    }

    if (next.value.type == STUN_ATTRIBUTE_USERNAME && !has_username) {
      username = next.value.username;
      has_username = true;
    } else if (next.value.type == STUN_ATTRIBUTE_REALM && !has_realm) {
      realm = next.value.realm;
      has_realm = true;
    } else if (next.value.type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY) {
      was_signed = true;
    }
  }

  if (!was_signed || !has_username || !has_realm) {
    return false;
  }

  return stun_long_term_key(username, realm, password, key) == STUN_RESULT_OK;
}

// the NONCE the sent request carried, false when it carried none or the
// buffer can't be read
static bool sent_nonce(stun_const_view_t sent, stun_const_view_t *nonce) {
  stun_attribute_iterator_t walk;
  if (stun_message_parse(sent, &walk).status != STUN_MESSAGE_PARSE_VALID) {
    return false;
  }

  for (;;) {
    auto const next = stun_attribute_next(&walk);
    if (!next.has_value) {
      return false;
    }

    if (next.value.type == STUN_ATTRIBUTE_NONCE) {
      *nonce = next.value.nonce;
      return true;
    }
  }
}

stun_result_t
stun_auth_long_term_client_request(stun_auth_long_term_client_t const *client,
                                   stun_agent_t *agent,
                                   stun_transaction_t *transaction,
                                   stun_method_type_t method,
                                   size_t count,
                                   stun_attribute_t const attributes[]) {
  assert(client);
  assert(agent);
  assert(transaction);

  if (client->password.size == 0) {
    // an empty key is "don't sign" to the builder, and nothing could check
    // the request later
    return STUN_RESULT_INVALID;
  }

  if (client->realm_size == 0 || client->nonce_size == 0) {
    // nothing learned yet: bare, so the 401 has something to teach
    auto body = stun_message_builder_begin(transaction);
    auto const result =
        stun_message_builder_write_all(&body, count, attributes);
    if (result != STUN_RESULT_OK) {
      return result;
    }

    return stun_agent_request(agent, transaction, method, (stun_const_view_t){},
                              &body);
  }

  stun_const_view_t const realm = {
      .size = client->realm_size,
      .data = client->realm.data,
  };
  stun_const_view_t const nonce = {
      .size = client->nonce_size,
      .data = client->nonce.data,
  };

  // derived again every send, so a password fixed between retries is
  // in the next request
  uint8_t key_bytes[STUN_LONG_TERM_KEY_SIZE];
  auto const key_result =
      stun_long_term_key(client->username, realm, client->password, key_bytes);
  if (key_result != STUN_RESULT_OK) {
    return key_result;
  }
  stun_const_view_t const key = {
      .size = sizeof(key_bytes),
      .data = key_bytes,
  };

  stun_attribute_t const credentials[] = {
      {
          .type = STUN_ATTRIBUTE_USERNAME,
          .username = client->username,
      },
      {
          .type = STUN_ATTRIBUTE_REALM,
          .realm = realm,
      },
      {
          .type = STUN_ATTRIBUTE_NONCE,
          .nonce = nonce,
      },
  };

  stun_message_builder_t builder;
  auto result = stun_agent_send_start(agent, transaction, STUN_CLASS_REQUEST,
                                      method, nullptr, &builder);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  result = stun_message_builder_write_all(
      &builder, sizeof(credentials) / sizeof(credentials[0]), credentials);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  return stun_agent_send_finish(agent, transaction, &builder, key,
                                STUN_TRANSPORT_RELIABLE, count, attributes);
}

stun_auth_verdict_t stun_auth_long_term_client_response(
    stun_auth_long_term_client_t *client,
    stun_transaction_t const *transaction,
    stun_message_t message,
    stun_attribute_iterator_t const *attributes) {
  assert(client);
  assert(transaction);
  assert(attributes);

  stun_auth_found_t const found = stun_auth_collect(attributes);
  uint16_t const code = error_code_of(message, attributes);
  stun_const_view_t const sent = {
      .size = transaction->message.size,
      .data = transaction->message.data,
  };

  // the server calling the request malformed: nothing a retry could fix,
  // and nothing it taught
  if (code == STUN_ERROR_CODE_BAD_REQUEST) {
    return STUN_AUTH_BAD_REQUEST;
  }

  if (code == STUN_ERROR_CODE_UNAUTHENTICATED ||
      code == STUN_ERROR_CODE_STALE_NONCE) {
    if (!found.has_realm || found.realm.size == 0 || !found.has_nonce ||
        found.nonce.size == 0) {
      // a challenge missing its REALM or its NONCE, empty counted as
      // missing, has nothing to say: there is no starting over from it
      return STUN_AUTH_UNAUTHENTICATED;
    }

    stun_const_view_t carried = {.size = 0, .data = nullptr};

    if (code == STUN_ERROR_CODE_UNAUTHENTICATED) {
      if (!realm_is_news(sent, &found)) {
        // the same realm it just refused is refusing again: a second try
        // would only hear the same answer
        return STUN_AUTH_UNAUTHENTICATED;
      }
    } else if (sent_nonce(sent, &carried) && carried.size == found.nonce.size &&
               memcmp(carried.data, found.nonce.data, carried.size) == 0) {
      // a 438 whose nonce is the one just sent: answering with it again
      // would earn the same refusal, forever
      return STUN_AUTH_UNAUTHENTICATED;
    }

    if (found.realm.size > client->realm.size ||
        found.nonce.size > client->nonce.size) {
      // learning has to happen all at once: half a realm and a whole
      // nonce would sign nothing sensible
      return STUN_AUTH_NO_SPACE;
    }

    memcpy(client->realm.data, found.realm.data, found.realm.size);
    client->realm_size = found.realm.size;

    memcpy(client->nonce.data, found.nonce.data, found.nonce.size);
    client->nonce_size = found.nonce.size;
    return STUN_AUTH_RETRY;
  }

  // every other response is checked against the credentials the request
  // itself carried, read from the transaction's buffer: what the client
  // has learned since belongs to other requests
  uint8_t key_bytes[STUN_LONG_TERM_KEY_SIZE];
  if (!sent_key_of(sent, client->password, key_bytes)) {
    // the request went out bare: nothing signed it, nothing can check
    // the answer
    return STUN_AUTH_INTEGRITY;
  }

  stun_const_view_t const key = {
      .size = sizeof(key_bytes),
      .data = key_bytes,
  };

  if (!found.has_integrity || !stun_integrity_check(&found.integrity, key)) {
    return STUN_AUTH_INTEGRITY;
  }

  return STUN_AUTH_VERIFIED;
}
