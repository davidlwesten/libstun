#include <byo/stun/auth.h>

#include "../agent.h"
#include "internal.h"

#include <assert.h>
#include <string.h>

stun_result_t
stun_auth_short_term_client_request(stun_auth_short_term_client_t const *client,
                                    stun_agent_t *agent,
                                    stun_transaction_t *transaction,
                                    stun_method_type_t method,
                                    stun_retransmit_config_t retransmit,
                                    stun_message_builder_t *body) {
  assert(client);
  assert(agent);
  assert(transaction);
  assert(body);

  // the agent would refuse to sign too, but only after USERNAME went into
  // the body
  if (client->password.size == 0 ||
      !stun_auth_is_algorithm(client->algorithm)) {
    return STUN_RESULT_INVALID;
  }

  stun_attribute_t const username = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = client->username,
  };

  // USERNAME after the caller's attributes, signed with the password as
  // the message ends
  auto const result = stun_message_builder_write(body, &username);
  if (result != STUN_RESULT_OK) {
    return result;
  }

  stun_integrity_t const integrity = {.key = client->password,
                                      .algorithms = (uint8_t)client->algorithm};
  return stun_agent_request(agent, transaction, method, retransmit, integrity,
                            body);
}

stun_auth_verdict_t
stun_auth_short_term_client_check(stun_auth_short_term_client_t const *client,
                                  stun_attribute_iterator_t const *attributes) {
  assert(client);
  assert(attributes);

  // an HMAC keyed with an empty password is one anyone can compute: an
  // empty password checks nothing, whatever a response was signed with
  if (client->password.size == 0) {
    return STUN_AUTH_UNVERIFIED;
  }

  stun_auth_found_t const found = stun_auth_collect(attributes);

  // the answer is signed as the request was, and only so: RFC 8489's
  // server answers with the one it checked
  bool verified = false;
  switch (client->algorithm) {
  case STUN_INTEGRITY_SHA1:
    verified = found.has_integrity && !found.has_integrity_sha256 &&
               stun_integrity_check(&found.integrity, client->password);
    break;
  case STUN_INTEGRITY_SHA256:
    verified =
        found.has_integrity_sha256 && !found.has_integrity &&
        found.integrity_sha256.hmac.size == STUN_HMAC_SHA256_SIZE &&
        stun_integrity_sha256_check(&found.integrity_sha256, client->password);
    break;
  }

  return verified ? STUN_AUTH_VERIFIED : STUN_AUTH_UNVERIFIED;
}

// what the request in the transaction's buffer carried; nothing, when
// the buffer can't be read
static stun_auth_found_t sent_of(stun_transaction_t const *transaction) {
  stun_const_view_t const sent = {
      .size = transaction->message.size,
      .data = transaction->message.data,
  };

  stun_attribute_iterator_t walk;
  if (stun_message_parse(sent, &walk).status != STUN_MESSAGE_PARSE_VALID) {
    return (stun_auth_found_t){};
  }

  return stun_auth_collect(&walk);
}

static bool views_equal(stun_const_view_t a, stun_const_view_t b) {
  return a.size == b.size && memcmp(a.data, b.data, a.size) == 0;
}

stun_result_t
stun_auth_long_term_client_request(stun_auth_long_term_client_t const *client,
                                   stun_agent_t *agent,
                                   stun_transaction_t *transaction,
                                   stun_method_type_t method,
                                   stun_retransmit_config_t retransmit,
                                   stun_message_builder_t *body) {
  assert(client);
  assert(agent);
  assert(transaction);
  assert(body);

  if (client->password.size == 0) {
    // an empty key is "don't sign" to the builder, and nothing could check
    // the request later
    return STUN_RESULT_INVALID;
  }

  if (client->realm_size == 0 || client->nonce_size == 0) {
    // nothing learned yet: the body goes out as it is, so the 401 has
    // something to teach
    return stun_agent_request(agent, transaction, method, retransmit,
                              (stun_integrity_t){}, body);
  }

  stun_const_view_t const realm = {
      .size = client->realm_size,
      .data = client->realm_buffer.data,
  };
  stun_const_view_t const nonce = {
      .size = client->nonce_size,
      .data = client->nonce_buffer.data,
  };

  // derived again every send, so a password fixed between retries is
  // in the next request
  uint8_t key_bytes[STUN_LONG_TERM_KEY_SHA256_SIZE];
  size_t key_size;
  auto const key_result =
      stun_long_term_key(STUN_PASSWORD_ALGORITHM_MD5, client->username, realm,
                         client->password, key_bytes, &key_size);
  if (key_result != STUN_RESULT_OK) {
    return key_result;
  }
  stun_const_view_t const key = {
      .size = key_size,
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

  // the credentials after the caller's attributes, signed as the message
  // ends
  for (size_t i = 0; i < sizeof(credentials) / sizeof(credentials[0]); ++i) {
    auto const result = stun_message_builder_write(body, &credentials[i]);
    if (result != STUN_RESULT_OK) {
      return result;
    }
  }

  stun_integrity_t const integrity = {.key = key,
                                      .algorithms = STUN_INTEGRITY_SHA1};
  return stun_agent_request(agent, transaction, method, retransmit, integrity,
                            body);
}

stun_auth_verdict_t
stun_auth_long_term_client_check(stun_auth_long_term_client_t *client,
                                 stun_transaction_t const *transaction,
                                 stun_message_t message,
                                 stun_attribute_iterator_t const *attributes) {
  assert(client);
  assert(transaction);
  assert(attributes);

  stun_auth_found_t const found = stun_auth_collect(attributes);
  stun_auth_found_t const sent = sent_of(transaction);
  uint16_t const code =
      message.message_class == STUN_CLASS_ERROR ? found.error_code : 0;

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

    if (code == STUN_ERROR_CODE_UNAUTHENTICATED) {
      // the realm is all a 401 can change: the password is invisible
      // here, and the nonce is salted, so a fresh one says nothing
      if (sent.has_realm && views_equal(sent.realm, found.realm)) {
        // the same realm it just refused is refusing again: a second try
        // would only hear the same answer
        return STUN_AUTH_UNAUTHENTICATED;
      }
    } else if (sent.has_nonce && views_equal(sent.nonce, found.nonce)) {
      // a 438 whose nonce is the one just sent: answering with it again
      // would earn the same refusal, forever
      return STUN_AUTH_UNAUTHENTICATED;
    }

    if (found.realm.size > client->realm_buffer.size ||
        found.nonce.size > client->nonce_buffer.size) {
      // learning has to happen all at once: half a realm and a whole
      // nonce would sign nothing sensible
      return STUN_AUTH_NO_SPACE;
    }

    memcpy(client->realm_buffer.data, found.realm.data, found.realm.size);
    client->realm_size = found.realm.size;

    memcpy(client->nonce_buffer.data, found.nonce.data, found.nonce.size);
    client->nonce_size = found.nonce.size;
    return STUN_AUTH_RETRY;
  }

  // every other response is checked against the credentials the request
  // itself carried, read from the transaction's buffer: what the client
  // has learned since belongs to other requests
  if (!sent.has_integrity || !sent.has_username || !sent.has_realm) {
    // the request went out bare, or with nothing to derive under: nothing
    // can check the answer
    return STUN_AUTH_UNVERIFIED;
  }

  // an empty password derives no key: one anyone could compute
  uint8_t key_bytes[STUN_LONG_TERM_KEY_SHA256_SIZE];
  size_t key_size;
  if (stun_long_term_key(STUN_PASSWORD_ALGORITHM_MD5, sent.username, sent.realm,
                         client->password, key_bytes,
                         &key_size) != STUN_RESULT_OK) {
    return STUN_AUTH_UNVERIFIED;
  }

  stun_const_view_t const key = {
      .size = key_size,
      .data = key_bytes,
  };

  if (!found.has_integrity || !stun_integrity_check(&found.integrity, key)) {
    return STUN_AUTH_UNVERIFIED;
  }

  return STUN_AUTH_VERIFIED;
}
