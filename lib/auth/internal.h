#pragma once

#include <byo/stun/stun.h>

// What the credential checks read of a message. The iterator must not
// have been walked yet; the collection walks its own copy and leaves
// the caller's where it was
typedef struct stun_auth_found {
  /// The first USERNAME, when there was one
  stun_const_view_t username;
  bool has_username;
  /// The first REALM, when there was one
  stun_const_view_t realm;
  bool has_realm;
  /// The first NONCE, when there was one
  stun_const_view_t nonce;
  bool has_nonce;
  /// The MESSAGE-INTEGRITY, when there was one
  stun_message_integrity_t integrity;
  bool has_integrity;
  /// The MESSAGE-INTEGRITY-SHA256, when there was one
  stun_message_integrity_t integrity_sha256;
  bool has_integrity_sha256;
  /// The first ERROR-CODE, 0 when there was none
  uint16_t error_code;
} stun_auth_found_t;

/** @brief Read USERNAME, REALM, NONCE, MESSAGE-INTEGRITY,
 *         MESSAGE-INTEGRITY-SHA256 and ERROR-CODE off an attribute walk */
stun_auth_found_t stun_auth_collect(stun_attribute_iterator_t const *iterator);

/** @brief Whether `algorithm` is one of stun_integrity_algorithm_t's */
bool stun_auth_is_algorithm(stun_integrity_algorithm_t algorithm);
