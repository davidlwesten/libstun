#pragma once

#include <byo/stun/stun.h>

// What the credential checks read of a message, collected from a copy of
// the caller's iterator so the caller's own walk still starts at the
// first attribute
typedef struct stun_auth_found {
  /// The first USERNAME, when there was one
  stun_const_view_t username;
  bool has_username;
  /// The MESSAGE-INTEGRITY, when there was one
  stun_message_integrity_t integrity;
} stun_auth_found_t;

/** @brief Read USERNAME and MESSAGE-INTEGRITY off an attribute walk */
stun_auth_found_t stun_auth_collect(stun_attribute_iterator_t const *iterator);
