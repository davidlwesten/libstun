#pragma once

#include <byo/stun/auth.h>

// What the checks read of a message, collected from a copy of the
// application's iterator so its own walk still starts at the first
// attribute
typedef struct stun_auth_found {
  stun_const_view_t username;
  bool has_username;
  stun_message_integrity_t integrity;
} stun_auth_found_t;

stun_auth_found_t stun_auth_collect(stun_attribute_iterator_t const *iterator);
