#include "internal.h"

#include "../message.h"

#include <assert.h>

stun_auth_found_t stun_auth_collect(stun_attribute_iterator_t const *iterator) {
  assert(iterator);

  stun_attribute_iterator_t copy = *iterator;
  stun_auth_found_t found = {};

  for (auto next = stun_attribute_next(&copy); next.has_value;
       next = stun_attribute_next(&copy)) {
    if (next.value.type == STUN_ATTRIBUTE_USERNAME) {
      if (!found.has_username) {
        // of a repeated attribute, RFC 8489 processes the first
        found.username = next.value.username;
        found.has_username = true;
      }
    } else if (next.value.type == STUN_ATTRIBUTE_REALM) {
      if (!found.has_realm) {
        found.realm = next.value.realm;
        found.has_realm = true;
      }
    } else if (next.value.type == STUN_ATTRIBUTE_NONCE) {
      if (!found.has_nonce) {
        found.nonce = next.value.nonce;
        found.has_nonce = true;
      }
    } else if (next.value.type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY) {
      found.integrity = next.value.message_integrity;
      found.has_integrity = true;
    } else if (next.value.type == STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256) {
      found.integrity_sha256 = next.value.message_integrity_sha256;
      found.has_integrity_sha256 = true;
    } else if (next.value.type == STUN_ATTRIBUTE_PASSWORD_ALGORITHMS) {
      if (!found.has_password_algorithms) {
        found.password_algorithms = next.value.password_algorithms;
        found.has_password_algorithms = true;
      }
    } else if (next.value.type == STUN_ATTRIBUTE_PASSWORD_ALGORITHM) {
      if (!found.has_password_algorithm) {
        found.password_algorithm = next.value.password_algorithm;
        found.has_password_algorithm = true;
      }
    } else if (next.value.type == STUN_ATTRIBUTE_ERROR_CODE) {
      if (found.error_code == 0) {
        found.error_code = next.value.error_code;
      }
    }
  }

  return found;
}

bool stun_auth_is_algorithm(stun_integrity_algorithm_t algorithm) {
  switch (algorithm) {
  case STUN_INTEGRITY_SHA1:
  case STUN_INTEGRITY_SHA256:
    return true;
  }

  return false;
}

bool stun_auth_integrity_checks(stun_auth_found_t const *found,
                                stun_const_view_t key) {
  if (key.size == 0) {
    return false;
  }

  // the stronger one when there are both, as RFC 8489 says, and a truncated
  // one is a usage's to allow, never ours
  if (found->has_integrity_sha256) {
    return found->integrity_sha256.hmac.size == STUN_HMAC_SHA256_SIZE &&
           stun_integrity_sha256_check(&found->integrity_sha256, key);
  }

  return found->has_integrity && stun_integrity_check(&found->integrity, key);
}
