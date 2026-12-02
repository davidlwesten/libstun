#pragma once

#include <stddef.h>
#include <stdint.h>

#include "attribute.h"
#include "header.h"
#include "view.h"
#include <byo/stun/stun.h>

// STUN messages (RFC 8489) and their attributes, without any state: parsing
// and checking what's received, and writing what's sent

/**
 * @brief A parsed message's attributes, which can't fail to read because
 *        parsing already checked them with stun_attribute_reader_t
 */
struct stun_attribute_iterator {
  stun_attribute_reader_t reader;
};

typedef enum stun_message_parse_status {
  /// Not a STUN message, e.g. another protocol on the same socket, or one
  /// whose FINGERPRINT doesn't match
  STUN_MESSAGE_PARSE_NOT_STUN = 0,
  /// A STUN message we can't accept, e.g. with a comprehension-required
  /// attribute we don't know, a known one that doesn't parse, or without
  /// one its class and method call for
  STUN_MESSAGE_PARSE_INVALID,
  STUN_MESSAGE_PARSE_VALID,
} stun_message_parse_status_t;

typedef struct stun_message_parse_result {
  stun_message_parse_status_t status;
  /// Unless it's STUN_MESSAGE_PARSE_NOT_STUN, e.g. to tell which transaction
  /// it belongs to
  stun_header_t header;
} stun_message_parse_result_t;

/**
 * @brief Parse a datagram as a STUN message
 *
 * Checks the framing (the zero bits, the magic cookie, and lengths that add up
 * to exactly `datagram`), then reads every attribute with
 * stun_attribute_reader_t, which checks them against its rules. Sets up
 * `attributes` to read a valid message's attributes again.
 */
stun_message_parse_result_t
stun_message_parse(const_view_t datagram,
                   stun_attribute_iterator_t *attributes);

/**
 * @brief Write a message without attributes
 *
 * @param[in] dst            At least 20 bytes
 * @param[in] message_class  The message's class
 * @param[in] method         12 bits
 * @param[in] transaction_id The message's transaction ID
 *
 * @returns The size of the message
 */
size_t stun_message_write(view_t dst,
                          stun_class_t message_class,
                          stun_method_t method,
                          stun_transaction_id_t const *transaction_id);
