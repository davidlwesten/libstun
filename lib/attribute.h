#pragma once

#include <stdint.h>

#include "view.h"
#include <byo/stun/stun.h>

// Reading a message's attributes (RFC 8489) and giving them their meaning

/**
 * @brief Reads attributes that haven't been checked yet, in the order they
 *        came in
 *
 * Parses each one, and checks the message against the rules for its
 * attributes as it goes: no attribute may fail to decode or parse, and
 * nothing may follow a FINGERPRINT. After MESSAGE-INTEGRITY it skips anything
 * but FINGERPRINT.
 *
 * This is how stun_message_parse checks a message. To read the attributes of
 * one it parsed, use its `attributes`, which can't fail.
 */
/**
 * @brief Where a reader is in the message, which decides what may come next
 */
typedef enum stun_attribute_section {
  /// Any attribute
  STUN_ATTRIBUTE_SECTION_BEFORE_INTEGRITY = 0,
  /// Only FINGERPRINT, the rest is skipped
  STUN_ATTRIBUTE_SECTION_AFTER_INTEGRITY,
  /// Nothing
  STUN_ATTRIBUTE_SECTION_AFTER_FINGERPRINT,
} stun_attribute_section_t;

typedef struct stun_attribute_reader {
  /// The message's, which parsing its attributes needs
  stun_message_t header;
  /// All of it, header included
  stun_const_view_t message;
  /// Where the next attribute starts in `message`
  size_t offset;
  stun_attribute_section_t section;
} stun_attribute_reader_t;

typedef enum stun_attribute_read_status {
  /// The message breaks one of the rules, e.g. a known attribute doesn't
  /// parse or its FINGERPRINT doesn't match
  STUN_ATTRIBUTE_READ_INVALID = 0,
  /// The next attribute was read
  STUN_ATTRIBUTE_READ_ATTRIBUTE,
  /// After the last attribute
  STUN_ATTRIBUTE_READ_END,
} stun_attribute_read_status_t;

typedef struct stun_attribute_read_result {
  stun_attribute_read_status_t status;
  /// For STUN_ATTRIBUTE_READ_ATTRIBUTE, with its value in the union if its
  /// type is listed in stun_attribute_type_t
  stun_attribute_t attribute;
} stun_attribute_read_result_t;

/**
 * @brief Start reading a message's attributes
 *
 * @param[in] header  The message's header
 * @param[in] message All of it, header included
 */
stun_attribute_reader_t stun_attribute_reader_init(stun_message_t const *header,
                                                   stun_const_view_t message);

/**
 * @brief Read the next attribute
 *
 * @param[in] reader The reader to advance
 */
stun_attribute_read_result_t
stun_attribute_reader_next(stun_attribute_reader_t *reader);
