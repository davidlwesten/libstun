#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "attribute.h"
#include "stun_wire_gen.h"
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
  /// Not a usable message: doesn't frame, FINGERPRINT mismatch, or a known
  /// attribute that doesn't parse
  STUN_MESSAGE_PARSE_BROKEN = 0,
  STUN_MESSAGE_PARSE_VALID,
} stun_message_parse_status_t;

typedef struct stun_message_parse_result {
  stun_message_parse_status_t status;
  /// Unless it's STUN_MESSAGE_PARSE_BROKEN, e.g. to tell which transaction
  /// it belongs to
  stun_message_t header;
} stun_message_parse_result_t;

/**
 * @brief Parse a datagram as a STUN message
 *
 * Checks the framing (the zero bits, the magic cookie, and lengths that add up
 * to exactly `datagram`), then reads every attribute with
 * stun_attribute_reader_t, which checks them against its rules. Sets up
 * `attributes` to read a valid message's attributes again, and records on the
 * header which attribute types the message has and its comprehension-
 * required unknown types.
 */
stun_message_parse_result_t
stun_message_parse(stun_const_view_t datagram,
                   stun_attribute_iterator_t *attributes);

/**
 * @brief Read the header of a built STUN message's bytes
 *
 * Decodes through the generated decoder: class, method and transaction ID.
 * Returns false if the bytes are not a valid STUN message.
 */
bool stun_message_read_header(
    uint8_t const data[static STUN_WIRE_HEADER_MIN_SIZE],
    stun_message_t *out);

/**
 * @brief A message being written into a buffer that was handed over
 */
typedef struct stun_message_builder {
  /// Where the message is written
  stun_view_t buffer;
  /// How far into `buffer`, header included
  size_t size;
} stun_message_builder_t;

/** @brief The largest method value that fits in the 12-bit wire field */
static constexpr uint16_t STUN_MESSAGE_METHOD_MAX = 0xFFF;

/**
 * @brief Start writing a message, which leaves its buffer holding the header
 *
 * @param[in] buffer         At least STUN_WIRE_HEADER_MIN_SIZE (20) bytes.
 *                           More than the header's 16-bit length field can
 *                           describe is only used up to that limit
 * @param[in] message_class  The message's class
 * @param[in] method         The message's method, at most
 *                           STUN_MESSAGE_METHOD_MAX
 * @param[in] transaction_id The message's transaction ID
 */
stun_message_builder_t
stun_message_builder_begin(stun_view_t buffer,
                           stun_class_t message_class,
                           stun_method_type_t method,
                           stun_transaction_id_t const *transaction_id);

/**
 * @brief Append an attribute to the message
 *
 * The attribute goes in the order it's written, before the MESSAGE-INTEGRITY
 * and FINGERPRINT that `end` appends. Its value is borrowed for the call, and
 * must not point into the builder's buffer, since writing copies it there.
 *
 * @param[in,out] builder   The message being written
 * @param[in]     attribute The attribute to write
 *
 * @returns STUN_RESULT_OK if the attribute was written; STUN_RESULT_INVALID
 *          if its type has no build function or its value can't be built, or
 *          STUN_RESULT_NO_SPACE if it doesn't fit in the buffer. If it
 *          wasn't written the builder's size is unchanged, but bytes past
 *          the message may have been written.
 */
stun_result_t stun_message_builder_write(stun_message_builder_t *builder,
                                         stun_attribute_t const *attribute);

/**
 * @brief Append attributes to the message, in order
 *
 * As writing them one at a time with stun_message_builder_write, for a
 * caller that builds its message from more than one set of them.
 *
 * @param[in,out] builder    The message being written
 * @param[in]     count      How many attributes there are
 * @param[in]     attributes The attributes to write, read only during the
 *                           call and none allowed to point into the
 *                           builder's buffer
 *
 * @returns STUN_RESULT_OK if all were written; STUN_RESULT_INVALID if one's
 *          type has no build function or its value can't be built, or
 *          STUN_RESULT_NO_SPACE if one doesn't fit, in which case the ones
 *          before it are written
 */
stun_result_t
stun_message_builder_write_all(stun_message_builder_t *builder,
                               size_t count,
                               stun_attribute_t const attributes[]);

/**
 * @brief End a message: append its trailing attributes and set its length
 *
 * With a key, MESSAGE-INTEGRITY goes after the attributes written so far,
 * then FINGERPRINT last. The key is borrowed for the call. The builder is
 * done once this is called.
 *
 * @param[in,out] builder       The message being written
 * @param[in]     integrity_key The key to sign with, empty for no
 *                              MESSAGE-INTEGRITY
 *
 * @returns STUN_RESULT_OK if they fit, in which case `builder->size` is the
 *          message's size; STUN_RESULT_NO_SPACE if not, the builder's size
 *          unchanged
 */
stun_result_t stun_message_builder_end(stun_message_builder_t *builder,
                                       stun_const_view_t integrity_key);
