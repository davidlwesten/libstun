#pragma once

#include "attribute.h"
#include "stun_wire_gen.h"
#include "view.h"

typedef struct stun_wire_attribute stun_wire_attribute_t;

// The attributes we know, one file each. Their parsers fill in the rows of
// the table in attribute.c, and get the reader still at their attribute.

// what reading an attribute gives when the message breaks a rule
static constexpr stun_attribute_read_result_t STUN_INVALID_READ_RESULT = {
    .status = STUN_ATTRIBUTE_READ_INVALID,
};

/**
 * @brief What writing an attribute's value gives
 *
 * The same shape as the read results, with the value's size in place of the
 * value.
 */
typedef struct stun_attribute_write_result {
  stun_wire_status status;
  /// For STUN_WIRE_OK, the value's size without its header or padding
  size_t written;
} stun_attribute_write_result_t;

/**
 * @brief Parse an ERROR-CODE
 */
stun_attribute_read_result_t
stun_attribute_parse_error_code(stun_wire_attribute_t const *attribute,
                                stun_attribute_reader_t const *reader);

/**
 * @brief Build an ERROR-CODE's value, without its attribute header or padding
 *
 * The code is class * 100 + number; codes outside 300 to 699 can't be built.
 * RFC 8489's recommended reason phrase goes out for the codes stun.h lists,
 * none for others.
 *
 * @param[in]  code The error code
 * @param[out] out  Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the code is outside 300 to 699,
 *          or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t stun_attribute_build_error_code(uint16_t code,
                                                              stun_view_t out);

/**
 * @brief Parse a MAPPED-ADDRESS
 */
stun_attribute_read_result_t
stun_attribute_parse_mapped_address(stun_wire_attribute_t const *attribute,
                                    stun_attribute_reader_t const *reader);

/**
 * @brief Parse an XOR-MAPPED-ADDRESS, which the transaction ID in the
 *        header partly hides
 */
stun_attribute_read_result_t
stun_attribute_parse_xor_mapped_address(stun_wire_attribute_t const *attribute,
                                        stun_attribute_reader_t const *reader);

/**
 * @brief Build an XOR-MAPPED-ADDRESS's value, which the message's transaction
 *        ID partly hides
 *
 * An IPv4-mapped address goes out as IPv4, any other as IPv6.
 *
 * @param[in]  address        The mapped address and port
 * @param[in]  transaction_id The transaction ID of the message it goes into
 * @param[out] out            Where the value goes
 *
 * @returns STUN_WIRE_OK, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t stun_attribute_build_xor_mapped_address(
    stun_socket_address_t const *address,
    stun_transaction_id_t const *transaction_id,
    stun_view_t out);

/**
 * @brief Parse a SOFTWARE
 */
stun_attribute_read_result_t
stun_attribute_parse_software(stun_wire_attribute_t const *attribute,
                              stun_attribute_reader_t const *reader);

/**
 * @brief Build a SOFTWARE's value, without its attribute header or padding
 *
 * @param[in]  value The description bytes
 * @param[out] out   Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the value is longer than the
 *          parser accepts, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_software(stun_const_view_t value, stun_view_t out);

/**
 * @brief Parse a USERNAME
 */
stun_attribute_read_result_t
stun_attribute_parse_username(stun_wire_attribute_t const *attribute,
                              stun_attribute_reader_t const *reader);

/**
 * @brief Build a USERNAME's value, without its attribute header or padding
 *
 * @param[in]  value The name bytes
 * @param[out] out   Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the value is longer than the
 *          parser accepts, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_username(stun_const_view_t value, stun_view_t out);

/**
 * @brief Parse a REALM
 */
stun_attribute_read_result_t
stun_attribute_parse_realm(stun_wire_attribute_t const *attribute,
                           stun_attribute_reader_t const *reader);

/**
 * @brief Build a REALM's value, without its attribute header or padding
 *
 * @param[in]  value The realm bytes
 * @param[out] out   Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the value is longer than the
 *          parser accepts, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_realm(stun_const_view_t value, stun_view_t out);

/**
 * @brief Parse a NONCE
 */
stun_attribute_read_result_t
stun_attribute_parse_nonce(stun_wire_attribute_t const *attribute,
                           stun_attribute_reader_t const *reader);

/**
 * @brief Build a NONCE's value, without its attribute header or padding
 *
 * @param[in]  value The nonce bytes
 * @param[out] out   Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the value is longer than the
 *          parser accepts, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_nonce(stun_const_view_t value, stun_view_t out);

/**
 * @brief Parse a UNKNOWN-ATTRIBUTES
 *
 * A longer list keeps its first STUN_UNKNOWN_ATTRIBUTES_MAX types;
 * an odd length is invalid.
 */
stun_attribute_read_result_t
stun_attribute_parse_unknown_attributes(stun_wire_attribute_t const *attribute,
                                        stun_attribute_reader_t const *reader);

/**
 * @brief Build a UNKNOWN-ATTRIBUTES's value, without its attribute header or
 *        padding
 *
 * @param[in]  types The types to list
 * @param[out] out   Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if `types` has more than
 *          STUN_UNKNOWN_ATTRIBUTES_MAX types, or STUN_WIRE_NOSPACE if it
 *          doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_unknown_attributes(stun_unknown_attributes_t const *types,
                                        stun_view_t out);

/**
 * @brief Parse a MESSAGE-INTEGRITY, which covers the message up to it
 */
stun_attribute_read_result_t
stun_attribute_parse_message_integrity(stun_wire_attribute_t const *attribute,
                                       stun_attribute_reader_t const *reader);

/**
 * @brief Parse a FINGERPRINT, which has to match the message up to it
 *
 * @returns STUN_ATTRIBUTE_READ_INVALID if it doesn't
 */
stun_attribute_read_result_t
stun_attribute_parse_fingerprint(stun_wire_attribute_t const *attribute,
                                 stun_attribute_reader_t const *reader);
