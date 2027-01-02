#pragma once

#include "attribute.h"
#include "stun_wire_gen.h"
#include "view.h"

typedef struct stun_wire_attribute stun_wire_attribute_t;

// The attributes we know, one file each. Their parsers and builders fill in
// the rows of the table in attribute.c, and the parsers get the reader still
// at their attribute.

// what reading an attribute gives when the message breaks a rule
static constexpr stun_attribute_read_result_t STUN_INVALID_READ_RESULT = {
    .status = STUN_ATTRIBUTE_READ_INVALID,
};

/**
 * @brief Decode a MAPPED-ADDRESS-style value, which isn't XORed
 *
 * @returns false if the value isn't an IPv4 or IPv6 address of the right
 *          length
 */
bool stun_attribute_decode_address(stun_const_view_t value,
                                   stun_socket_address_t *address);

/**
 * @brief Encode an address the way MAPPED-ADDRESS carries it, not XORed
 *
 * An IPv4-mapped address goes out as IPv4, any other as IPv6.
 *
 * @returns STUN_WIRE_OK, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_encode_address(stun_socket_address_t address, stun_view_t out);

/**
 * @brief Parse an ALTERNATE-SERVER
 */
stun_attribute_read_result_t
stun_attribute_parse_alternate_server(stun_wire_attribute_t const *attribute,
                                      stun_attribute_reader_t const *reader);

/**
 * @brief Build an ALTERNATE-SERVER's value, without its attribute header or
 *        padding
 *
 * @returns STUN_WIRE_OK, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_alternate_server(stun_attribute_t const *attribute,
                                      stun_view_t out);

/**
 * @brief Parse an ALTERNATE-DOMAIN
 */
stun_attribute_read_result_t
stun_attribute_parse_alternate_domain(stun_wire_attribute_t const *attribute,
                                      stun_attribute_reader_t const *reader);

/**
 * @brief Build an ALTERNATE-DOMAIN's value, without its attribute header or
 *        padding
 *
 * @param[in]  attribute The attribute, with its domain name's bytes
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the value is longer than the
 *          parser accepts, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_alternate_domain(stun_attribute_t const *attribute,
                                      stun_view_t out);

/**
 * @brief Parse a PASSWORD-ALGORITHMS, checking its entries frame it
 */
stun_attribute_read_result_t
stun_attribute_parse_password_algorithms(stun_wire_attribute_t const *attribute,
                                         stun_attribute_reader_t const *reader);

/**
 * @brief Build a PASSWORD-ALGORITHMS' value, without its attribute header
 *        or padding
 *
 * @param[in]  attribute The attribute, with the entries' bytes
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the entries don't frame the
 *          value, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_password_algorithms(stun_attribute_t const *attribute,
                                         stun_view_t out);

/**
 * @brief Encode a PASSWORD-ALGORITHMS value listing `algorithms`, none
 *        with parameters
 *
 * @param[in]  count      How many there are, at least one
 * @param[in]  algorithms The algorithms, in order
 * @param[out] out        Where the value goes, 4 bytes for each
 *
 * @returns The value, in `out`
 */
stun_const_view_t stun_attribute_encode_password_algorithms(
    size_t count,
    stun_password_algorithm_t const algorithms[count],
    stun_view_t out);

/**
 * @brief The first of SHA-256 and MD5 a PASSWORD-ALGORITHMS value lists
 *
 * @param[in]  value     The value, as a parse that took it left it
 * @param[out] algorithm The one found
 *
 * @returns Whether it lists either
 */
bool stun_attribute_pick_password_algorithm(
    stun_const_view_t value,
    stun_password_algorithm_t *algorithm);

/**
 * @brief Parse a PASSWORD-ALGORITHM
 */
stun_attribute_read_result_t
stun_attribute_parse_password_algorithm(stun_wire_attribute_t const *attribute,
                                        stun_attribute_reader_t const *reader);

/**
 * @brief Build a PASSWORD-ALGORITHM's value, with no parameters
 *
 * @param[in]  attribute The attribute, with its algorithm
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_password_algorithm(stun_attribute_t const *attribute,
                                        stun_view_t out);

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
 * @param[in]  attribute The ERROR-CODE, whose `error_code` is the code
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the code is outside 300 to 699,
 *          or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_error_code(stun_attribute_t const *attribute,
                                stun_view_t out);

/**
 * @brief Parse a MAPPED-ADDRESS
 */
stun_attribute_read_result_t
stun_attribute_parse_mapped_address(stun_wire_attribute_t const *attribute,
                                    stun_attribute_reader_t const *reader);

/**
 * @brief Build a MAPPED-ADDRESS's value, without its attribute header or
 *        padding
 *
 * @returns STUN_WIRE_OK, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_mapped_address(stun_attribute_t const *attribute,
                                    stun_view_t out);

/**
 * @brief Parse an XOR-MAPPED-ADDRESS, keeping its value in wire form
 */
stun_attribute_read_result_t
stun_attribute_parse_xor_mapped_address(stun_wire_attribute_t const *attribute,
                                        stun_attribute_reader_t const *reader);

/**
 * @brief Build an XOR-MAPPED-ADDRESS's value, without its attribute header
 *        or padding
 *
 * @param[in]  attribute The XOR-MAPPED-ADDRESS, its value in wire form as
 *                       stun_xor_address_encode makes it
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the family is neither IPv4
 *          nor IPv6, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_xor_mapped_address(stun_attribute_t const *attribute,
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
 * @param[in]  attribute The attribute, with its description bytes
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the value is longer than the
 *          parser accepts, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_software(stun_attribute_t const *attribute,
                              stun_view_t out);

/**
 * @brief Parse a USERNAME
 */
stun_attribute_read_result_t
stun_attribute_parse_username(stun_wire_attribute_t const *attribute,
                              stun_attribute_reader_t const *reader);

/**
 * @brief Build a USERNAME's value, without its attribute header or padding
 *
 * @param[in]  attribute The attribute, with its name bytes
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the value is longer than the
 *          parser accepts, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_username(stun_attribute_t const *attribute,
                              stun_view_t out);

/**
 * @brief Parse a REALM
 */
stun_attribute_read_result_t
stun_attribute_parse_realm(stun_wire_attribute_t const *attribute,
                           stun_attribute_reader_t const *reader);

/**
 * @brief Build a REALM's value, without its attribute header or padding
 *
 * @param[in]  attribute The attribute, with its realm bytes
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the value is longer than the
 *          parser accepts, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_realm(stun_attribute_t const *attribute, stun_view_t out);

/**
 * @brief Parse a NONCE
 */
stun_attribute_read_result_t
stun_attribute_parse_nonce(stun_wire_attribute_t const *attribute,
                           stun_attribute_reader_t const *reader);

/**
 * @brief Build a NONCE's value, without its attribute header or padding
 *
 * @param[in]  attribute The attribute, with its nonce bytes
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the value is longer than the
 *          parser accepts, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_nonce(stun_attribute_t const *attribute, stun_view_t out);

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
 * @param[in]  attribute The UNKNOWN-ATTRIBUTES, with the types to list
 * @param[out] out       Where the value goes
 *
 * @returns STUN_WIRE_OK, STUN_WIRE_INVALID if the attribute lists more than
 *          STUN_UNKNOWN_ATTRIBUTES_MAX types, or STUN_WIRE_NOSPACE if it
 *          doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_unknown_attributes(stun_attribute_t const *attribute,
                                        stun_view_t out);

/**
 * @brief Parse a MESSAGE-INTEGRITY, which covers the message up to it
 */
stun_attribute_read_result_t
stun_attribute_parse_message_integrity(stun_wire_attribute_t const *attribute,
                                       stun_attribute_reader_t const *reader);

/**
 * @brief Encode a MESSAGE-INTEGRITY value, the HMAC-SHA1 of the message
 *        before it
 *
 * Not in the builder's table: the value covers the message, which the
 * table's build functions don't see.
 *
 * @param[in]  covered The message up to where the attribute goes
 * @param[in]  key     The key to sign with
 * @param[out] out     Where the value goes
 *
 * @returns STUN_WIRE_OK, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_message_integrity(stun_const_view_t covered,
                                       stun_const_view_t key,
                                       stun_view_t out);

/**
 * @brief Parse a MESSAGE-INTEGRITY-SHA256, which covers the message up to it
 */
stun_attribute_read_result_t stun_attribute_parse_message_integrity_sha256(
    stun_wire_attribute_t const *attribute,
    stun_attribute_reader_t const *reader);

/**
 * @brief Encode a MESSAGE-INTEGRITY-SHA256 value, the full HMAC-SHA256 of
 *        the message before it
 *
 * Not in the builder's table, like MESSAGE-INTEGRITY's.
 *
 * @param[in]  covered The message up to where the attribute goes
 * @param[in]  key     The key to sign with
 * @param[out] out     Where the value goes
 *
 * @returns STUN_WIRE_OK, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_message_integrity_sha256(stun_const_view_t covered,
                                              stun_const_view_t key,
                                              stun_view_t out);

/**
 * @brief Parse a FINGERPRINT, which has to match the message up to it
 *
 * @returns STUN_ATTRIBUTE_READ_INVALID if it doesn't
 */
stun_attribute_read_result_t
stun_attribute_parse_fingerprint(stun_wire_attribute_t const *attribute,
                                 stun_attribute_reader_t const *reader);

/**
 * @brief Encode a FINGERPRINT value, the CRC of the message before it
 *
 * Not in the builder's table, like MESSAGE-INTEGRITY's. The header's length
 * must already count the FINGERPRINT.
 *
 * @param[in]  covered The message up to where the attribute goes
 * @param[out] out     Where the value goes
 *
 * @returns STUN_WIRE_OK, or STUN_WIRE_NOSPACE if it doesn't fit in `out`
 */
stun_attribute_write_result_t
stun_attribute_build_fingerprint(stun_const_view_t covered, stun_view_t out);
