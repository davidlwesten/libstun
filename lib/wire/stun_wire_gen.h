/* Generated from stun.pkt -- do not edit. */
#ifndef STUN_WIRE_GEN_H
#define STUN_WIRE_GEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    STUN_WIRE_OK = 0,
    /* decode: malformed or truncated input;
     * encode: unencodable input (unknown tag, value too wide for its field,
     *         NUL in cstr, message over its declared maximum size) */
    STUN_WIRE_INVALID,
    /* encode: output buffer too small */
    STUN_WIRE_NOSPACE,
} stun_wire_status;

/* Constants from stun.pkt. */
constexpr uint32_t STUN_WIRE_MAGIC_COOKIE = 0x2112A442;

/* enum Method : u16 */
enum stun_wire_method : uint16_t {
    STUN_WIRE_METHOD_BINDING = 1,
};

/* enum AttributeType : u16 */
enum stun_wire_attribute_type : uint16_t {
    STUN_WIRE_ATTRIBUTE_TYPE_MAPPED_ADDRESS           = 1,
    STUN_WIRE_ATTRIBUTE_TYPE_USERNAME                 = 6,
    STUN_WIRE_ATTRIBUTE_TYPE_MESSAGE_INTEGRITY        = 8,
    STUN_WIRE_ATTRIBUTE_TYPE_ERROR_CODE               = 9,
    STUN_WIRE_ATTRIBUTE_TYPE_UNKNOWN_ATTRIBUTES       = 10,
    STUN_WIRE_ATTRIBUTE_TYPE_REALM                    = 20,
    STUN_WIRE_ATTRIBUTE_TYPE_NONCE                    = 21,
    STUN_WIRE_ATTRIBUTE_TYPE_MESSAGE_INTEGRITY_SHA256 = 28,
    STUN_WIRE_ATTRIBUTE_TYPE_PASSWORD_ALGORITHM       = 29,
    STUN_WIRE_ATTRIBUTE_TYPE_XOR_MAPPED_ADDRESS       = 32,
    STUN_WIRE_ATTRIBUTE_TYPE_PASSWORD_ALGORITHMS      = 32770,
    STUN_WIRE_ATTRIBUTE_TYPE_ALTERNATE_DOMAIN         = 32771,
    STUN_WIRE_ATTRIBUTE_TYPE_SOFTWARE                 = 32802,
    STUN_WIRE_ATTRIBUTE_TYPE_ALTERNATE_SERVER         = 32803,
    STUN_WIRE_ATTRIBUTE_TYPE_FINGERPRINT              = 32808,
};

/* enum Family : u8 */
enum stun_wire_family : uint8_t {
    STUN_WIRE_FAMILY_IPV4 = 1,
    STUN_WIRE_FAMILY_IPV6 = 2,
};

/* u8[..] and u8[len]: points into the buffer. */
struct stun_wire_bytes {
    const uint8_t *ptr;
    size_t len;
};

/* message Header {
 *     zero: u2 = 0;
 *     method_high: u5;
 *     class_high: u1;
 *     method_mid: u3;
 *     class_low: u1;
 *     method_low: u4;
 *     length: u16;
 *     cookie: u32 = 0x2112a442;
 *     transaction_id: u8[12];
 * } */
struct stun_wire_header {
    uint8_t method_high;
    uint8_t class_high;
    uint8_t method_mid;
    uint8_t class_low;
    uint8_t method_low;
    uint16_t length;
    uint8_t transaction_id[12];
};

/* Size limits of an encoded Header, in bytes. */
constexpr size_t STUN_WIRE_HEADER_MIN_SIZE = 20;
constexpr size_t STUN_WIRE_HEADER_MAX_SIZE = 20;

/* struct Attribute { type: u16; length: u16; value: u8[length] pad 4; } */
struct stun_wire_attribute {
    uint16_t type;
    struct stun_wire_bytes value;
};

/* Attribute[..]
 * decode: raw/raw_len cover the validated wire bytes; walk them with
 *         stun_wire_attribute_iter. items is NULL.
 * encode: if items is non-NULL, the count entries are written;
 *         otherwise raw is copied as-is (so decode -> encode round-trips). */
struct stun_wire_attribute_list {
    const uint8_t *raw;
    size_t raw_len;
    const struct stun_wire_attribute *items;
    size_t count;
};

struct stun_wire_attribute_iter {
    const uint8_t *pos;
    const uint8_t *end;
};

/* message Message {
 *     zero: u2 = 0;
 *     method_high: u5;
 *     class_high: u1;
 *     method_mid: u3;
 *     class_low: u1;
 *     method_low: u4;
 *     length: u16;
 *     cookie: u32 = 0x2112a442;
 *     transaction_id: u8[12];
 *     attributes: Attribute[length];
 * } */
struct stun_wire_message {
    uint8_t method_high;
    uint8_t class_high;
    uint8_t method_mid;
    uint8_t class_low;
    uint8_t method_low;
    uint8_t transaction_id[12];
    struct stun_wire_attribute_list attributes;
};

/* Size limits of an encoded Message, in bytes. */
constexpr size_t STUN_WIRE_MESSAGE_MIN_SIZE = 20;
constexpr size_t STUN_WIRE_MESSAGE_MAX_SIZE = 65555;

/* struct Ipv4 { addr: u8[4]; } */
struct stun_wire_ipv4 {
    uint8_t addr[4];
};

/* struct Ipv6 { addr: u8[16]; } */
struct stun_wire_ipv6 {
    uint8_t addr[16];
};

/* message Address {
 *     _: u8;
 *     family: Family;
 *     port: u16;
 *     address: switch (family) { ... };
 * } */
struct stun_wire_address {
    enum stun_wire_family family;  /* selects address */
    uint16_t port;
    union {
        struct stun_wire_ipv4 ipv4;  /* IPV4 */
        struct stun_wire_ipv6 ipv6;  /* IPV6 */
    } address;
};

/* Size limits of an encoded Address, in bytes. */
constexpr size_t STUN_WIRE_ADDRESS_MIN_SIZE = 8;
constexpr size_t STUN_WIRE_ADDRESS_MAX_SIZE = 20;

/* message Fingerprint { crc: u32; } */
struct stun_wire_fingerprint {
    uint32_t crc;
};

/* Size limits of an encoded Fingerprint, in bytes. */
constexpr size_t STUN_WIRE_FINGERPRINT_MIN_SIZE = 4;
constexpr size_t STUN_WIRE_FINGERPRINT_MAX_SIZE = 4;

/* message ErrorCode { _: u21; class: u3; number: u8; reason: u8[..]; } */
struct stun_wire_error_code {
    uint8_t class;
    uint8_t number;
    struct stun_wire_bytes reason;
};

/* Size limits of an encoded ErrorCode, in bytes. */
constexpr size_t STUN_WIRE_ERROR_CODE_MIN_SIZE = 4;

/* message Software max 763 { description: u8[..]; } */
struct stun_wire_software {
    struct stun_wire_bytes description;
};

/* Size limits of an encoded Software, in bytes. Decode and encode
 * reject a Software larger than STUN_WIRE_SOFTWARE_MAX_SIZE. */
constexpr size_t STUN_WIRE_SOFTWARE_MIN_SIZE = 0;
constexpr size_t STUN_WIRE_SOFTWARE_MAX_SIZE = 763;

/* message Username max 508 { name: u8[..]; } */
struct stun_wire_username {
    struct stun_wire_bytes name;
};

/* Size limits of an encoded Username, in bytes. Decode and encode
 * reject a Username larger than STUN_WIRE_USERNAME_MAX_SIZE. */
constexpr size_t STUN_WIRE_USERNAME_MIN_SIZE = 0;
constexpr size_t STUN_WIRE_USERNAME_MAX_SIZE = 508;

/* message Realm max 763 { name: u8[..]; } */
struct stun_wire_realm {
    struct stun_wire_bytes name;
};

/* Size limits of an encoded Realm, in bytes. Decode and encode
 * reject a Realm larger than STUN_WIRE_REALM_MAX_SIZE. */
constexpr size_t STUN_WIRE_REALM_MIN_SIZE = 0;
constexpr size_t STUN_WIRE_REALM_MAX_SIZE = 763;

/* message Nonce max 763 { value: u8[..]; } */
struct stun_wire_nonce {
    struct stun_wire_bytes value;
};

/* Size limits of an encoded Nonce, in bytes. Decode and encode
 * reject a Nonce larger than STUN_WIRE_NONCE_MAX_SIZE. */
constexpr size_t STUN_WIRE_NONCE_MIN_SIZE = 0;
constexpr size_t STUN_WIRE_NONCE_MAX_SIZE = 763;

/* message AlternateDomain max 255 { name: u8[..]; } */
struct stun_wire_alternate_domain {
    struct stun_wire_bytes name;
};

/* Size limits of an encoded AlternateDomain, in bytes. Decode and encode
 * reject a AlternateDomain larger than STUN_WIRE_ALTERNATE_DOMAIN_MAX_SIZE. */
constexpr size_t STUN_WIRE_ALTERNATE_DOMAIN_MIN_SIZE = 0;
constexpr size_t STUN_WIRE_ALTERNATE_DOMAIN_MAX_SIZE = 255;

/* message UnknownAttributes { types: u16[..]; } */
struct stun_wire_unknown_attributes {
    struct stun_wire_bytes types;
};

/* Size limits of an encoded UnknownAttributes, in bytes. */
constexpr size_t STUN_WIRE_UNKNOWN_ATTRIBUTES_MIN_SIZE = 0;

/* struct PasswordAlgorithmEntry {
 *     algorithm: u16;
 *     length: u16;
 *     parameters: u8[length] pad 4;
 * } */
struct stun_wire_password_algorithm_entry {
    uint16_t algorithm;
    struct stun_wire_bytes parameters;
};

/* PasswordAlgorithmEntry[..]
 * decode: raw/raw_len cover the validated wire bytes; walk them with
 *         stun_wire_password_algorithm_entry_iter. items is NULL.
 * encode: if items is non-NULL, the count entries are written;
 *         otherwise raw is copied as-is (so decode -> encode round-trips). */
struct stun_wire_password_algorithm_entry_list {
    const uint8_t *raw;
    size_t raw_len;
    const struct stun_wire_password_algorithm_entry *items;
    size_t count;
};

struct stun_wire_password_algorithm_entry_iter {
    const uint8_t *pos;
    const uint8_t *end;
};

/* message PasswordAlgorithms { algorithms: PasswordAlgorithmEntry[..]; } */
struct stun_wire_password_algorithms {
    struct stun_wire_password_algorithm_entry_list algorithms;
};

/* Size limits of an encoded PasswordAlgorithms, in bytes. */
constexpr size_t STUN_WIRE_PASSWORD_ALGORITHMS_MIN_SIZE = 0;

/* message PasswordAlgorithm {
 *     algorithm: u16;
 *     length: u16;
 *     parameters: u8[length] pad 4;
 * } */
struct stun_wire_password_algorithm {
    uint16_t algorithm;
    struct stun_wire_bytes parameters;
};

/* Size limits of an encoded PasswordAlgorithm, in bytes. */
constexpr size_t STUN_WIRE_PASSWORD_ALGORITHM_MIN_SIZE = 4;
constexpr size_t STUN_WIRE_PASSWORD_ALGORITHM_MAX_SIZE = 65540;

/* message MessageIntegrity { hmac: u8[20]; } */
struct stun_wire_message_integrity {
    uint8_t hmac[20];
};

/* Size limits of an encoded MessageIntegrity, in bytes. */
constexpr size_t STUN_WIRE_MESSAGE_INTEGRITY_MIN_SIZE = 20;
constexpr size_t STUN_WIRE_MESSAGE_INTEGRITY_MAX_SIZE = 20;

/* message MessageIntegritySha256 { hmac: u8[32]; } */
struct stun_wire_message_integrity_sha256 {
    uint8_t hmac[32];
};

/* Size limits of an encoded MessageIntegritySha256, in bytes. */
constexpr size_t STUN_WIRE_MESSAGE_INTEGRITY_SHA256_MIN_SIZE = 32;
constexpr size_t STUN_WIRE_MESSAGE_INTEGRITY_SHA256_MAX_SIZE = 32;

/* Decode one Header. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_header_decode(struct stun_wire_header *out,
                                         const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_header_encode(const struct stun_wire_header *in,
                                         uint8_t *buf, size_t cap,
                                         size_t *written);

/* Exact number of bytes stun_wire_header_encode will write, if it succeeds. */
size_t stun_wire_header_encoded_size(const struct stun_wire_header *in);

/* Decode one Message. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_message_decode(struct stun_wire_message *out,
                                          const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_message_encode(const struct stun_wire_message *in,
                                          uint8_t *buf, size_t cap,
                                          size_t *written);

/* Exact number of bytes stun_wire_message_encode will write, if it
 * succeeds. */
size_t stun_wire_message_encoded_size(const struct stun_wire_message *in);

/* Decode one Address. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_address_decode(struct stun_wire_address *out,
                                          const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_address_encode(const struct stun_wire_address *in,
                                          uint8_t *buf, size_t cap,
                                          size_t *written);

/* Exact number of bytes stun_wire_address_encode will write, if it
 * succeeds. */
size_t stun_wire_address_encoded_size(const struct stun_wire_address *in);

/* Decode one Fingerprint. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_fingerprint_decode(
    struct stun_wire_fingerprint *out, const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_fingerprint_encode(
    const struct stun_wire_fingerprint *in, uint8_t *buf, size_t cap,
    size_t *written);

/* Exact number of bytes stun_wire_fingerprint_encode will write, if it
 * succeeds. */
size_t stun_wire_fingerprint_encoded_size(
    const struct stun_wire_fingerprint *in);

/* Decode one ErrorCode. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_error_code_decode(struct stun_wire_error_code *out,
                                             const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_error_code_encode(
    const struct stun_wire_error_code *in, uint8_t *buf, size_t cap,
    size_t *written);

/* Exact number of bytes stun_wire_error_code_encode will write, if it
 * succeeds. */
size_t stun_wire_error_code_encoded_size(
    const struct stun_wire_error_code *in);

/* Decode one Software. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_software_decode(struct stun_wire_software *out,
                                           const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_software_encode(const struct stun_wire_software *in,
                                           uint8_t *buf, size_t cap,
                                           size_t *written);

/* Exact number of bytes stun_wire_software_encode will write, if it
 * succeeds. */
size_t stun_wire_software_encoded_size(const struct stun_wire_software *in);

/* Decode one Username. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_username_decode(struct stun_wire_username *out,
                                           const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_username_encode(const struct stun_wire_username *in,
                                           uint8_t *buf, size_t cap,
                                           size_t *written);

/* Exact number of bytes stun_wire_username_encode will write, if it
 * succeeds. */
size_t stun_wire_username_encoded_size(const struct stun_wire_username *in);

/* Decode one Realm. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_realm_decode(struct stun_wire_realm *out,
                                        const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_realm_encode(const struct stun_wire_realm *in,
                                        uint8_t *buf, size_t cap,
                                        size_t *written);

/* Exact number of bytes stun_wire_realm_encode will write, if it succeeds. */
size_t stun_wire_realm_encoded_size(const struct stun_wire_realm *in);

/* Decode one Nonce. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_nonce_decode(struct stun_wire_nonce *out,
                                        const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_nonce_encode(const struct stun_wire_nonce *in,
                                        uint8_t *buf, size_t cap,
                                        size_t *written);

/* Exact number of bytes stun_wire_nonce_encode will write, if it succeeds. */
size_t stun_wire_nonce_encoded_size(const struct stun_wire_nonce *in);

/* Decode one AlternateDomain. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_alternate_domain_decode(
    struct stun_wire_alternate_domain *out, const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_alternate_domain_encode(
    const struct stun_wire_alternate_domain *in, uint8_t *buf, size_t cap,
    size_t *written);

/* Exact number of bytes stun_wire_alternate_domain_encode will write, if it
 * succeeds. */
size_t stun_wire_alternate_domain_encoded_size(
    const struct stun_wire_alternate_domain *in);

/* Decode one UnknownAttributes. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_unknown_attributes_decode(
    struct stun_wire_unknown_attributes *out, const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_unknown_attributes_encode(
    const struct stun_wire_unknown_attributes *in, uint8_t *buf, size_t cap,
    size_t *written);

/* Exact number of bytes stun_wire_unknown_attributes_encode will write, if it
 * succeeds. */
size_t stun_wire_unknown_attributes_encoded_size(
    const struct stun_wire_unknown_attributes *in);

/* Decode one PasswordAlgorithms. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_password_algorithms_decode(
    struct stun_wire_password_algorithms *out, const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_password_algorithms_encode(
    const struct stun_wire_password_algorithms *in, uint8_t *buf, size_t cap,
    size_t *written);

/* Exact number of bytes stun_wire_password_algorithms_encode will write, if it
 * succeeds. */
size_t stun_wire_password_algorithms_encoded_size(
    const struct stun_wire_password_algorithms *in);

/* Decode one PasswordAlgorithm. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_password_algorithm_decode(
    struct stun_wire_password_algorithm *out, const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_password_algorithm_encode(
    const struct stun_wire_password_algorithm *in, uint8_t *buf, size_t cap,
    size_t *written);

/* Exact number of bytes stun_wire_password_algorithm_encode will write, if it
 * succeeds. */
size_t stun_wire_password_algorithm_encoded_size(
    const struct stun_wire_password_algorithm *in);

/* Decode one MessageIntegrity. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_message_integrity_decode(
    struct stun_wire_message_integrity *out, const uint8_t *buf, size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_message_integrity_encode(
    const struct stun_wire_message_integrity *in, uint8_t *buf, size_t cap,
    size_t *written);

/* Exact number of bytes stun_wire_message_integrity_encode will write, if it
 * succeeds. */
size_t stun_wire_message_integrity_encoded_size(
    const struct stun_wire_message_integrity *in);

/* Decode one MessageIntegritySha256. Views in *out borrow buf: keep buf alive and
 * unchanged while using them. */
stun_wire_status stun_wire_message_integrity_sha256_decode(
    struct stun_wire_message_integrity_sha256 *out, const uint8_t *buf,
    size_t len);

/* Encode into buf[0..cap). On STUN_WIRE_OK, *written is the encoded length.
 * Views in *in must not overlap buf. */
stun_wire_status stun_wire_message_integrity_sha256_encode(
    const struct stun_wire_message_integrity_sha256 *in, uint8_t *buf,
    size_t cap, size_t *written);

/* Exact number of bytes stun_wire_message_integrity_sha256_encode will write,
 * if it succeeds. */
size_t stun_wire_message_integrity_sha256_encoded_size(
    const struct stun_wire_message_integrity_sha256 *in);

/* Iterate a decoded Attribute[..]. Decode already validated it,
 * so next() only returns false at the end. */
void stun_wire_attribute_iter_init(
    struct stun_wire_attribute_iter *it,
    const struct stun_wire_attribute_list *list);
bool stun_wire_attribute_iter_next(struct stun_wire_attribute_iter *it,
                                   struct stun_wire_attribute *out);

/* Iterate a decoded PasswordAlgorithmEntry[..]. Decode already validated it,
 * so next() only returns false at the end. */
void stun_wire_password_algorithm_entry_iter_init(
    struct stun_wire_password_algorithm_entry_iter *it,
    const struct stun_wire_password_algorithm_entry_list *list);
bool stun_wire_password_algorithm_entry_iter_next(
    struct stun_wire_password_algorithm_entry_iter *it,
    struct stun_wire_password_algorithm_entry *out);

#endif
