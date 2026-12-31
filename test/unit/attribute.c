#include <unity.h>

#include "attribute.h"
#include "attributes/attributes.h"
#include "runner.h"
#include "samples.h"
#include "stun_wire_gen.h"

#include <string.h>

// what the last reader made reads: a header, left zeroed since the reader
// takes it from stun_message_t instead, then the attributes
static uint8_t message[1024];

// a reader for the attributes in `data`, valid until the next call
static stun_attribute_reader_t reader(stun_class_t message_class,
                                      stun_method_type_t method,
                                      size_t size,
                                      uint8_t const data[]) {
  TEST_ASSERT_LESS_OR_EQUAL(sizeof(message) - STUN_WIRE_HEADER_MIN_SIZE, size);
  memset(message, 0, STUN_WIRE_HEADER_MIN_SIZE);
  memcpy(message + STUN_WIRE_HEADER_MIN_SIZE, data, size);

  stun_message_t const header = {
      .message_class = message_class,
      .method = method,
      .transaction_id = {{TRANSACTION_ID}},
  };
  return stun_attribute_reader_init(
      &header, (stun_const_view_t){.size = STUN_WIRE_HEADER_MIN_SIZE + size,
                                   .data = message});
}

// the next attribute, which has to be there
static stun_attribute_t read_attribute(stun_attribute_reader_t *reader) {
  auto const read = stun_attribute_reader_next(reader);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_ATTRIBUTE, read.status);
  return read.attribute;
}

static void expect_unknown(stun_attribute_t attribute, uint16_t wire_type) {
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_OTHER, attribute.type);
  TEST_ASSERT_EQUAL_HEX16(wire_type, attribute.other.wire_type);
}

// how reading all of `data` ends
static stun_attribute_read_status_t read_all(stun_class_t message_class,
                                             stun_method_type_t method,
                                             size_t size,
                                             uint8_t const data[]) {
  auto it = reader(message_class, method, size, data);
  stun_attribute_read_result_t read;
  do {
    read = stun_attribute_reader_next(&it);
  } while (read.status == STUN_ATTRIBUTE_READ_ATTRIBUTE);
  return read.status;
}

// a request, which needs no attribute
static stun_attribute_read_status_t read_request(size_t size,
                                                 uint8_t const data[]) {
  return read_all(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, size, data);
}

static void test_reader_reads_in_order() {
  uint8_t const data[] = {SOFTWARE, XOR_MAPPED_ADDRESS_V4};
  auto it = reader(STUN_CLASS_SUCCESS, STUN_METHOD_BINDING, sizeof(data), data);

  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, read_attribute(&it).type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
                    read_attribute(&it).type);

  // and keeps ending
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);
}

static void test_reader_no_attributes() {
  uint8_t const data[1] = {};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END, read_request(0, data));
}

static void test_reader_rejects_bad_framing() {
  // half a header
  uint8_t const half[] = {0x80, 0x22};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(half), half));

  // a value longer than what's left
  uint8_t const long_value[] = {0x80, 0x22, 0, 8, 'a', 'b', 'c', 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(long_value), long_value));

  // without its padding
  uint8_t const unpadded[] = {0x80, 0x22, 0, 3, 'a', 'b', 'c'};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(unpadded), unpadded));

  // after a valid attribute, which comes first
  uint8_t const trailing[] = {SOFTWARE, 0x80};
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(trailing),
                   trailing);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, read_attribute(&it).type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    stun_attribute_reader_next(&it).status);
}

static void test_reader_unknown_types() {
  // every unknown type is yielded as `other` with its wire type
  uint8_t const all[] = {0x00, 0x00, 0, 0,  // lowest comprehension-required
                         0x7F, 0xFF, 0, 0,  // highest comprehension-required
                         0x80, 0x00, 0, 0,  // lowest optional
                         0xFF, 0xFF, 0, 0}; // highest optional
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(all), all);
  expect_unknown(read_attribute(&it), 0x0000);
  expect_unknown(read_attribute(&it), 0x7FFF);
  expect_unknown(read_attribute(&it), 0x8000);
  expect_unknown(read_attribute(&it), 0xFFFF);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);
}

static void test_reader_other_value() {
  // the value without its padding, pointing into the message
  uint8_t const other[] = {0x80, 0x2C, 0, 3, 'a', 'b', 'c', 0};
  auto it =
      reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(other), other);
  auto const attribute = read_attribute(&it);
  expect_unknown(attribute, 0x802C);
  TEST_ASSERT_EQUAL_size_t(3, attribute.other.value.size);
  TEST_ASSERT_EQUAL_PTR(message + STUN_WIRE_HEADER_MIN_SIZE + 4,
                        attribute.other.value.data);
}

static void test_comprehension_required() {
  TEST_ASSERT_TRUE(stun_attribute_comprehension_required(0x0000));
  TEST_ASSERT_TRUE(stun_attribute_comprehension_required(0x7FFF));
  TEST_ASSERT_FALSE(stun_attribute_comprehension_required(0x8000));
  TEST_ASSERT_FALSE(stun_attribute_comprehension_required(0xFFFF));
}

static void test_reader_accepts_any_attributes_for_any_class() {
  uint8_t const software[] = {SOFTWARE};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    read_all(STUN_CLASS_ERROR, STUN_METHOD_BINDING,
                             sizeof(software), software));
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    read_all(STUN_CLASS_SUCCESS, STUN_METHOD_BINDING,
                             sizeof(software), software));
  TEST_ASSERT_EQUAL(
      STUN_ATTRIBUTE_READ_END,
      read_all(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, 0, software));
  TEST_ASSERT_EQUAL(
      STUN_ATTRIBUTE_READ_END,
      read_all(STUN_CLASS_INDICATION, STUN_METHOD_BINDING, 0, software));
}

// the attribute in `data`, which has to parse as `type`
static stun_attribute_t
parse_one(stun_attribute_type_t type, size_t size, uint8_t const data[]) {
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, size, data);
  auto const attribute = read_attribute(&it);
  TEST_ASSERT_EQUAL(type, attribute.type);
  return attribute;
}

static void test_attribute_mapped_address_v4() {
  uint8_t const data[] = {MAPPED_ADDRESS_V4};
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_MAPPED_ADDRESS, sizeof(data), data);

  uint8_t const ip[16] = {[10] = 0xFF, 0xFF, 192, 0, 2, 1};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(ip, attribute.mapped_address.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(32853, attribute.mapped_address.port);
}

static void test_attribute_mapped_address_v6() {
  uint8_t const data[] = {MAPPED_ADDRESS_V6};
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_MAPPED_ADDRESS, sizeof(data), data);

  uint8_t const ip[16] = {0x20, 0x01, 0x0D, 0xB8, 0x12, 0x34, 0x56, 0x78,
                          0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(ip, attribute.mapped_address.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(32853, attribute.mapped_address.port);
}

static void test_attribute_mapped_address_invalid() {
  // an IPv4 address that's too short
  uint8_t const short_value[] = {0x00, 0x01, 0, 4, 0x00, 0x01, 0x80, 0x15};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(short_value), short_value));

  // a well-framed IPv4-length MAPPED-ADDRESS with an unknown family
  uint8_t const unknown_family[] = {0x00, 0x01, 0,    8,    0x00, 0x03,
                                    0x80, 0x55, 0xC0, 0x00, 0x02, 0x01};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(unknown_family), unknown_family));
}

static void test_attribute_alternate_server_v4() {
  uint8_t const data[] = {ALTERNATE_SERVER_V4};
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_ALTERNATE_SERVER, sizeof(data), data);

  uint8_t const ip[16] = {[10] = 0xFF, 0xFF, 192, 0, 2, 1};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(ip, attribute.alternate_server.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(32853, attribute.alternate_server.port);
}

static void test_attribute_alternate_server_v6() {
  uint8_t const data[] = {ALTERNATE_SERVER_V6};
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_ALTERNATE_SERVER, sizeof(data), data);

  uint8_t const ip[16] = {0x20, 0x01, 0x0D, 0xB8, 0x12, 0x34, 0x56, 0x78,
                          0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(ip, attribute.alternate_server.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(32853, attribute.alternate_server.port);
}

static void test_attribute_alternate_server_invalid() {
  // an IPv4 address that's too short
  uint8_t const short_value[] = {0x80, 0x23, 0, 4, 0x00, 0x01, 0x80, 0x15};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(short_value), short_value));

  // an IPv4-length value with an unknown family
  uint8_t const unknown_family[] = {0x80, 0x23, 0,    8,    0x00, 0x03,
                                    0x80, 0x55, 0xC0, 0x00, 0x02, 0x01};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(unknown_family), unknown_family));
}

// 192.0.2.1:32853 and [2001:db8:1234:5678:11:2233:4455:6677]:32853, as
// RFC 5769's responses carry them for the sample transaction ID
static uint8_t const xor_v4_value[8] = {0x00, 0x01, 0xA1, 0x47,
                                        0xE1, 0x12, 0xA6, 0x43};
static uint8_t const xor_v6_value[20] = {
    0x00, 0x02, 0xA1, 0x47, 0x01, 0x13, 0xA9, 0xFA, 0xA5, 0xD3,
    0xF1, 0x79, 0xBC, 0x25, 0xF4, 0xB5, 0xBE, 0xD2, 0xB9, 0xD9};
static stun_socket_address_t const v4_socket = {
    .ip = {{[10] = 0xFF, 0xFF, 192, 0, 2, 1}},
    .port = 32853,
};
static stun_socket_address_t const v6_socket = {
    .ip = {{0x20, 0x01, 0x0D, 0xB8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22,
            0x33, 0x44, 0x55, 0x66, 0x77}},
    .port = 32853,
};
static stun_transaction_id_t const sample_id = {{TRANSACTION_ID}};

// build a stored value's bytes into `out`
static stun_attribute_write_result_t
build_xor(stun_xor_address_t const *value,
          uint8_t out[static STUN_WIRE_ADDRESS_MAX_SIZE]) {
  stun_attribute_t const attribute = {
      .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
      .xor_mapped_address = *value,
  };
  return stun_attribute_build_xor_mapped_address(
      &attribute,
      (stun_view_t){.data = out, .size = STUN_WIRE_ADDRESS_MAX_SIZE});
}

static void test_attribute_xor_mapped_address_v4() {
  uint8_t const data[] = {XOR_MAPPED_ADDRESS_V4};
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS, sizeof(data), data);

  auto const address =
      stun_xor_address_decode(attribute.xor_mapped_address, sample_id);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(v4_socket.ip.addr, address.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(v4_socket.port, address.port);
}

static void test_attribute_xor_mapped_address_v6() {
  uint8_t const data[] = {XOR_MAPPED_ADDRESS_V6};
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS, sizeof(data), data);

  auto const address =
      stun_xor_address_decode(attribute.xor_mapped_address, sample_id);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(v6_socket.ip.addr, address.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(v6_socket.port, address.port);
}

static void test_attribute_xor_address_encode() {
  uint8_t buffer[STUN_WIRE_ADDRESS_MAX_SIZE];

  auto const value = stun_xor_address_encode(v6_socket, sample_id);
  auto const built = build_xor(&value, buffer);
  TEST_ASSERT_EQUAL(STUN_WIRE_OK, built.status);
  TEST_ASSERT_EQUAL_size_t(sizeof(xor_v6_value), built.written);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(xor_v6_value, buffer, sizeof(xor_v6_value));

  // an IPv4-mapped address goes out as IPv4
  auto const mapped_value = stun_xor_address_encode(v4_socket, sample_id);
  auto const mapped_built = build_xor(&mapped_value, buffer);
  TEST_ASSERT_EQUAL(STUN_WIRE_OK, mapped_built.status);
  TEST_ASSERT_EQUAL_size_t(sizeof(xor_v4_value), mapped_built.written);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(xor_v4_value, buffer, sizeof(xor_v4_value));
}

static void test_attribute_xor_address_decode() {
  auto const v4 = stun_xor_address_decode(
      stun_xor_address_encode(v4_socket, sample_id), sample_id);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(v4_socket.ip.addr, v4.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(v4_socket.port, v4.port);

  auto const v6 = stun_xor_address_decode(
      stun_xor_address_encode(v6_socket, sample_id), sample_id);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(v6_socket.ip.addr, v6.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(v6_socket.port, v6.port);
}

static void test_attribute_xor_address_zeroed() {
  stun_xor_address_t const zero = {};

  uint8_t buffer[STUN_WIRE_ADDRESS_MAX_SIZE];
  auto const built = build_xor(&zero, buffer);
  TEST_ASSERT_EQUAL(STUN_WIRE_INVALID, built.status);

  stun_socket_address_t const none = {};
  auto const address = stun_xor_address_decode(zero, sample_id);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(none.ip.addr, address.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(none.port, address.port);
}

static void test_attribute_xor_mapped_address_invalid() {
  uint8_t const family[] = {XOR_MAPPED_ADDRESS_UNKNOWN_FAMILY};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(family), family));

  // an IPv4 address that's too short
  uint8_t const short_value[] = {0x00, 0x20, 0, 4, 0x00, 0x01, 0xA1, 0x47};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(short_value), short_value));
}

// the code of the ERROR-CODE in `data`, which has to parse
static uint16_t error_code_of(size_t size, uint8_t const data[]) {
  return parse_one(STUN_ATTRIBUTE_ERROR_CODE, size, data).error_code;
}

static void test_attribute_error_code() {
  uint8_t const bad_request[] = {ERROR_CODE_400};
  TEST_ASSERT_EQUAL_UINT16(400,
                           error_code_of(sizeof(bad_request), bad_request));

  // the reserved bits are ignored, and the reason phrase can be empty
  uint8_t const reserved[] = {0x00, 0x09, 0, 4, 0xFF, 0xFF, 0xF8 | 6, 99};
  TEST_ASSERT_EQUAL_UINT16(699, error_code_of(sizeof(reserved), reserved));

  uint8_t const lowest[] = {0x00, 0x09, 0, 4, 0, 0, 3, 0};
  TEST_ASSERT_EQUAL_UINT16(300, error_code_of(sizeof(lowest), lowest));
}

static void test_attribute_error_code_invalid() {
  uint8_t const class_too_low[] = {0x00, 0x09, 0, 4, 0, 0, 2, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(class_too_low), class_too_low));

  uint8_t const class_too_high[] = {0x00, 0x09, 0, 4, 0, 0, 7, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(class_too_high), class_too_high));

  uint8_t const number_too_high[] = {0x00, 0x09, 0, 4, 0, 0, 4, 100};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(number_too_high), number_too_high));

  uint8_t const too_short[] = {0x00, 0x09, 0, 3, 0, 0, 4, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_short), too_short));
}

static void test_attribute_software() {
  uint8_t const data[] = {SOFTWARE};
  auto const attribute = parse_one(STUN_ATTRIBUTE_SOFTWARE, sizeof(data), data);

  // in the message the reader reads, after the attribute's type and length
  TEST_ASSERT_EQUAL_PTR(message + STUN_WIRE_HEADER_MIN_SIZE + 4,
                        attribute.software.data);
  TEST_ASSERT_EQUAL_size_t(3, attribute.software.size);

  uint8_t const empty[] = {0x80, 0x22, 0, 0};
  TEST_ASSERT_EQUAL_size_t(
      0,
      parse_one(STUN_ATTRIBUTE_SOFTWARE, sizeof(empty), empty).software.size);
}

static void test_attribute_software_length() {
  // 763 bytes, padded to 764
  uint8_t data[4 + 764] = {0x80, 0x22, 763 >> 8, 763 & 0xFF};
  TEST_ASSERT_EQUAL_size_t(
      763,
      parse_one(STUN_ATTRIBUTE_SOFTWARE, sizeof(data), data).software.size);

  // and one byte more, which needs no more padding
  data[3] += 1;
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(data), data));
}

static void test_attribute_username() {
  uint8_t const data[] = {USERNAME};
  auto const attribute = parse_one(STUN_ATTRIBUTE_USERNAME, sizeof(data), data);

  // in the message the reader reads, after the attribute's type and length
  TEST_ASSERT_EQUAL_PTR(message + STUN_WIRE_HEADER_MIN_SIZE + 4,
                        attribute.username.data);
  TEST_ASSERT_EQUAL_size_t(9, attribute.username.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY("evtj:h6vY", attribute.username.data, 9);
}

static void test_attribute_username_length() {
  // 508 bytes, which needs no padding
  uint8_t data[4 + 508] = {0x00, 0x06, 508 >> 8, 508 & 0xFF};
  TEST_ASSERT_EQUAL_size_t(
      508,
      parse_one(STUN_ATTRIBUTE_USERNAME, sizeof(data), data).username.size);

  // and one byte more, padded to 512 so it still frames, which the decoder
  // rejects
  uint8_t too_long[4 + 512] = {0x00, 0x06, 509 >> 8, 509 & 0xFF};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_long), too_long));
}

static void test_attribute_alternate_domain() {
  uint8_t const data[] = {0x80, 0x03, 0,   11,  'e', 'x', 'a', 'm',
                          'p',  'l',  'e', '.', 'o', 'r', 'g', 0};
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_ALTERNATE_DOMAIN, sizeof(data), data);

  TEST_ASSERT_EQUAL_PTR(message + STUN_WIRE_HEADER_MIN_SIZE + 4,
                        attribute.alternate_domain.data);
  TEST_ASSERT_EQUAL_size_t(11, attribute.alternate_domain.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY("example.org", attribute.alternate_domain.data,
                                11);
}

static void test_attribute_alternate_domain_length() {
  // 255 bytes, padded to 256
  uint8_t data[4 + 256] = {0x80, 0x03, 0, 255};
  memset(data + 4, 'x', 255);
  TEST_ASSERT_EQUAL_size_t(
      255, parse_one(STUN_ATTRIBUTE_ALTERNATE_DOMAIN, sizeof(data), data)
               .alternate_domain.size);

  // one more
  uint8_t const too_long[4 + 256] = {0x80, 0x03, 1, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_long), too_long));
}

static void test_attribute_password_algorithms() {
  // SHA-256 then MD5, neither with parameters
  uint8_t const data[] = {0x80, 0x02, 0, 8, 0, 2, 0, 0, 0, 1, 0, 0};
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_PASSWORD_ALGORITHMS, sizeof(data), data);

  // the value as it came, in place
  TEST_ASSERT_EQUAL_PTR(message + STUN_WIRE_HEADER_MIN_SIZE + 4,
                        attribute.password_algorithms.data);
  TEST_ASSERT_EQUAL_size_t(8, attribute.password_algorithms.size);
}

static void test_attribute_password_algorithms_with_parameters() {
  // an algorithm we don't know, with 3 bytes of parameters padded to 4,
  // then MD5
  uint8_t const data[] = {0x80, 0x02, 0,   12, 0x12, 0x34, 0, 3,
                          'a',  'b',  'c', 0,  0,    1,    0, 0};
  TEST_ASSERT_EQUAL_size_t(
      12, parse_one(STUN_ATTRIBUTE_PASSWORD_ALGORITHMS, sizeof(data), data)
              .password_algorithms.size);
}

static void test_attribute_password_algorithms_unframed() {
  // an entry's parameters running past the value
  uint8_t const overrun[] = {0x80, 0x02, 0, 8, 0, 2, 0, 8, 0, 1, 0, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(overrun), overrun));

  // half an entry's header left over
  uint8_t const leftover[] = {0x80, 0x02, 0, 6, 0, 2, 0, 0, 0, 1, 0, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(leftover), leftover));
}

static void test_attribute_password_algorithm() {
  uint8_t const data[] = {0x00, 0x1D, 0, 4, 0, 2, 0, 0};
  TEST_ASSERT_EQUAL_UINT16(
      STUN_PASSWORD_ALGORITHM_SHA256,
      parse_one(STUN_ATTRIBUTE_PASSWORD_ALGORITHM, sizeof(data), data)
          .password_algorithm);

  // parameters are skipped, and must frame the value too
  uint8_t const parameters[] = {0x00, 0x1D, 0,   8, 0x12, 0x34,
                                0,    1,    'x', 0, 0,    0};
  TEST_ASSERT_EQUAL_UINT16(0x1234, parse_one(STUN_ATTRIBUTE_PASSWORD_ALGORITHM,
                                             sizeof(parameters), parameters)
                                       .password_algorithm);

  uint8_t const short_value[] = {0x00, 0x1D, 0, 2, 0, 2, 0, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(short_value), short_value));
}

static void test_attribute_realm() {
  uint8_t const data[] = {RFC5769_LONG_TERM_REALM};
  auto const attribute = parse_one(STUN_ATTRIBUTE_REALM, sizeof(data), data);

  TEST_ASSERT_EQUAL_PTR(message + STUN_WIRE_HEADER_MIN_SIZE + 4,
                        attribute.realm.data);
  TEST_ASSERT_EQUAL_size_t(11, attribute.realm.size);
  uint8_t const expected[] = {'e', 'x', 'a', 'm', 'p', 'l',
                              'e', '.', 'o', 'r', 'g'};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, attribute.realm.data, 11);
}

static void test_attribute_realm_length() {
  // 763 bytes, which needs 1 byte of padding
  uint8_t data[4 + 763 + 1] = {0x00, 0x14, (763 >> 8) & 0xFF, 763 & 0xFF};
  memset(data + 4, 'x', 763);
  TEST_ASSERT_EQUAL_size_t(
      763, parse_one(STUN_ATTRIBUTE_REALM, sizeof(data), data).realm.size);

  // and one byte more, padded to 768 so it still frames, which the decoder
  // rejects
  uint8_t too_long[4 + 768] = {0x00, 0x14, (764 >> 8) & 0xFF, 764 & 0xFF};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_long), too_long));
}

static void test_attribute_nonce() {
  uint8_t const data[] = {RFC5769_LONG_TERM_NONCE};
  auto const attribute = parse_one(STUN_ATTRIBUTE_NONCE, sizeof(data), data);

  TEST_ASSERT_EQUAL_PTR(message + STUN_WIRE_HEADER_MIN_SIZE + 4,
                        attribute.nonce.data);
  TEST_ASSERT_EQUAL_size_t(28, attribute.nonce.size);
  uint8_t const expected[] = {'f', '/', '/', '4', '9', '9', 'k', '9', '5', '4',
                              'd', '6', 'O', 'L', '3', '4', 'o', 'L', '9', 'F',
                              'S', 'T', 'v', 'y', '6', '4', 's', 'A'};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, attribute.nonce.data, 28);
}

static void test_attribute_nonce_length() {
  // 763 bytes, which needs 1 byte of padding
  uint8_t data[4 + 763 + 1] = {0x00, 0x15, (763 >> 8) & 0xFF, 763 & 0xFF};
  memset(data + 4, 'x', 763);
  TEST_ASSERT_EQUAL_size_t(
      763, parse_one(STUN_ATTRIBUTE_NONCE, sizeof(data), data).nonce.size);

  // and one byte more, padded to 768 so it still frames, which the decoder
  // rejects
  uint8_t too_long[4 + 768] = {0x00, 0x15, (764 >> 8) & 0xFF, 764 & 0xFF};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_long), too_long));
}

// a FINGERPRINT that matches the zeroed header alone
#define FINGERPRINT_OF_HEADER 0x80, 0x28, 0, 4, 0x5C, 0x81, 0xCE, 0xC3

// a UNKNOWN-ATTRIBUTES listing 0x0032 and 0x8000, padded to 8 bytes
static uint8_t const unknown_attributes[] = {
    0x00, 0x0A, 0, 4, 0x00, 0x32, 0x80, 0x00,
};

static void test_attribute_unknown_attributes() {
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES, sizeof(unknown_attributes),
                unknown_attributes);
  TEST_ASSERT_EQUAL_size_t(2, attribute.unknown_attributes.count);
  TEST_ASSERT_EQUAL_HEX16(0x0032, attribute.unknown_attributes.types[0]);
  TEST_ASSERT_EQUAL_HEX16(0x8000, attribute.unknown_attributes.types[1]);

  // an empty list
  uint8_t const empty[] = {0x00, 0x0A, 0, 0};
  auto const none =
      parse_one(STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES, sizeof(empty), empty);
  TEST_ASSERT_EQUAL_size_t(0, none.unknown_attributes.count);
}

static void test_attribute_unknown_attributes_keeps_the_first_eight() {
  // nine types (18 bytes of value, padded to 20); only the first eight are kept
  uint8_t const data[] = {0x00, 0x0A, 0, 18, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03,
                          0x00, 0x04, 0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00,
                          0x08, 0x00, 0x09,
                          // padding to a multiple of 4
                          0, 0};
  auto const attribute =
      parse_one(STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES, sizeof(data), data);
  TEST_ASSERT_EQUAL_size_t(8, attribute.unknown_attributes.count);
  for (size_t i = 0; i < 8; ++i) {
    TEST_ASSERT_EQUAL_HEX16((uint16_t)(i + 1),
                            attribute.unknown_attributes.types[i]);
  }
}

static void test_attribute_unknown_attributes_invalid() {
  // an odd length can't be a list of 16-bit types
  uint8_t const odd[] = {0x00, 0x0A, 0,    5, 0x00, 0x32,
                         0x80, 0x00, 0x00, 0, 0,    0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(odd), odd));
}

static void test_attribute_fingerprint() {
  uint8_t const alone[] = {FINGERPRINT_OF_HEADER};
  auto it =
      reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(alone), alone);
  auto fingerprint = read_attribute(&it);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, fingerprint.type);
  TEST_ASSERT_EQUAL_HEX32(0x5C81CEC3, fingerprint.fingerprint);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);

  // covering the attributes before it too
  uint8_t const last[] = {SOFTWARE, 0x80, 0x28, 0, 4, 0x19, 0x84, 0x42, 0x54};
  it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(last), last);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, read_attribute(&it).type);
  fingerprint = read_attribute(&it);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, fingerprint.type);
  TEST_ASSERT_EQUAL_HEX32(0x19844254, fingerprint.fingerprint);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);
}

static void test_attribute_fingerprint_mismatch() {
  uint8_t const flipped[] = {0x80, 0x28, 0, 4, 0x5C, 0x81, 0xCE, 0xC2};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(flipped), flipped));

  // what matches the header alone doesn't once SOFTWARE comes before it
  uint8_t const preceded[] = {SOFTWARE, FINGERPRINT_OF_HEADER};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(preceded), preceded));
}

static void test_attribute_fingerprint_invalid() {
  uint8_t const too_short[] = {0x80, 0x28, 0, 2, 0x5C, 0x81, 0, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_short), too_short));

  uint8_t const too_long[] = {
      0x80, 0x28, 0, 8, 0x5C, 0x81, 0xCE, 0xC3, 0, 0, 0, 0,
  };
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_long), too_long));
}

static void test_reader_nothing_after_fingerprint() {
  // not even an optional attribute
  uint8_t const data[] = {FINGERPRINT_OF_HEADER, SOFTWARE};
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, read_attribute(&it).type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    stun_attribute_reader_next(&it).status);
}

// MESSAGE-INTEGRITY with a zeroed HMAC, which the reader doesn't check
#define MESSAGE_INTEGRITY                                                      \
  0x00, 0x08, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0

static void test_attribute_message_integrity() {
  uint8_t const data[] = {SOFTWARE, MESSAGE_INTEGRITY};
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, read_attribute(&it).type);
  auto const integrity = read_attribute(&it);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, integrity.type);

  // it covers the header and SOFTWARE
  TEST_ASSERT_EQUAL_PTR(message, integrity.message_integrity.covered.data);
  TEST_ASSERT_EQUAL(STUN_WIRE_HEADER_MIN_SIZE + 8,
                    integrity.message_integrity.covered.size);
  TEST_ASSERT_EQUAL_PTR(message + STUN_WIRE_HEADER_MIN_SIZE + 12,
                        integrity.message_integrity.hmac.data);
  TEST_ASSERT_EQUAL(20, integrity.message_integrity.hmac.size);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);
}

static void test_attribute_message_integrity_invalid() {
  uint8_t const too_short[] = {0x00, 0x08, 0, 16, 0, 0, 0, 0, 0, 0,
                               0,    0,    0, 0,  0, 0, 0, 0, 0, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_short), too_short));
}

// MESSAGE-INTEGRITY-SHA256 with a zeroed HMAC of its full size, and truncated
#define MESSAGE_INTEGRITY_SHA256                                               \
  0x00, 0x1C, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  \
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
#define MESSAGE_INTEGRITY_SHA256_16                                            \
  0x00, 0x1C, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0

static void test_attribute_message_integrity_sha256() {
  uint8_t const data[] = {SOFTWARE, MESSAGE_INTEGRITY_SHA256};
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, read_attribute(&it).type);
  auto const integrity = read_attribute(&it);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256, integrity.type);

  // it covers the header and SOFTWARE
  TEST_ASSERT_EQUAL_PTR(message,
                        integrity.message_integrity_sha256.covered.data);
  TEST_ASSERT_EQUAL(STUN_WIRE_HEADER_MIN_SIZE + 8,
                    integrity.message_integrity_sha256.covered.size);
  TEST_ASSERT_EQUAL_PTR(message + STUN_WIRE_HEADER_MIN_SIZE + 12,
                        integrity.message_integrity_sha256.hmac.data);
  TEST_ASSERT_EQUAL(32, integrity.message_integrity_sha256.hmac.size);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);
}

static void test_attribute_message_integrity_sha256_truncated() {
  uint8_t const data[] = {MESSAGE_INTEGRITY_SHA256_16};
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(data), data);
  auto const integrity = read_attribute(&it);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256, integrity.type);
  TEST_ASSERT_EQUAL(16, integrity.message_integrity_sha256.hmac.size);
}

static void test_attribute_message_integrity_sha256_invalid() {
  // shorter than 16 bytes, not a multiple of 4, longer than 32 bytes
  uint8_t const too_short[] = {0x00, 0x1C, 0, 12, 0, 0, 0, 0,
                               0,    0,    0, 0,  0, 0, 0, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_short), too_short));

  uint8_t const unaligned[] = {0x00, 0x1C, 0, 18, 0, 0, 0, 0, 0, 0, 0, 0,
                               0,    0,    0, 0,  0, 0, 0, 0, 0, 0, 0, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(unaligned), unaligned));

  uint8_t const too_long[] = {0x00, 0x1C, 0, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                              0,    0,    0, 0,  0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                              0,    0,    0, 0,  0, 0, 0, 0, 0, 0, 0, 0};
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    read_request(sizeof(too_long), too_long));
}

static void test_reader_reads_sha256_after_message_integrity() {
  // MESSAGE-INTEGRITY-SHA256 may follow MESSAGE-INTEGRITY, after which only
  // FINGERPRINT would be read
  uint8_t const data[] = {MESSAGE_INTEGRITY, SOFTWARE, MESSAGE_INTEGRITY_SHA256,
                          MESSAGE_INTEGRITY, XOR_MAPPED_ADDRESS_UNKNOWN_FAMILY};
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, read_attribute(&it).type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256,
                    read_attribute(&it).type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);
}

static void test_reader_skips_after_message_integrity_sha256() {
  // without MESSAGE-INTEGRITY before it, even a MESSAGE-INTEGRITY after it is
  // skipped
  uint8_t const data[] = {MESSAGE_INTEGRITY_SHA256, MESSAGE_INTEGRITY,
                          MESSAGE_INTEGRITY_SHA256_16, SOFTWARE};
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256,
                    read_attribute(&it).type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);
}

static void test_reader_skips_after_message_integrity() {
  // even attributes that wouldn't parse
  uint8_t const data[] = {MESSAGE_INTEGRITY,
                          XOR_MAPPED_ADDRESS_UNKNOWN_FAMILY,
                          SOFTWARE,
                          0x80,
                          0x00,
                          0,
                          0};
  auto it = reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, read_attribute(&it).type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_END,
                    stun_attribute_reader_next(&it).status);

  // but they still have to frame
  uint8_t const overrun[] = {MESSAGE_INTEGRITY, 0x80, 0x22, 0, 8, 'a', 'b'};
  it =
      reader(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, sizeof(overrun), overrun);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, read_attribute(&it).type);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_READ_INVALID,
                    stun_attribute_reader_next(&it).status);
}

void attribute_tests() {
  RUN_TEST(test_reader_reads_in_order);
  RUN_TEST(test_reader_no_attributes);
  RUN_TEST(test_reader_rejects_bad_framing);
  RUN_TEST(test_reader_unknown_types);
  RUN_TEST(test_reader_other_value);
  RUN_TEST(test_comprehension_required);
  RUN_TEST(test_reader_accepts_any_attributes_for_any_class);
  RUN_TEST(test_reader_nothing_after_fingerprint);
  RUN_TEST(test_attribute_mapped_address_v4);
  RUN_TEST(test_attribute_mapped_address_v6);
  RUN_TEST(test_attribute_mapped_address_invalid);
  RUN_TEST(test_attribute_alternate_server_v4);
  RUN_TEST(test_attribute_alternate_server_v6);
  RUN_TEST(test_attribute_alternate_server_invalid);
  RUN_TEST(test_attribute_xor_mapped_address_v4);
  RUN_TEST(test_attribute_xor_mapped_address_v6);
  RUN_TEST(test_attribute_xor_mapped_address_invalid);
  RUN_TEST(test_attribute_xor_address_encode);
  RUN_TEST(test_attribute_xor_address_decode);
  RUN_TEST(test_attribute_xor_address_zeroed);
  RUN_TEST(test_attribute_error_code);
  RUN_TEST(test_attribute_error_code_invalid);
  RUN_TEST(test_attribute_software);
  RUN_TEST(test_attribute_software_length);
  RUN_TEST(test_attribute_username);
  RUN_TEST(test_attribute_username_length);
  RUN_TEST(test_attribute_alternate_domain);
  RUN_TEST(test_attribute_alternate_domain_length);
  RUN_TEST(test_attribute_password_algorithms);
  RUN_TEST(test_attribute_password_algorithms_with_parameters);
  RUN_TEST(test_attribute_password_algorithms_unframed);
  RUN_TEST(test_attribute_password_algorithm);
  RUN_TEST(test_attribute_realm);
  RUN_TEST(test_attribute_realm_length);
  RUN_TEST(test_attribute_nonce);
  RUN_TEST(test_attribute_nonce_length);
  RUN_TEST(test_attribute_unknown_attributes);
  RUN_TEST(test_attribute_unknown_attributes_keeps_the_first_eight);
  RUN_TEST(test_attribute_unknown_attributes_invalid);
  RUN_TEST(test_attribute_fingerprint);
  RUN_TEST(test_attribute_message_integrity);
  RUN_TEST(test_attribute_message_integrity_invalid);
  RUN_TEST(test_reader_skips_after_message_integrity);
  RUN_TEST(test_attribute_message_integrity_sha256);
  RUN_TEST(test_attribute_message_integrity_sha256_truncated);
  RUN_TEST(test_attribute_message_integrity_sha256_invalid);
  RUN_TEST(test_reader_reads_sha256_after_message_integrity);
  RUN_TEST(test_reader_skips_after_message_integrity_sha256);
  RUN_TEST(test_attribute_fingerprint_mismatch);
  RUN_TEST(test_attribute_fingerprint_invalid);
}
