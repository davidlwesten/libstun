#include <unity.h>

#include "message.h"
#include "runner.h"
#include "samples.h"

// the last parsed message's
static stun_attribute_iterator_t attributes;

static stun_message_parse_result_t parse(size_t size, uint8_t const data[]) {
  return stun_message_parse((const_view_t){.size = size, .data = data},
                            &attributes);
}

#define COOKIE 0x21, 0x12, 0xA4, 0x42
#define NOT_COOKIE 0x21, 0x12, 0xA4, 0x43

// The header of a Binding success response with `length` bytes of attributes
#define SUCCESS(length) 0x01, 0x01, 0, length, COOKIE, TRANSACTION_ID

// The header of a Binding request with `length` bytes of attributes
#define REQUEST(length) 0x00, 0x01, 0, length, COOKIE, TRANSACTION_ID

static stun_transaction_id_t const transaction_id = {{TRANSACTION_ID}};

static void test_message_build() {
  uint8_t buffer[32] = {[28] = 0xAA};
  auto builder = stun_message_builder_begin(
      (view_t){.size = sizeof(buffer), .data = buffer}, STUN_CLASS_REQUEST,
      STUN_METHOD_BINDING, &transaction_id);
  TEST_ASSERT_TRUE(stun_message_builder_end(&builder));
  TEST_ASSERT_EQUAL_size_t(28, builder.size);

  // its header and FINGERPRINT, and nothing past it
  uint8_t const expected[] = {0x00,           0x01, 0,    0x08, COOKIE,
                              TRANSACTION_ID, 0x80, 0x28, 0,    4,
                              0xFD,           0xF6, 0xAE, 0x02};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, buffer, sizeof(expected));
  TEST_ASSERT_EQUAL_HEX8(0xAA, buffer[28]);

  // and it parses back
  auto const parsed = stun_message_parse(
      (const_view_t){.size = builder.size, .data = buffer}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_REQUEST, parsed.header.message_class);
  TEST_ASSERT_EQUAL_HEX16(STUN_METHOD_BINDING, parsed.header.method);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(transaction_id.bytes,
                                parsed.header.transaction_id.bytes,
                                sizeof(transaction_id.bytes));

  // the FINGERPRINT checks the message up to it
  auto const fingerprint = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(fingerprint.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, fingerprint.value.type);
  TEST_ASSERT_FALSE(stun_attribute_next(&attributes).has_value);
}

static void test_message_build_interleaves_class_and_method() {
  uint8_t buffer[28];
  auto const dst = (view_t){.size = sizeof(buffer), .data = buffer};

  auto builder =
      stun_message_builder_begin(dst, STUN_CLASS_ERROR, 0xFFF, &transaction_id);
  TEST_ASSERT_TRUE(stun_message_builder_end(&builder));
  TEST_ASSERT_EQUAL_HEX8(0x3F, buffer[0]);
  TEST_ASSERT_EQUAL_HEX8(0xFF, buffer[1]);

  builder = stun_message_builder_begin(dst, STUN_CLASS_INDICATION, 0x081,
                                       &transaction_id);
  TEST_ASSERT_TRUE(stun_message_builder_end(&builder));
  TEST_ASSERT_EQUAL_HEX8(0x02, buffer[0]);
  TEST_ASSERT_EQUAL_HEX8(0x11, buffer[1]);
}

static void test_message_build_rejects_a_message_that_doesnt_fit() {
  // the header fits, the FINGERPRINT doesn't
  uint8_t buffer[24];
  auto builder = stun_message_builder_begin(
      (view_t){.size = sizeof(buffer), .data = buffer}, STUN_CLASS_REQUEST,
      STUN_METHOD_BINDING, &transaction_id);
  TEST_ASSERT_FALSE(stun_message_builder_end(&builder));
  TEST_ASSERT_EQUAL_size_t(STUN_HEADER_SIZE, builder.size);
}

static void test_message_parse() {
  uint8_t const data[] = {SUCCESS(12), XOR_MAPPED_ADDRESS_V4};
  auto const parsed = parse(sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_SUCCESS, parsed.header.message_class);
  TEST_ASSERT_EQUAL_HEX16(STUN_METHOD_BINDING, parsed.header.method);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(transaction_id.bytes,
                                parsed.header.transaction_id.bytes, 12);
  TEST_ASSERT_EQUAL_size_t(sizeof(data), attributes.reader.message.size);
  TEST_ASSERT_EQUAL_PTR(data, attributes.reader.message.data);
}

static void test_message_parse_class_and_method() {
  // an error response with the highest method
  uint8_t const error[] = {
      0x3F, 0xFF, 0, 8, COOKIE, TRANSACTION_ID, 0x00, 0x09, 0, 4, 0, 0, 4, 0,
  };
  auto parsed = parse(sizeof(error), error);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_ERROR, parsed.header.message_class);
  TEST_ASSERT_EQUAL_HEX16(0xFFF, parsed.header.method);

  uint8_t const indication[] = {0x02, 0x11, 0, 0, COOKIE, TRANSACTION_ID};
  parsed = parse(sizeof(indication), indication);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_INDICATION, parsed.header.message_class);
  TEST_ASSERT_EQUAL_HEX16(0x081, parsed.header.method);
}

static void test_message_rejects_other_protocols() {
  uint8_t const wrong_cookie[] = {
      0x01, 0x01, 0, 12, NOT_COOKIE, TRANSACTION_ID, XOR_MAPPED_ADDRESS_V4,
  };
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_NOT_STUN,
                    parse(sizeof(wrong_cookie), wrong_cookie).status);

  // the top bits set, as in RTP
  uint8_t const top_bits[] = {
      0x81, 0x01, 0, 12, COOKIE, TRANSACTION_ID, XOR_MAPPED_ADDRESS_V4,
  };
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_NOT_STUN,
                    parse(sizeof(top_bits), top_bits).status);
}

static void test_message_rejects_bad_lengths() {
  // the length counts past the datagram
  uint8_t const long_length[] = {SUCCESS(16), XOR_MAPPED_ADDRESS_V4};
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_NOT_STUN,
                    parse(sizeof(long_length), long_length).status);

  uint8_t const trailing[] = {SUCCESS(12), XOR_MAPPED_ADDRESS_V4, 0, 0, 0, 0};
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_NOT_STUN,
                    parse(sizeof(trailing), trailing).status);

  uint8_t const truncated[] = {0x01, 0x01, 0, 0, COOKIE};
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_NOT_STUN,
                    parse(sizeof(truncated), truncated).status);

  // an attribute running past the message
  uint8_t const attribute[] = {SUCCESS(8), 0x80, 0x22, 0, 8, 1, 2, 3, 4};
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_NOT_STUN,
                    parse(sizeof(attribute), attribute).status);
}

static void test_message_attributes() {
  uint8_t const data[] = {SUCCESS(20), SOFTWARE, XOR_MAPPED_ADDRESS_V4};
  auto const parsed = parse(sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const it = &attributes;

  // SOFTWARE is a comprehension-optional type we know
  auto next = stun_attribute_next(it);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next.value.type);

  next = stun_attribute_next(it);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS, next.value.type);

  TEST_ASSERT_FALSE(stun_attribute_next(it).has_value);
  TEST_ASSERT_FALSE(stun_attribute_next(it).has_value);
}

static void test_message_no_attributes() {
  uint8_t const data[] = {REQUEST(0)};
  auto const parsed = parse(sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  TEST_ASSERT_FALSE(stun_attribute_next(&attributes).has_value);
}

static void test_message_rejects_invalid_attributes() {
  // a comprehension-required type we don't know after a valid address, which
  // keeps the header
  uint8_t const required[] = {
      SUCCESS(20), XOR_MAPPED_ADDRESS_V4, 0x7F, 0xFF, 0, 4, 1, 2, 3, 4,
  };
  auto const parsed = parse(sizeof(required), required);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_INVALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_SUCCESS, parsed.header.message_class);
  TEST_ASSERT_EQUAL_HEX16(STUN_METHOD_BINDING, parsed.header.method);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(transaction_id.bytes,
                                parsed.header.transaction_id.bytes, 12);

  // or without one its class and method call for
  uint8_t const success[] = {SUCCESS(8), SOFTWARE};
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_INVALID,
                    parse(sizeof(success), success).status);
}

// the FINGERPRINT of SUCCESS(20) followed by XOR_MAPPED_ADDRESS_V4
#define FINGERPRINT 0x80, 0x28, 0, 4, 0x7D, 0x28, 0x1F, 0x59

static void test_message_fingerprint() {
  uint8_t data[] = {SUCCESS(20), XOR_MAPPED_ADDRESS_V4, FINGERPRINT};
  auto const parsed = parse(sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  // past the address
  stun_attribute_next(&attributes);
  auto const fingerprint = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(fingerprint.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, fingerprint.value.type);
  TEST_ASSERT_EQUAL_HEX32(0x7D281F59, fingerprint.value.fingerprint);

  // and one that doesn't match isn't STUN
  data[sizeof(data) - 1] ^= 1;
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_NOT_STUN,
                    parse(sizeof(data), data).status);
}

void message_tests() {
  RUN_TEST(test_message_build);
  RUN_TEST(test_message_build_interleaves_class_and_method);
  RUN_TEST(test_message_build_rejects_a_message_that_doesnt_fit);
  RUN_TEST(test_message_parse);
  RUN_TEST(test_message_parse_class_and_method);
  RUN_TEST(test_message_rejects_other_protocols);
  RUN_TEST(test_message_rejects_bad_lengths);
  RUN_TEST(test_message_attributes);
  RUN_TEST(test_message_no_attributes);
  RUN_TEST(test_message_rejects_invalid_attributes);
  RUN_TEST(test_message_fingerprint);
}
