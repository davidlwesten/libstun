#include <unity.h>

#include <string.h>

#include "message.h"
#include "runner.h"
#include "samples.h"
#include "stun_wire_gen.h"

// the last parsed message's
static stun_attribute_iterator_t attributes;

static stun_message_parse_result_t parse(size_t size, uint8_t const data[]) {
  return stun_message_parse((stun_const_view_t){.size = size, .data = data},
                            &attributes);
}

#define COOKIE 0x21, 0x12, 0xA4, 0x42
#define NOT_COOKIE 0x21, 0x12, 0xA4, 0x43

// The header of a Binding success response with `length` bytes of attributes
#define SUCCESS(length) 0x01, 0x01, 0, length, COOKIE, TRANSACTION_ID

// The header of a Binding request with `length` bytes of attributes
#define REQUEST(length) 0x00, 0x01, 0, length, COOKIE, TRANSACTION_ID

static stun_transaction_id_t const transaction_id = {{TRANSACTION_ID}};

// A body in `buffer`, with its header written, the way a send call has them
static stun_message_builder_t begin(void *buffer,
                                    size_t size,
                                    stun_class_t message_class,
                                    stun_method_type_t method) {
  stun_transaction_t transaction;
  auto builder = stun_transaction_init(
      &transaction, (stun_view_t){.size = size, .data = buffer}, nullptr);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_header(&builder, message_class, method,
                                                &transaction_id));
  return builder;
}

static void test_message_build() {
  uint8_t buffer[32];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_size_t(28, builder.size);

  // its header and FINGERPRINT
  uint8_t const expected[] = {0x00,           0x01, 0,    0x08, COOKIE,
                              TRANSACTION_ID, 0x80, 0x28, 0,    4,
                              0xFD,           0xF6, 0xAE, 0x02};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, buffer, sizeof(expected));

  // and it parses back
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = builder.size, .data = buffer}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_REQUEST, parsed.header.message_class);
  TEST_ASSERT_EQUAL_INT(STUN_METHOD_BINDING, parsed.header.method);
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
  auto const dst = (stun_view_t){.size = sizeof(buffer), .data = buffer};

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_HEX8(0x01, buffer[0]);
  TEST_ASSERT_EQUAL_HEX8(0x11, buffer[1]);

  builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_INDICATION, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_HEX8(0x00, buffer[0]);
  TEST_ASSERT_EQUAL_HEX8(0x11, buffer[1]);
}

static void test_message_build_other() {
  uint8_t buffer[48];
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const optional = {
      .type = STUN_ATTRIBUTE_OTHER,
      .other = {.wire_type = 0x802C, .value = {sizeof(value), value}},
  };
  stun_attribute_t const required = {
      .type = STUN_ATTRIBUTE_OTHER,
      .other = {.wire_type = 0x0003},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &optional));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &required));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_size_t(40, builder.size);

  // "abc" padded to 4 bytes, then an empty value
  uint8_t const body[] = {0x80, 0x2C, 0, 3, 'a', 'b', 'c', 0, 0x00, 0x03, 0, 0};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(body, buffer + STUN_WIRE_HEADER_MIN_SIZE,
                                sizeof(body));

  // both parse back
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = builder.size, .data = buffer}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_OTHER, next.value.type);
  TEST_ASSERT_EQUAL_HEX16(0x802C, next.value.other.wire_type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.other.value.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(value, next.value.other.value.data,
                                sizeof(value));

  next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_OTHER, next.value.type);
  TEST_ASSERT_EQUAL_HEX16(0x0003, next.value.other.wire_type);
  TEST_ASSERT_EQUAL_size_t(0, next.value.other.value.size);
}

static void test_message_build_other_no_space() {
  // room for the header and the attribute's, but not its value
  uint8_t buffer[28];
  uint8_t const value[8] = {};
  stun_attribute_t const other = {
      .type = STUN_ATTRIBUTE_OTHER,
      .other = {.wire_type = 0x802C, .value = {sizeof(value), value}},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_write(&builder, &other));
  TEST_ASSERT_EQUAL_size_t(STUN_WIRE_HEADER_MIN_SIZE, builder.size);
}

static void test_attribute_rewind() {
  uint8_t buffer[48];
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {sizeof(value), value},
  };
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &software));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = builder.size, .data = buffer}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  // walked to the end, then from the start again, with nothing changed
  for (int pass = 0; pass < 2; pass++) {
    auto next = stun_attribute_next(&attributes);
    TEST_ASSERT_TRUE(next.has_value);
    TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next.value.type);
    next = stun_attribute_next(&attributes);
    TEST_ASSERT_TRUE(next.has_value);
    TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, next.value.type);
    TEST_ASSERT_FALSE(stun_attribute_next(&attributes).has_value);
    stun_attribute_rewind(&attributes);
  }
}

static void test_message_build_software() {
  uint8_t buffer[48];
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {sizeof(value), value},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &software));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_size_t(36, builder.size);

  // its header, SOFTWARE "abc" padded to 4 bytes, and the FINGERPRINT
  uint8_t const expected[] = {
      0x00, 0x01, 0,    0x10, COOKIE, TRANSACTION_ID, 0x80, 0x22, 0,
      3,    'a',  'b',  'c',  0,      0x80,           0x28, 0,    4,
      0x0B, 0x42, 0x76, 0x9E,
  };
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, buffer, sizeof(expected));

  // and it parses back with the same value
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = builder.size, .data = buffer}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_SOFTWARE, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.software.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(value, next.value.software.data, sizeof(value));

  auto const fingerprint = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(fingerprint.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, fingerprint.value.type);
  TEST_ASSERT_FALSE(stun_attribute_next(&attributes).has_value);
}

static void test_message_build_username() {
  uint8_t buffer[48];
  uint8_t const value[] = {'e', 'v', 't', 'j', ':', 'h', '6', 'v', 'Y'};
  stun_attribute_t const username = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = {sizeof(value), value},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &username));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  // and it parses back with the same bytes
  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_USERNAME, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.username.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(value, next.value.username.data, sizeof(value));
}

static void test_message_build_username_max_fits() {
  // the most RFC 8489 allows, which needs no padding
  uint8_t value[508];
  memset(value, 'x', sizeof(value));
  stun_attribute_t const username = {
      .type = STUN_ATTRIBUTE_USERNAME,
      .username = {sizeof(value), value},
  };
  uint8_t buffer[20 + 4 + 508 + 8];

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &username));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_USERNAME, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.username.size);
}

static void test_message_build_realm() {
  uint8_t buffer[48];
  uint8_t const value[] = {'e', 'x', 'a', 'm', 'p', 'l',
                           'e', '.', 'o', 'r', 'g'};
  stun_attribute_t const realm = {
      .type = STUN_ATTRIBUTE_REALM,
      .realm = {sizeof(value), value},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &realm));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  // and it parses back with the same bytes
  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_REALM, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.realm.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(value, next.value.realm.data, sizeof(value));
}

// the most a REALM may carry: 763, padded to 764
static void test_message_build_realm_max_fits() {
  uint8_t value[763];
  memset(value, 'x', sizeof(value));
  stun_attribute_t const realm = {
      .type = STUN_ATTRIBUTE_REALM,
      .realm = {sizeof(value), value},
  };
  uint8_t buffer[20 + 4 + 763 + 1 +
                 8]; // header + attr header + value + padding + fingerprint

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &realm));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_REALM, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.realm.size);
}

// one byte past the most, which neither parses nor builds
static void test_message_build_realm_too_long() {
  uint8_t value[764];
  memset(value, 'x', sizeof(value));
  stun_attribute_t const realm = {
      .type = STUN_ATTRIBUTE_REALM,
      .realm = {sizeof(value), value},
  };
  uint8_t buffer[20 + 4 + 764 + 8];

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &realm));
}

static void test_message_build_nonce() {
  uint8_t buffer[64];
  uint8_t const value[] = {'f', '/', '/', '4', '9', '9', 'k', '9', '5', '4',
                           'd', '6', 'O', 'L', '3', '4', 'o', 'L', '9', 'F',
                           'S', 'T', 'v', 'y', '6', '4', 's', 'A'};
  stun_attribute_t const nonce = {
      .type = STUN_ATTRIBUTE_NONCE,
      .nonce = {sizeof(value), value},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &nonce));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  // and it parses back with the same bytes
  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_NONCE, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.nonce.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(value, next.value.nonce.data, sizeof(value));
}

// the most a NONCE may carry: 763, padded to 764
static void test_message_build_nonce_max_fits() {
  uint8_t value[763];
  memset(value, 'x', sizeof(value));
  stun_attribute_t const nonce = {
      .type = STUN_ATTRIBUTE_NONCE,
      .nonce = {sizeof(value), value},
  };
  uint8_t buffer[20 + 4 + 763 + 1 +
                 8]; // header + attr header + value + padding + fingerprint

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &nonce));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_NONCE, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.nonce.size);
}

// one byte past the most, which neither parses nor builds
static void test_message_build_nonce_too_long() {
  uint8_t value[764];
  memset(value, 'x', sizeof(value));
  stun_attribute_t const nonce = {
      .type = STUN_ATTRIBUTE_NONCE,
      .nonce = {sizeof(value), value},
  };
  uint8_t buffer[20 + 4 + 764 + 8];

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &nonce));
}

// an error response with ERROR-CODE 400 "Bad Request", padded to 20 bytes
static void test_message_build_error_code() {
  uint8_t buffer[64];
  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = STUN_ERROR_CODE_BAD_REQUEST,
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &error));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_size_t(48, builder.size);

  // a header, ERROR-CODE 400 with its phrase and padding, and the FINGERPRINT
  uint8_t const expected[] = {
      0x01, 0x11, 0,    0x1C, COOKIE, TRANSACTION_ID,
      0x00, 0x09, 0,    0x0F, 0,      0,
      0x04, 0x00, 'B',  'a',  'd',    ' ',
      'R',  'e',  'q',  'u',  'e',    's',
      't',  0,    0x80, 0x28, 0,      4,
      0x79, 0x47, 0x9E, 0x54,
  };
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, buffer, sizeof(expected));

  // and it parses back with the same code
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = builder.size, .data = buffer}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_ERROR, parsed.header.message_class);

  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, next.value.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_BAD_REQUEST, next.value.error_code);
}

// an unlisted code goes out with an empty phrase
static void test_message_build_error_code_without_phrase() {
  uint8_t buffer[40];
  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 499,
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &error));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  uint8_t const expected[] = {
      0x01, 0x11, 0,    0x10, COOKIE, TRANSACTION_ID, 0x00, 0x09,
      0,    4,    0,    0,    0x04,   0x63,           0x80, 0x28,
      0,    4,    0x4E, 0xEC, 0x56,   0xD0,
  };
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, buffer, sizeof(expected));
}

static void test_message_build_error_code_rejects_out_of_range() {
  uint8_t buffer[40];

  // 299 and 700 are outside 300 to 699
  stun_attribute_t const too_low = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 299,
  };
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &too_low));

  stun_attribute_t const too_high = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = 700,
  };
  builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &too_high));
}

static void test_message_build_unknown_attributes() {
  uint8_t buffer[64];
  stun_attribute_t const error = {
      .type = STUN_ATTRIBUTE_ERROR_CODE,
      .error_code = STUN_ERROR_CODE_UNKNOWN_ATTRIBUTE,
  };
  stun_attribute_t const unknown = {
      .type = STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES,
      .unknown_attributes = {.count = 2, .types = {0x0020, 0x8022}},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &error));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &unknown));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  // it parses back as an error response with both attributes
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = builder.size, .data = buffer}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_ERROR, parsed.header.message_class);

  auto const next1 = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next1.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ERROR_CODE, next1.value.type);
  TEST_ASSERT_EQUAL_UINT16(STUN_ERROR_CODE_UNKNOWN_ATTRIBUTE,
                           next1.value.error_code);

  auto const next2 = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next2.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES, next2.value.type);
  TEST_ASSERT_EQUAL_size_t(2, next2.value.unknown_attributes.count);
  TEST_ASSERT_EQUAL_HEX16(0x0020, next2.value.unknown_attributes.types[0]);
  TEST_ASSERT_EQUAL_HEX16(0x8022, next2.value.unknown_attributes.types[1]);

  auto const next3 = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next3.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, next3.value.type);
  TEST_ASSERT_FALSE(stun_attribute_next(&attributes).has_value);
}

static void test_message_build_unknown_attributes_rejects_too_many() {
  uint8_t buffer[64];
  stun_attribute_t const unknown = {
      .type = STUN_ATTRIBUTE_UNKNOWN_ATTRIBUTES,
      .unknown_attributes = {.count = 9},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &unknown));
}

static stun_attribute_t xor_mapped(stun_socket_address_t address) {
  return (stun_attribute_t){
      .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
      .xor_mapped_address = stun_xor_address_encode(address, transaction_id),
  };
}

static void test_message_build_xor_mapped_address_ipv4() {
  uint8_t buffer[64];
  stun_socket_address_t const address = {
      .ip = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 0, 2, 1}},
      .port = 32853,
  };
  auto const attribute = xor_mapped(address);

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_SUCCESS, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &attribute));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_size_t(40, builder.size);

  // a header, the RFC's IPv4 sample address and port, and a FINGERPRINT
  uint8_t const expected[] = {
      SUCCESS(20), 0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12,
      0xA6,        0x43, 0x80, 0x28, 0x00, 0x04, 0x7D, 0x28, 0x1F, 0x59,
  };
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, buffer, sizeof(expected));
}

static void test_message_build_xor_mapped_address_ipv6() {
  uint8_t buffer[64];
  stun_socket_address_t const address = {
      .ip = {{0x20, 0x01, 0x0D, 0xB8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22,
              0x33, 0x44, 0x55, 0x66, 0x77}},
      .port = 32853,
  };
  auto const attribute = xor_mapped(address);

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_SUCCESS, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &attribute));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_size_t(52, builder.size);

  // a header, the RFC's IPv6 sample address and port, and a FINGERPRINT
  uint8_t const expected[] = {
      SUCCESS(32), 0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xA1, 0x47, 0x01, 0x13,
      0xA9,        0xFA, 0xA5, 0xD3, 0xF1, 0x79, 0xBC, 0x25, 0xF4, 0xB5, 0xBE,
      0xD2,        0xB9, 0xD9, 0x80, 0x28, 0x00, 0x04, 0x68, 0xD5, 0xC9, 0x50,
  };
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, buffer, sizeof(expected));
}

static void test_message_build_xor_mapped_address_that_doesnt_fit() {
  // one byte too small for the attribute's header and its IPv6 value
  uint8_t buffer[43];
  stun_socket_address_t const address = {
      .ip = {{0x20, 0x01, 0x0D, 0xB8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22,
              0x33, 0x44, 0x55, 0x66, 0x77}},
      .port = 32853,
  };
  auto const attribute = xor_mapped(address);

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_SUCCESS, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_write(&builder, &attribute));

  // the builder is unchanged
  TEST_ASSERT_EQUAL_size_t(STUN_WIRE_HEADER_MIN_SIZE, builder.size);
}

static stun_attribute_t alternate(stun_socket_address_t address) {
  return (stun_attribute_t){
      .type = STUN_ATTRIBUTE_ALTERNATE_SERVER,
      .alternate_server = address,
  };
}

// the address an ALTERNATE-SERVER or MAPPED-ADDRESS holds
static stun_socket_address_t const *
address_in(stun_attribute_t const *attribute) {
  return attribute->type == STUN_ATTRIBUTE_ALTERNATE_SERVER
             ? &attribute->alternate_server
             : &attribute->mapped_address;
}

// an ALTERNATE-SERVER or MAPPED-ADDRESS goes out as written, not XORed, and
// parses back
static void expect_address(stun_attribute_t attribute,
                           size_t size,
                           uint8_t const expected[size]) {
  uint8_t buffer[64];
  auto const address = *address_in(&attribute);

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &attribute));
  TEST_ASSERT_EQUAL_size_t(STUN_WIRE_HEADER_MIN_SIZE + size, builder.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected, buffer + STUN_WIRE_HEADER_MIN_SIZE,
                                size);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(attribute.type, next.value.type);
  TEST_ASSERT_EQUAL_MEMORY(&address.ip, &address_in(&next.value)->ip,
                           sizeof(address.ip));
  TEST_ASSERT_EQUAL_UINT16(address.port, address_in(&next.value)->port);
}

static void test_message_build_alternate_server_ipv4() {
  stun_socket_address_t const address = {
      .ip = {{[10] = 0xFF, 0xFF, 192, 0, 2, 1}},
      .port = 32853,
  };
  uint8_t const expected[] = {ALTERNATE_SERVER_V4};
  expect_address(alternate(address), sizeof(expected), expected);
}

static void test_message_build_alternate_server_ipv6() {
  stun_socket_address_t const address = {
      .ip = {{0x20, 0x01, 0x0D, 0xB8, 0x12, 0x34, 0x56, 0x78, 0x00, 0x11, 0x22,
              0x33, 0x44, 0x55, 0x66, 0x77}},
      .port = 32853,
  };
  uint8_t const expected[] = {ALTERNATE_SERVER_V6};
  expect_address(alternate(address), sizeof(expected), expected);
}

static void test_message_build_mapped_address_ipv4() {
  stun_attribute_t const attribute = {
      .type = STUN_ATTRIBUTE_MAPPED_ADDRESS,
      .mapped_address = {.ip = {{[10] = 0xFF, 0xFF, 192, 0, 2, 1}},
                         .port = 32853},
  };
  uint8_t const expected[] = {MAPPED_ADDRESS_V4};
  expect_address(attribute, sizeof(expected), expected);
}

static void test_message_build_mapped_address_ipv6() {
  stun_attribute_t const attribute = {
      .type = STUN_ATTRIBUTE_MAPPED_ADDRESS,
      .mapped_address = {.ip = {{0x20, 0x01, 0x0D, 0xB8, 0x12, 0x34, 0x56, 0x78,
                                 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
                                 0x77}},
                         .port = 32853},
  };
  uint8_t const expected[] = {MAPPED_ADDRESS_V6};
  expect_address(attribute, sizeof(expected), expected);
}

static void test_message_build_alternate_server_that_doesnt_fit() {
  // one byte too small for the attribute's header and its IPv4 value
  uint8_t buffer[31];
  auto const attribute = alternate((stun_socket_address_t){
      .ip = {{[10] = 0xFF, 0xFF, 192, 0, 2, 1}},
      .port = 32853,
  });

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_write(&builder, &attribute));
  TEST_ASSERT_EQUAL_size_t(STUN_WIRE_HEADER_MIN_SIZE, builder.size);
}

static void test_message_build_alternate_domain() {
  uint8_t buffer[48];
  uint8_t const value[] = {'e', 'x', 'a', 'm', 'p', 'l',
                           'e', '.', 'o', 'r', 'g'};
  stun_attribute_t const domain = {
      .type = STUN_ATTRIBUTE_ALTERNATE_DOMAIN,
      .alternate_domain = {sizeof(value), value},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &domain));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  auto const next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_ALTERNATE_DOMAIN, next.value.type);
  TEST_ASSERT_EQUAL_size_t(sizeof(value), next.value.alternate_domain.size);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(value, next.value.alternate_domain.data,
                                sizeof(value));
}

// one byte past STUN_ALTERNATE_DOMAIN_MAX, which neither parses nor builds
static void test_message_build_alternate_domain_too_long() {
  uint8_t value[STUN_ALTERNATE_DOMAIN_MAX + 1];
  memset(value, 'x', sizeof(value));
  stun_attribute_t const domain = {
      .type = STUN_ATTRIBUTE_ALTERNATE_DOMAIN,
      .alternate_domain = {sizeof(value), value},
  };
  uint8_t buffer[20 + 4 + sizeof(value) + 8];

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &domain));
}

static void test_message_build_password_algorithms() {
  uint8_t buffer[64];
  uint8_t const list[] = {0, 2, 0, 0, 0, 1, 0, 0};
  stun_attribute_t const algorithms = {
      .type = STUN_ATTRIBUTE_PASSWORD_ALGORITHMS,
      .password_algorithms = {sizeof(list), list},
  };
  stun_attribute_t const algorithm = {
      .type = STUN_ATTRIBUTE_PASSWORD_ALGORITHM,
      .password_algorithm = STUN_PASSWORD_ALGORITHM_SHA256,
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &algorithms));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &algorithm));

  // each as the wire has it, the list unchanged
  uint8_t const expected[] = {0x80, 0x02, 0,    8,    0, 2, 0, 0, 0, 1,
                              0,    0,    0x00, 0x1D, 0, 4, 0, 2, 0, 0};
  TEST_ASSERT_EQUAL_size_t(20 + sizeof(expected), builder.size);
  TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, buffer + 20, sizeof(expected));
}

static void test_message_build_rejects_unframed_password_algorithms() {
  uint8_t buffer[64];
  uint8_t const list[] = {0, 2, 0, 8, 0, 1, 0, 0};
  stun_attribute_t const algorithms = {
      .type = STUN_ATTRIBUTE_PASSWORD_ALGORITHMS,
      .password_algorithms = {sizeof(list), list},
  };

  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_ERROR, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &algorithms));
  TEST_ASSERT_EQUAL_size_t(20, builder.size);
}

static void test_message_build_rejects_a_zeroed_xor_address() {
  uint8_t buffer[64];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_SUCCESS, STUN_METHOD_BINDING);

  stun_attribute_t const zeroed = {
      .type = STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS,
      .xor_mapped_address = {{0}},
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &zeroed));
}

static void test_message_build_write_rejects_unsupported_types() {
  uint8_t buffer[28];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);

  stun_attribute_t const fingerprint = {
      .type = STUN_ATTRIBUTE_FINGERPRINT,
      .fingerprint = 0,
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &fingerprint));

  // SOFTWARE's wire type, which has to go through its own checks
  stun_attribute_t const typed = {
      .type = STUN_ATTRIBUTE_OTHER,
      .other = {.wire_type = 0x8022},
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &typed));

  // added by signing, not written
  stun_attribute_t const integrity = {
      .type = STUN_ATTRIBUTE_MESSAGE_INTEGRITY,
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &integrity));

  // a type outside the enum, which must not append as an empty value
  stun_attribute_t const out_of_range = {
      .type = (stun_attribute_type_t)(STUN_ATTRIBUTE_FINGERPRINT + 1),
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_write(&builder, &out_of_range));

  // the builder is unchanged
  TEST_ASSERT_EQUAL_size_t(STUN_WIRE_HEADER_MIN_SIZE, builder.size);
}

static void test_message_build_write_rejects_what_doesnt_fit() {
  uint8_t const value[] = {'a', 'b', 'c'};
  stun_attribute_t const software = {
      .type = STUN_ATTRIBUTE_SOFTWARE,
      .software = {sizeof(value), value},
  };

  // no room left for the attribute's header
  uint8_t small[23];
  auto builder =
      begin(small, sizeof(small), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_write(&builder, &software));

  // the value fits, but its padding doesn't
  uint8_t tight[27];
  builder =
      begin(tight, sizeof(tight), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_write(&builder, &software));

  // room for the attribute's header and nothing else
  uint8_t header_only[24];
  builder = begin(header_only, sizeof(header_only), STUN_CLASS_REQUEST,
                  STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_write(&builder, &software));

  stun_socket_address_t const address = {
      .ip = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 0, 2, 1}},
      .port = 32853,
  };
  auto const xor = xor_mapped(address);
  builder = begin(header_only, sizeof(header_only), STUN_CLASS_REQUEST,
                  STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_write(&builder, &xor));
}

static void test_message_build_sign() {
  uint8_t buffer[64];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);

  stun_const_view_t const key = {
      .size = sizeof(RFC5769_PASSWORD) - 1,
      .data = (uint8_t const *)RFC5769_PASSWORD,
  };
  stun_integrity_t const integrity = {.key = key,
                                      .algorithms = STUN_INTEGRITY_SHA1};
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, integrity));
  TEST_ASSERT_EQUAL_size_t(52, builder.size);

  // it parses back as a request whose last two attributes are
  // MESSAGE-INTEGRITY and FINGERPRINT, checking with the key
  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const signature = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(signature.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, signature.value.type);

  auto const fingerprint = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(fingerprint.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT, fingerprint.value.type);
  TEST_ASSERT_FALSE(stun_attribute_next(&attributes).has_value);

  TEST_ASSERT_TRUE(
      stun_integrity_check(&signature.value.message_integrity, key));

  // room for FINGERPRINT but not MESSAGE-INTEGRITY too leaves it unchanged
  builder = begin(buffer, 51, STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_end(&builder, integrity));
  TEST_ASSERT_EQUAL_size_t(20, builder.size);
}

static void test_message_build_sign_sha256() {
  uint8_t buffer[64];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);

  stun_integrity_t const integrity = {
      .key = {.size = sizeof(RFC5769_PASSWORD) - 1,
              .data = (uint8_t const *)RFC5769_PASSWORD},
      .algorithms = STUN_INTEGRITY_SHA256,
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, integrity));
  TEST_ASSERT_EQUAL_size_t(64, builder.size);

  // MESSAGE-INTEGRITY-SHA256 at its full size, then FINGERPRINT
  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const signature = stun_attribute_next(&attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256,
                    signature.value.type);
  TEST_ASSERT_EQUAL_size_t(STUN_HMAC_SHA256_SIZE,
                           signature.value.message_integrity_sha256.hmac.size);
  TEST_ASSERT_TRUE(stun_integrity_sha256_check(
      &signature.value.message_integrity_sha256, integrity.key));
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT,
                    stun_attribute_next(&attributes).value.type);
  TEST_ASSERT_FALSE(stun_attribute_next(&attributes).has_value);

  // room for FINGERPRINT and a MESSAGE-INTEGRITY, but not the longer
  // MESSAGE-INTEGRITY-SHA256, leaves it unchanged
  builder = begin(buffer, 63, STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_end(&builder, integrity));
  TEST_ASSERT_EQUAL_size_t(20, builder.size);
}

static void test_message_build_sign_both() {
  uint8_t buffer[88];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);

  stun_integrity_t const integrity = {
      .key = {.size = sizeof(RFC5769_PASSWORD) - 1,
              .data = (uint8_t const *)RFC5769_PASSWORD},
      .algorithms = STUN_INTEGRITY_SHA1 | STUN_INTEGRITY_SHA256,
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, integrity));
  TEST_ASSERT_EQUAL_size_t(sizeof(buffer), builder.size);

  // MESSAGE-INTEGRITY, MESSAGE-INTEGRITY-SHA256 and FINGERPRINT, each HMAC
  // checking
  auto const parsed = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto const sha1 = stun_attribute_next(&attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, sha1.value.type);
  TEST_ASSERT_TRUE(
      stun_integrity_check(&sha1.value.message_integrity, integrity.key));

  auto const sha256 = stun_attribute_next(&attributes);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY_SHA256, sha256.value.type);
  TEST_ASSERT_TRUE(stun_integrity_sha256_check(
      &sha256.value.message_integrity_sha256, integrity.key));

  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_FINGERPRINT,
                    stun_attribute_next(&attributes).value.type);
  TEST_ASSERT_FALSE(stun_attribute_next(&attributes).has_value);

  // room for all but the last byte leaves it unchanged
  builder = begin(buffer, sizeof(buffer) - 1, STUN_CLASS_REQUEST,
                  STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_end(&builder, integrity));
  TEST_ASSERT_EQUAL_size_t(20, builder.size);
}

static void test_message_build_rejects_invalid_integrity() {
  uint8_t buffer[64];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);

  stun_integrity_t const empty_key = {.algorithms = STUN_INTEGRITY_SHA1};
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_end(&builder, empty_key));
  TEST_ASSERT_EQUAL_size_t(20, builder.size);

  stun_integrity_t const no_algorithm = {
      .key = {.size = 3, .data = (uint8_t const *)"key"},
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_end(&builder, no_algorithm));
  TEST_ASSERT_EQUAL_size_t(20, builder.size);

  stun_integrity_t const unknown = {
      .key = no_algorithm.key,
      .algorithms = STUN_INTEGRITY_SHA1 | 1u << 2,
  };
  TEST_ASSERT_EQUAL(STUN_RESULT_INVALID,
                    stun_message_builder_end(&builder, unknown));
  TEST_ASSERT_EQUAL_size_t(20, builder.size);
}

static void test_message_build_rejects_a_message_that_doesnt_fit() {
  // the header fits, the FINGERPRINT doesn't
  uint8_t buffer[24];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);
  TEST_ASSERT_EQUAL(STUN_RESULT_NO_SPACE,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_size_t(STUN_WIRE_HEADER_MIN_SIZE, builder.size);
}

static void test_message_build_caps_a_large_buffer() {
  uint8_t buffer[STUN_WIRE_MESSAGE_MAX_SIZE + 16];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, STUN_METHOD_BINDING);

  // only what the 16-bit length field can describe is used
  TEST_ASSERT_EQUAL_size_t(STUN_WIRE_MESSAGE_MAX_SIZE, builder.buffer.size);

  // and a message still builds into it, with a correct length
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  TEST_ASSERT_EQUAL_size_t(28, builder.size);
  auto const parsed = stun_message_parse(
      (stun_const_view_t){.size = builder.size, .data = buffer}, &attributes);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
}

static void test_message_parse() {
  uint8_t const data[] = {SUCCESS(12), XOR_MAPPED_ADDRESS_V4};
  auto const parsed = parse(sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_SUCCESS, parsed.header.message_class);
  TEST_ASSERT_EQUAL_INT(STUN_METHOD_BINDING, parsed.header.method);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(transaction_id.bytes,
                                parsed.header.transaction_id.bytes, 12);
  TEST_ASSERT_EQUAL_size_t(sizeof(data), attributes.reader.message.size);
  TEST_ASSERT_EQUAL_PTR(data, attributes.reader.message.data);
}

static void test_message_parse_class_and_method() {
  // a request of method 0x002 parses as valid with that method
  uint8_t const other_method[] = {
      0x00, 0x02, 0, 0, COOKIE, TRANSACTION_ID,
  };
  auto parsed = parse(sizeof(other_method), other_method);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_REQUEST, parsed.header.message_class);
  TEST_ASSERT_EQUAL_UINT16(0x002, parsed.header.method);

  // a Binding indication
  uint8_t const indication[] = {0x00, 0x11, 0, 0, COOKIE, TRANSACTION_ID};
  parsed = parse(sizeof(indication), indication);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL(STUN_CLASS_INDICATION, parsed.header.message_class);
  TEST_ASSERT_EQUAL_UINT16(STUN_METHOD_BINDING, parsed.header.method);

  // method 0xFFF builds and parses back
  uint8_t buffer[28];
  auto builder = begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, 0xFFF);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  uint8_t const fff_header[] = {0x3E, 0xEF};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(fff_header, buffer, sizeof(fff_header));
  parsed = parse(sizeof(buffer), buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL_UINT16(0xFFF, parsed.header.method);

  // method 0x0A5 exercises each of the three method parts differently
  builder = begin(buffer, sizeof(buffer), STUN_CLASS_REQUEST, 0x0A5);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));
  uint8_t const a5_header[] = {0x02, 0x45};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(a5_header, buffer, sizeof(a5_header));
  parsed = parse(sizeof(buffer), buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);
  TEST_ASSERT_EQUAL_UINT16(0x0A5, parsed.header.method);
}

static void test_message_parse_long_term_sample() {
  uint8_t const data[] = {RFC5769_LONG_TERM_REQUEST};
  auto const parsed = parse(sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  // USERNAME: skip the 4-byte attribute header in the macro
  auto next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_USERNAME, next.value.type);
  TEST_ASSERT_EQUAL_size_t(18, next.value.username.size);
  uint8_t const expected_username[] = {0xE3, 0x83, 0x9E, 0xE3, 0x83, 0x88,
                                       0xE3, 0x83, 0xAA, 0xE3, 0x83, 0x83,
                                       0xE3, 0x82, 0xAF, 0xE3, 0x82, 0xB9};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected_username, next.value.username.data,
                                sizeof(expected_username));

  // NONCE: skip the 4-byte attribute header in the macro
  next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_NONCE, next.value.type);
  TEST_ASSERT_EQUAL_size_t(28, next.value.nonce.size);
  uint8_t const expected_nonce[] = {
      'f', '/', '/', '4', '9', '9', 'k', '9', '5', '4', 'd', '6', 'O', 'L',
      '3', '4', 'o', 'L', '9', 'F', 'S', 'T', 'v', 'y', '6', '4', 's', 'A'};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected_nonce, next.value.nonce.data,
                                sizeof(expected_nonce));

  // REALM: skip the 4-byte attribute header in the macro
  next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_REALM, next.value.type);
  TEST_ASSERT_EQUAL_size_t(11, next.value.realm.size);
  uint8_t const expected_realm[] = {'e', 'x', 'a', 'm', 'p', 'l',
                                    'e', '.', 'o', 'r', 'g'};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(expected_realm, next.value.realm.data,
                                sizeof(expected_realm));

  // MESSAGE-INTEGRITY
  next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MESSAGE_INTEGRITY, next.value.type);
}

static void test_message_rejects_other_protocols() {
  uint8_t const wrong_cookie[] = {
      0x01, 0x01, 0, 12, NOT_COOKIE, TRANSACTION_ID, XOR_MAPPED_ADDRESS_V4,
  };
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_BROKEN,
                    parse(sizeof(wrong_cookie), wrong_cookie).status);

  // the top bits set, as in RTP
  uint8_t const top_bits[] = {
      0x81, 0x01, 0, 12, COOKIE, TRANSACTION_ID, XOR_MAPPED_ADDRESS_V4,
  };
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_BROKEN,
                    parse(sizeof(top_bits), top_bits).status);
}

static void test_message_rejects_bad_lengths() {
  // the length counts past the datagram
  uint8_t const long_length[] = {SUCCESS(16), XOR_MAPPED_ADDRESS_V4};
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_BROKEN,
                    parse(sizeof(long_length), long_length).status);

  uint8_t const trailing[] = {SUCCESS(12), XOR_MAPPED_ADDRESS_V4, 0, 0, 0, 0};
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_BROKEN,
                    parse(sizeof(trailing), trailing).status);

  uint8_t const truncated[] = {0x01, 0x01, 0, 0, COOKIE};
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_BROKEN,
                    parse(sizeof(truncated), truncated).status);

  // an attribute running past the message
  uint8_t const attribute[] = {SUCCESS(8), 0x80, 0x22, 0, 8, 1, 2, 3, 4};
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_BROKEN,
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

static void test_message_accepts_unknown_types() {
  // a comprehension-required type is yielded as unknown, not rejected
  uint8_t const required[] = {
      SUCCESS(20), XOR_MAPPED_ADDRESS_V4, 0x7F, 0xFF, 0, 4, 1, 2, 3, 4,
  };
  auto const parsed = parse(sizeof(required), required);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  // a success without XOR-MAPPED-ADDRESS is valid (the application checks)
  uint8_t const success[] = {SUCCESS(8), SOFTWARE};
  auto const parsed2 = parse(sizeof(success), success);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed2.status);
}

static void test_message_mapped_and_xor_mapped_address() {
  // a Binding success with both MAPPED-ADDRESS and XOR-MAPPED-ADDRESS
  uint8_t const data[] = {SUCCESS(24), MAPPED_ADDRESS_V4,
                          XOR_MAPPED_ADDRESS_V4};
  auto const parsed = parse(sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  auto next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_MAPPED_ADDRESS, next.value.type);
  uint8_t const ip[16] = {[10] = 0xFF, 0xFF, 192, 0, 2, 1};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(ip, next.value.mapped_address.ip.addr, 16);
  TEST_ASSERT_EQUAL_UINT16(32853, next.value.mapped_address.port);

  next = stun_attribute_next(&attributes);
  TEST_ASSERT_TRUE(next.has_value);
  TEST_ASSERT_EQUAL(STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS, next.value.type);
  auto const xor_address = stun_xor_address_decode(
      next.value.xor_mapped_address, parsed.header.transaction_id);
  uint8_t const xor_ip[16] = {[10] = 0xFF, 0xFF, 192, 0, 2, 1};
  TEST_ASSERT_EQUAL_UINT8_ARRAY(xor_ip, xor_address.ip.addr, sizeof(xor_ip));
  TEST_ASSERT_EQUAL_UINT16(32853, xor_address.port);

  TEST_ASSERT_FALSE(stun_attribute_next(&attributes).has_value);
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
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_BROKEN,
                    parse(sizeof(data), data).status);
}

static void test_message_summarizes_a_parsed_request() {
  uint8_t const data[] = {RFC5769_REQUEST};
  auto const parsed = parse(sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  // SOFTWARE, PRIORITY and ICE-CONTROLLED as unknown, USERNAME,
  // MESSAGE-INTEGRITY and FINGERPRINT, and nothing else
  uint32_t const expected_present = (1u << STUN_ATTRIBUTE_SOFTWARE) |
                                    (1u << STUN_ATTRIBUTE_OTHER) |
                                    (1u << STUN_ATTRIBUTE_USERNAME) |
                                    (1u << STUN_ATTRIBUTE_MESSAGE_INTEGRITY) |
                                    (1u << STUN_ATTRIBUTE_FINGERPRINT);
  TEST_ASSERT_EQUAL_UINT32(expected_present, parsed.header.present);

  TEST_ASSERT_TRUE(stun_message_has(&parsed.header, STUN_ATTRIBUTE_USERNAME));
  TEST_ASSERT_FALSE(
      stun_message_has(&parsed.header, STUN_ATTRIBUTE_XOR_MAPPED_ADDRESS));
}

static void test_message_ignores_attributes_after_integrity() {
  // anything after MESSAGE-INTEGRITY other than FINGERPRINT is skipped, so it
  // isn't in the summary
  uint8_t const data[] = {
      REQUEST(48),
      // PRIORITY
      0x00,
      0x24,
      0,
      4,
      1,
      2,
      3,
      4,
      // MESSAGE-INTEGRITY
      0x00,
      0x08,
      0,
      20,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      0,
      // an unknown comprehension-required type
      0x00,
      0x2B,
      0,
      4,
      1,
      2,
      3,
      4,
      // SOFTWARE
      0x80,
      0x22,
      0,
      3,
      'a',
      'b',
      'c',
      0,
  };
  auto const parsed = parse(sizeof(data), data);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, parsed.status);

  uint32_t const expected_present =
      (1u << STUN_ATTRIBUTE_OTHER) | (1u << STUN_ATTRIBUTE_MESSAGE_INTEGRITY);
  TEST_ASSERT_EQUAL_UINT32(expected_present, parsed.header.present);
  TEST_ASSERT_FALSE(stun_message_has(&parsed.header, STUN_ATTRIBUTE_SOFTWARE));
}

static void test_message_broken_by_attribute_after_fingerprint() {
  // build a Binding success with XOR-MAPPED-ADDRESS
  uint8_t buffer[64];
  auto builder =
      begin(buffer, sizeof(buffer), STUN_CLASS_SUCCESS, STUN_METHOD_BINDING);
  stun_socket_address_t const address = {
      .ip = {{[10] = 0xFF, 0xFF, 192, 0, 2, 1}},
      .port = 32853,
  };
  auto const mapped = xor_mapped(address);
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_write(&builder, &mapped));
  TEST_ASSERT_EQUAL(STUN_RESULT_OK,
                    stun_message_builder_end(&builder, (stun_integrity_t){}));

  // without the extra attribute it parses as VALID
  auto const valid = parse(builder.size, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_VALID, valid.status);

  // append a SOFTWARE attribute after FINGERPRINT (type=0x8022, len=3)
  size_t const fp_end = builder.size;
  buffer[fp_end + 0] = 0x80;
  buffer[fp_end + 1] = 0x22;
  buffer[fp_end + 2] = 0;
  buffer[fp_end + 3] = 3;
  buffer[fp_end + 4] = 'a';
  buffer[fp_end + 5] = 'b';
  buffer[fp_end + 6] = 'c';
  size_t const total = fp_end + 8; // 4 header + 3 value + 1 padding

  // update the header length to include the extra attribute
  uint16_t const new_length = (uint16_t)(total - 20);
  buffer[2] = (uint8_t)(new_length >> 8);
  buffer[3] = (uint8_t)new_length;

  auto const broken = parse(total, buffer);
  TEST_ASSERT_EQUAL(STUN_MESSAGE_PARSE_BROKEN, broken.status);
}

void message_tests() {
  RUN_TEST(test_message_build);
  RUN_TEST(test_message_build_interleaves_class_and_method);
  RUN_TEST(test_attribute_rewind);
  RUN_TEST(test_message_build_other);
  RUN_TEST(test_message_build_other_no_space);
  RUN_TEST(test_message_build_software);
  RUN_TEST(test_message_build_username);
  RUN_TEST(test_message_build_username_max_fits);
  RUN_TEST(test_message_build_realm);
  RUN_TEST(test_message_build_realm_max_fits);
  RUN_TEST(test_message_build_realm_too_long);
  RUN_TEST(test_message_build_nonce);
  RUN_TEST(test_message_build_nonce_max_fits);
  RUN_TEST(test_message_build_nonce_too_long);
  RUN_TEST(test_message_build_error_code);
  RUN_TEST(test_message_build_error_code_without_phrase);
  RUN_TEST(test_message_build_error_code_rejects_out_of_range);
  RUN_TEST(test_message_build_unknown_attributes);
  RUN_TEST(test_message_build_unknown_attributes_rejects_too_many);
  RUN_TEST(test_message_build_xor_mapped_address_ipv4);
  RUN_TEST(test_message_build_xor_mapped_address_ipv6);
  RUN_TEST(test_message_build_xor_mapped_address_that_doesnt_fit);
  RUN_TEST(test_message_build_alternate_server_ipv4);
  RUN_TEST(test_message_build_alternate_server_ipv6);
  RUN_TEST(test_message_build_alternate_server_that_doesnt_fit);
  RUN_TEST(test_message_build_mapped_address_ipv4);
  RUN_TEST(test_message_build_mapped_address_ipv6);
  RUN_TEST(test_message_build_alternate_domain);
  RUN_TEST(test_message_build_alternate_domain_too_long);
  RUN_TEST(test_message_build_password_algorithms);
  RUN_TEST(test_message_build_rejects_unframed_password_algorithms);
  RUN_TEST(test_message_build_rejects_a_zeroed_xor_address);
  RUN_TEST(test_message_build_write_rejects_unsupported_types);
  RUN_TEST(test_message_build_write_rejects_what_doesnt_fit);
  RUN_TEST(test_message_build_sign);
  RUN_TEST(test_message_build_sign_sha256);
  RUN_TEST(test_message_build_sign_both);
  RUN_TEST(test_message_build_rejects_invalid_integrity);
  RUN_TEST(test_message_build_rejects_a_message_that_doesnt_fit);
  RUN_TEST(test_message_build_caps_a_large_buffer);
  RUN_TEST(test_message_parse);
  RUN_TEST(test_message_parse_class_and_method);
  RUN_TEST(test_message_parse_long_term_sample);
  RUN_TEST(test_message_rejects_other_protocols);
  RUN_TEST(test_message_rejects_bad_lengths);
  RUN_TEST(test_message_attributes);
  RUN_TEST(test_message_no_attributes);
  RUN_TEST(test_message_accepts_unknown_types);
  RUN_TEST(test_message_mapped_and_xor_mapped_address);
  RUN_TEST(test_message_fingerprint);
  RUN_TEST(test_message_summarizes_a_parsed_request);
  RUN_TEST(test_message_ignores_attributes_after_integrity);
  RUN_TEST(test_message_broken_by_attribute_after_fingerprint);
}
