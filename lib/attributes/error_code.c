#include "attributes.h"

#include "stun_wire_gen.h"

#include <byo/stun/stun.h>

#include <string.h>

// error codes are class * 100 + number
static constexpr uint8_t CLASS_MIN = 3;
static constexpr uint8_t CLASS_MAX = 6;
static constexpr uint8_t NUMBERS_PER_CLASS = 100;

stun_attribute_read_result_t
stun_attribute_parse_error_code(stun_wire_attribute_t const *attribute,
                                stun_attribute_reader_t const *) {
  struct stun_wire_error_code error;
  if (stun_wire_error_code_decode(&error, attribute->value.ptr,
                                  attribute->value.len) != STUN_WIRE_OK) {
    return STUN_INVALID_READ_RESULT;
  }

  if (error.class < CLASS_MIN || error.class > CLASS_MAX ||
      error.number >= NUMBERS_PER_CLASS) {
    return STUN_INVALID_READ_RESULT;
  }

  return (stun_attribute_read_result_t){
      .status = STUN_ATTRIBUTE_READ_ATTRIBUTE,
      .attribute =
          {
              .type = STUN_ATTRIBUTE_ERROR_CODE,
              .error_code =
                  (uint16_t)(error.class * NUMBERS_PER_CLASS + error.number),
          },
  };
}

// RFC 8489's recommended reason phrases, keyed by stun.h's error codes
typedef struct reason {
  uint16_t code;
  char const *phrase;
} reason_t;

static reason_t const REASONS[] = {
    {STUN_ERROR_CODE_TRY_ALTERNATE, "Try Alternate"},
    {STUN_ERROR_CODE_BAD_REQUEST, "Bad Request"},
    {STUN_ERROR_CODE_UNAUTHENTICATED, "Unauthenticated"},
    {STUN_ERROR_CODE_UNKNOWN_ATTRIBUTE, "Unknown Attribute"},
    {STUN_ERROR_CODE_STALE_NONCE, "Stale Nonce"},
    {STUN_ERROR_CODE_SERVER_ERROR, "Server Error"},
};

static char const *reason_for(uint16_t code) {
  for (size_t i = 0; i < sizeof(REASONS) / sizeof(REASONS[0]); ++i) {
    if (REASONS[i].code == code) {
      return REASONS[i].phrase;
    }
  }
  return nullptr;
}

stun_attribute_write_result_t
stun_attribute_build_error_code(stun_attribute_t const *attribute,
                                stun_view_t out) {
  auto const code = attribute->error_code;
  if (code < CLASS_MIN * NUMBERS_PER_CLASS ||
      code > CLASS_MAX * NUMBERS_PER_CLASS + NUMBERS_PER_CLASS - 1) {
    return (stun_attribute_write_result_t){.status = STUN_WIRE_INVALID};
  }

  char const *const phrase = reason_for(code);
  size_t const phrase_len = phrase ? strlen(phrase) : 0;

  struct stun_wire_error_code wire = {
      .class = (uint8_t)(code / NUMBERS_PER_CLASS),
      .number = (uint8_t)(code % NUMBERS_PER_CLASS),
      .reason = {.ptr = (uint8_t const *)phrase, .len = phrase_len},
  };

  size_t written = 0;
  auto const status =
      stun_wire_error_code_encode(&wire, out.data, out.size, &written);
  return (stun_attribute_write_result_t){.status = status, .written = written};
}
