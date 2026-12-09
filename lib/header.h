#pragma once

#include <stddef.h>
#include <stdint.h>

#include <byo/stun/stun.h>

#include "stun_wire_gen.h"

// What every STUN message (RFC 8489) starts with, as plain data

static constexpr size_t STUN_HEADER_SIZE = STUN_WIRE_HEADER_MIN_SIZE;

typedef struct stun_transaction_id {
  uint8_t bytes[12];
} stun_transaction_id_t;

typedef struct stun_header {
  stun_class_t message_class;
  stun_method_type_t method;
  /// The length of the attributes following the header, from the wire
  uint16_t length;
  stun_transaction_id_t transaction_id;
} stun_header_t;
