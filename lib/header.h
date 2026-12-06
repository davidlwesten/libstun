#pragma once

#include <stddef.h>
#include <stdint.h>

#include <byo/stun/stun.h>

// What every STUN message (RFC 8489) starts with, as plain data

static constexpr size_t STUN_HEADER_SIZE = 20;
static constexpr size_t STUN_TRANSACTION_ID_SIZE = 12;

typedef struct stun_transaction_id {
  uint8_t bytes[STUN_TRANSACTION_ID_SIZE];
} stun_transaction_id_t;

typedef struct stun_header {
  stun_class_t message_class;
  stun_method_type_t method;
  stun_transaction_id_t transaction_id;
} stun_header_t;
