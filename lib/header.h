#pragma once

#include <stddef.h>
#include <stdint.h>

#include <byo/stun/stun.h>

// What every STUN message (RFC 8489) starts with, as plain data

static constexpr size_t STUN_HEADER_SIZE = 20;

typedef struct stun_header {
  stun_class_t message_class;
  stun_method_type_t method;
  stun_transaction_id_t transaction_id;
} stun_header_t;
