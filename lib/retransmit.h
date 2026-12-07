#pragma once

#include <byo/stun/stun.h>

typedef enum stun_retransmit_status {
  STUN_RETRANSMIT_WAIT,
  STUN_RETRANSMIT_DUE,
  /// No response to the last transmission either
  STUN_RETRANSMIT_GAVE_UP,
} stun_retransmit_status_t;

stun_retransmit_status_t
stun_retransmit_poll(stun_retransmit_t const *retransmit, stun_time_ms_t now);

void stun_retransmit_advance(stun_retransmit_t *retransmit, stun_time_ms_t now);
