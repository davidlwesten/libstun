#pragma once

#include <byo/stun/stun.h>

typedef enum stun_retransmit_action {
  /// Not due before `next`
  STUN_RETRANSMIT_WAIT,
  /// Send now: the transmission is counted and `next` moved on
  STUN_RETRANSMIT_SEND,
  /// No response to the last transmission either
  STUN_RETRANSMIT_DONE,
} stun_retransmit_action_t;

/** @brief What a schedule says to do at `now` */
stun_retransmit_action_t stun_retransmit_update(stun_retransmit_t *retransmit,
                                                stun_time_ms_t now);
