#include "retransmit.h"

#include <assert.h>

// RTO, the first wait, doubling after every transmission
static constexpr stun_time_ms_t FIRST_WAIT = 500;

// Rc
static constexpr uint32_t ATTEMPTS = 7;

// Rm, the wait after the last transmission in RTOs
static constexpr stun_time_ms_t LAST_WAIT = 16;

stun_retransmit_action_t stun_retransmit_update(stun_retransmit_t *retransmit,
                                                stun_time_ms_t now) {
  assert(retransmit);

  if (now < retransmit->next) {
    return STUN_RETRANSMIT_WAIT;
  }

  if (retransmit->count == ATTEMPTS) {
    return STUN_RETRANSMIT_DONE;
  }

  retransmit->count += 1;
  retransmit->next = now + (retransmit->count < ATTEMPTS
                                ? FIRST_WAIT << (retransmit->count - 1)
                                : FIRST_WAIT * LAST_WAIT);
  return STUN_RETRANSMIT_SEND;
}
