#include "retransmit.h"

#include <assert.h>

stun_retransmit_action_t stun_retransmit_update(stun_retransmit_t *retransmit,
                                                stun_time_ms_t now) {
  assert(retransmit);

  if (now < retransmit->next) {
    return STUN_RETRANSMIT_WAIT;
  }

  auto const config = &retransmit->config;
  if (retransmit->count == config->attempts) {
    return STUN_RETRANSMIT_DONE;
  }

  retransmit->count += 1;
  retransmit->next = now + (retransmit->count < config->attempts
                                ? config->rto << (retransmit->count - 1)
                                : config->rto * config->last_wait);
  return STUN_RETRANSMIT_SEND;
}
