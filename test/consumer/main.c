// Proves the public headers are usable from C11, that a parent links
// stun::stun, and that one call path works: begin an agent, send a Binding
// request, get its first SEND.
#include <byo/stun/auth.h>
#include <byo/stun/stun.h>

#include <stddef.h>

// Not for a real agent, which needs a cryptographically secure RNG
static bool fill(void *ctx, size_t size, uint8_t data[]) {
  uint8_t *seed = ctx;

  for (size_t i = 0; i < size; i++) {
    data[i] = (uint8_t)(*seed)++;
  }
  return true;
}

int main(void) {
  uint8_t seed = 1;

  stun_config_t config = {0};
  config.rng = (stun_rng_t){fill, &seed};

  stun_agent_t *agent = stun_agent_begin(config);
  if (!agent) {
    return 1;
  }

  uint8_t buffer[256];
  stun_transaction_t transaction;
  stun_message_builder_t body = stun_transaction_init(
      &transaction, (stun_view_t){sizeof buffer, buffer}, NULL);

  stun_retransmit_config_t retransmit = {STUN_RETRANSMIT_DEFAULT_RTO,
                                         STUN_RETRANSMIT_DEFAULT_ATTEMPTS,
                                         STUN_RETRANSMIT_DEFAULT_LAST_WAIT};

  stun_integrity_t unsigned_send = {{0, NULL}, 0};
  if (stun_agent_request(agent, &transaction, STUN_METHOD_BINDING, retransmit,
                         unsigned_send, &body) != STUN_RESULT_OK) {
    return 1;
  }

  stun_optional_event_t event = stun_agent_poll(agent, 0);
  if (!event.has_value || event.value.type != STUN_EVENT_SEND) {
    return 1;
  }

  stun_agent_end(agent);
  return 0;
}
