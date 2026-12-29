#include "transport.h"

#include "retransmit.h"

#include <assert.h>

stun_transport_t stun_transport_start(stun_transport_kind_t kind,
                                      stun_retransmit_config_t config) {
  return (stun_transport_t){.kind = kind, .schedule = {.config = config}};
}

static stun_transport_action_t reliable_update(stun_retransmit_t *schedule,
                                               stun_time_ms_t now) {
  switch (stun_retransmit_update(schedule, now)) {
  case STUN_RETRANSMIT_WAIT:
    return STUN_TRANSPORT_WAIT;
  case STUN_RETRANSMIT_SEND:
    return STUN_TRANSPORT_SEND;
  case STUN_RETRANSMIT_DONE:
    return STUN_TRANSPORT_FAIL;
  }

  return STUN_TRANSPORT_FAIL;
}

static stun_transport_action_t once_update(stun_retransmit_t *schedule) {
  if (schedule->count > 0) {
    return STUN_TRANSPORT_WAIT;
  }

  schedule->count = 1;
  return STUN_TRANSPORT_SEND;
}

stun_transport_action_t stun_transport_update(stun_transport_t *transport,
                                              stun_time_ms_t now) {
  assert(transport);

  switch (transport->kind) {
  case STUN_TRANSPORT_RELIABLE:
    return reliable_update(&transport->schedule, now);
  case STUN_TRANSPORT_ONCE:
    return once_update(&transport->schedule);
  }

  return STUN_TRANSPORT_FAIL;
}

stun_optional_time_ms_t
stun_transport_deadline(stun_transport_t const *transport) {
  assert(transport);

  auto const due = (stun_optional_time_ms_t){.has_value = true,
                                             .value = transport->schedule.next};
  switch (transport->kind) {
  case STUN_TRANSPORT_RELIABLE:
    return due;
  case STUN_TRANSPORT_ONCE:
    return transport->schedule.count > 0 ? (stun_optional_time_ms_t){} : due;
  }

  return (stun_optional_time_ms_t){};
}
