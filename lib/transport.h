#pragma once

#include <byo/stun/stun.h>

typedef enum stun_transport_action {
  /// Nothing to send yet
  STUN_TRANSPORT_WAIT,
  /// Send it now; stun_transport_deadline says whether there's more to come
  STUN_TRANSPORT_SEND,
  /// A reliable message ran out of time
  STUN_TRANSPORT_FAIL,
} stun_transport_action_t;

/**
 * @brief A message's transport, its first transmission due at once
 *
 * A reliable transport retransmits as `config` has it; STUN_TRANSPORT_ONCE
 * ignores it.
 */
stun_transport_t stun_transport_start(stun_transport_kind_t kind,
                                      stun_retransmit_config_t config);

/** @brief What the transport says to do at `now` */
stun_transport_action_t stun_transport_update(stun_transport_t *transport,
                                              stun_time_ms_t now);

/** @brief When the transport next has something to do, empty once it has
 *         nothing left */
stun_optional_time_ms_t
stun_transport_deadline(stun_transport_t const *transport);
