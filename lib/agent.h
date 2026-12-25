#pragma once

#include "message.h"
#include <byo/stun/stun.h>

// The pieces of the agent that lib/auth builds on, not public

/** @brief The agent's RNG, as its config was given
 *
 * For code building on the agent that needs random bytes of its own, the
 * way a nonce's salt does.
 */
stun_rng_t stun_agent_rng(stun_agent_t const *agent);
