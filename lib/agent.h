#pragma once

#include "message.h"
#include <byo/stun/stun.h>

// The pieces of the agent that lib/auth builds on, not public

/** @brief Start a message in the transaction's buffer
 *
 * Checks what every send needs, draws the transaction ID from the RNG when
 * `id` is null, and begins the message. Nothing is in flight until
 * stun_agent_send_finish succeeds.
 */
stun_result_t stun_agent_send_start(stun_agent_t *agent,
                                    stun_transaction_t *transaction,
                                    stun_class_t message_class,
                                    stun_method_type_t method,
                                    stun_transaction_id_t const *id,
                                    stun_message_builder_t *builder);

/** @brief Write a started message's attributes, end it, and link its
 * transaction
 *
 * The attributes follow whatever the builder already holds, the message
 * ends signed with `integrity_key`, and its retransmitting starts fresh.
 * A send that fails before here leaves the transaction out of flight.
 */
stun_result_t stun_agent_send_finish(stun_agent_t *agent,
                                     stun_transaction_t *transaction,
                                     stun_message_builder_t *builder,
                                     stun_const_view_t integrity_key,
                                     size_t count,
                                     stun_attribute_t const attributes[]);

/** @brief Put a transaction a response ended back in the agent's schedule
 *
 * The receive unlinks the transaction its response matched, touching only
 * `next`, so this lands it back where it was: its message, transaction ID
 * and schedule are as they were, and retransmission carries on.
 */
void stun_agent_relink(stun_agent_t *agent, stun_transaction_t *transaction);
