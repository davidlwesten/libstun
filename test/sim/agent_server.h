#pragma once

#include <byo/stun/stun.h>

static constexpr size_t SIM_AGENT_SERVER_SLOTS = 16;
static constexpr size_t SIM_AGENT_SERVER_BUFFER_SIZE = 548;

typedef void (*sim_agent_server_send_fn)(void *ctx,
                                         stun_transaction_t *transaction);

typedef struct sim_agent_server {
  stun_agent_t *agent;
  stun_socket_address_t source;
  bool holding;
  /// whether requests are answered 300 with `alternate`
  bool redirect;
  stun_socket_address_t alternate;
  size_t kept_count;
  stun_message_t kept_messages[SIM_AGENT_SERVER_SLOTS];
  stun_transaction_t transactions[SIM_AGENT_SERVER_SLOTS];
  uint8_t buffers[SIM_AGENT_SERVER_SLOTS][SIM_AGENT_SERVER_BUFFER_SIZE];
  sim_agent_server_send_fn on_send;
  void *on_send_ctx;
} sim_agent_server_t;

bool sim_agent_server_start(sim_agent_server_t *server,
                            stun_socket_address_t source,
                            stun_rng_t rng,
                            sim_agent_server_send_fn on_send,
                            void *on_send_ctx);

void sim_agent_server_end(sim_agent_server_t *server);

void sim_agent_server_receive(sim_agent_server_t *server,
                              size_t size,
                              uint8_t const data[size],
                              stun_time_ms_t now);

void sim_agent_server_answer(sim_agent_server_t *server, stun_time_ms_t now);

void sim_agent_server_hold(sim_agent_server_t *server);

void sim_agent_server_redirect(sim_agent_server_t *server,
                               stun_socket_address_t alternate);
