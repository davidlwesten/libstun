#pragma once

#include <byo/stun/stun.h>

#include <stdint.h>

#include "agent_server.h"
#include "client.h"
#include "network.h"
#include "observer.h"
#include "server.h"

static constexpr sim_duration_ms_t SIM_SECOND = 1000;

static constexpr size_t SIM_MAX_TRACE = 1024;
static constexpr size_t SIM_MAX_TRACE_TEXT = 80;

typedef struct sim_trace_entry {
  sim_time_ms_t at;
  char text[SIM_MAX_TRACE_TEXT];
} sim_trace_entry_t;

typedef struct sim {
  uint64_t seed;
  uint64_t rng_state;
  sim_time_ms_t started;
  sim_time_ms_t now;

  sim_client_t client;
  sim_observer_t observer;
  sim_server_t server;
  sim_agent_server_t agent_server;
  sim_network_t network;

  uint8_t received_bytes[SIM_MAX_DATAGRAM_SIZE];

  stun_optional_time_ms_t deadline;
  size_t events_this_run;

  size_t trace_count;
  sim_trace_entry_t trace[SIM_MAX_TRACE];
} sim_t;

typedef void (*sim_scenario_t)(sim_t *sim);

void sim_run_scenario(sim_scenario_t scenario, uint64_t seeds);

void sim_start(sim_t *sim);

void sim_start_with_agent_server(sim_t *sim);

void sim_run_for(sim_t *sim, sim_duration_ms_t duration);

void sim_hold(sim_t *sim);

void sim_answer(sim_t *sim);

// Have the agent server answer every request 300 with `alternate`
void sim_redirect(sim_t *sim, stun_socket_address_t alternate);

void sim_set_faults(sim_t *sim, sim_random_faults_config_t config);

void sim_set_network_behavior(sim_t *sim, sim_network_behavior_t behavior);

void sim_give_client_datagram(sim_t *sim,
                              size_t size,
                              uint8_t const data[size]);

sim_server_stats_t sim_server_stats(sim_t const *sim);

sim_network_stats_t sim_network_stats(sim_t const *sim);

void sim_set_server_behavior(sim_t *sim, sim_server_config_t config);

void sim_assert_idle(sim_t const *sim);

stun_transaction_t *sim_binding(sim_t *sim);

stun_transaction_t *sim_indication(sim_t *sim);
