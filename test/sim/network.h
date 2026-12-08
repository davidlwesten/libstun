#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint64_t sim_time_ms_t;
typedef uint64_t sim_duration_ms_t;

static constexpr size_t SIM_MAX_IN_FLIGHT = 64;
static constexpr size_t SIM_MAX_DATAGRAM_SIZE = 1500;

typedef enum sim_endpoint {
  SIM_ENDPOINT_CLIENT,
  SIM_ENDPOINT_SERVER,
} sim_endpoint_t;

typedef struct sim_datagram {
  sim_time_ms_t deliver_at;
  sim_endpoint_t to;
  size_t size;
  uint8_t data[SIM_MAX_DATAGRAM_SIZE];
} sim_datagram_t;

typedef struct sim_fate {
  bool lost;
  sim_duration_ms_t delay;
  bool duplicated;
  sim_duration_ms_t duplicate_delay;
} sim_fate_t;

typedef struct sim_network_stats {
  size_t lost;
} sim_network_stats_t;

typedef struct sim_network_behavior {
  sim_fate_t (*on_send)(void *ctx, sim_endpoint_t to);
  void *ctx;
} sim_network_behavior_t;

sim_fate_t sim_lose_everything(void *ctx, sim_endpoint_t to);

/** @brief Sets the network to drop everything sent */
#define SIM_NETWORK_DOWN                                                       \
  (sim_network_behavior_t) { .on_send = sim_lose_everything }

/** @brief Removes any explicit behavior, falling back to random faults */
#define SIM_NETWORK_UP (sim_network_behavior_t){0}

typedef struct sim_random_faults_config {
  uint8_t loss_percent;
  uint8_t duplicate_percent;
  sim_duration_ms_t jitter;
  uint64_t rng;
} sim_random_faults_config_t;

sim_fate_t sim_random_faults(void *ctx, sim_endpoint_t to);

typedef struct sim_network {
  sim_duration_ms_t latency;
  sim_random_faults_config_t faults;
  sim_network_behavior_t behavior;
  sim_network_stats_t stats;
  size_t in_flight;
  sim_datagram_t datagrams[SIM_MAX_IN_FLIGHT];
} sim_network_t;

uint64_t sim_random(uint64_t *state);

void sim_network_start(sim_network_t *network, sim_duration_ms_t latency);

/** @brief Replaces the current behavior with random fault injection. */
void sim_network_set_faults(sim_network_t *network,
                            sim_random_faults_config_t config);

void sim_network_set_behavior(sim_network_t *network,
                              sim_network_behavior_t behavior);

bool sim_network_send(sim_network_t *network,
                      sim_time_ms_t now,
                      sim_endpoint_t to,
                      size_t size,
                      uint8_t const data[size]);

bool sim_network_receive(sim_network_t *network,
                         sim_time_ms_t now,
                         sim_datagram_t *out);

bool sim_network_next_arrival(sim_network_t const *network, sim_time_ms_t *out);

size_t sim_network_in_flight(sim_network_t const *network);
