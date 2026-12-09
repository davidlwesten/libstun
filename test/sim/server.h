#pragma once

#include <byo/stun/stun.h>

#include <stdint.h>

static constexpr size_t SIM_RESPONSE_MAX_SIZE = 100;

typedef enum sim_server_behavior {
  SIM_SERVER_ANSWER,
  SIM_SERVER_ERROR,
  SIM_SERVER_NO_ADDRESS,
  SIM_SERVER_SILENT,
} sim_server_behavior_t;

typedef struct sim_server_config {
  sim_server_behavior_t behavior;
  uint16_t error_code;
} sim_server_config_t;

typedef struct sim_server_stats {
  size_t requests;
  size_t indications;
  /// Every answer sent, retransmissions included
  size_t answers;
} sim_server_stats_t;

typedef struct sim_server {
  stun_socket_address_t source;
  sim_server_config_t config;
  sim_server_stats_t stats;
} sim_server_t;

void sim_server_start(sim_server_t *server, stun_socket_address_t source);

void sim_server_on_datagram(sim_server_t *server,
                            size_t size,
                            uint8_t const data[size],
                            size_t *out_size,
                            uint8_t out[SIM_RESPONSE_MAX_SIZE]);
