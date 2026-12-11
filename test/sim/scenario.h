#pragma once

#include <stdint.h>

#include "sim.h"

static constexpr uint64_t SIM_SEEDS = 16;

static constexpr sim_duration_ms_t SIM_ROUND_TRIP = 100;

#define SIM_SCENARIO(name)                                                     \
  static void name##_scenario(sim_t *sim);                                     \
  static void name() { sim_run_scenario(name##_scenario, SIM_SEEDS); }         \
  static void name##_scenario(sim_t *sim)
