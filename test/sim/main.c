#include "runner.h"

void client_scenario_tests();
void server_scenario_tests();

void setUp(void) {}
void tearDown(void) {}

int main(int argc, char *argv[]) {
  if (!test_runner_init(argc, argv)) {
    return 2;
  }

  UNITY_BEGIN();
  client_scenario_tests();
  server_scenario_tests();
  int const result = UNITY_END();
  return test_runner_selected_test_found() ? result : 2;
}
