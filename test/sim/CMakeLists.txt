stun_add_test_executable(sim_tests
  agent_server.c
  client.c
  client_scenarios.c
  main.c
  network.c
  observer.c
  server.c
  server_scenarios.c
  sim.c
)

target_link_libraries(sim_tests PRIVATE stun_warnings stun_wire)

set_source_files_properties(server.c PROPERTIES
  INCLUDE_DIRECTORIES ${PROJECT_SOURCE_DIR}/lib)
