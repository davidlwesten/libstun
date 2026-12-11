add_executable(stunc main.c)

target_compile_features(stunc PRIVATE c_std_23)
target_compile_definitions(stunc PRIVATE _POSIX_C_SOURCE=200112L)

target_link_libraries(stunc
  PRIVATE
    stun
    stun_warnings)

add_executable(stun-nat nat.c)

target_compile_features(stun-nat PRIVATE c_std_23)
target_compile_definitions(stun-nat PRIVATE _POSIX_C_SOURCE=200112L)

target_link_libraries(stun-nat
  PRIVATE
    stun
    stun_warnings)

add_executable(stun-server server.c)

target_compile_features(stun-server PRIVATE c_std_23)
target_compile_definitions(stun-server PRIVATE _POSIX_C_SOURCE=200112L)

target_link_libraries(stun-server
  PRIVATE
    stun
    stun_warnings)
