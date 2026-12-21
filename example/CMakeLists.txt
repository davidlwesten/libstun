foreach(example client nat server)
  add_executable(stun-${example} ${example}.c common.c)

  target_compile_features(stun-${example} PRIVATE c_std_23)
  target_compile_definitions(stun-${example} PRIVATE _POSIX_C_SOURCE=200112L)

  target_link_libraries(stun-${example}
    PRIVATE
      stun
      stun_warnings)
endforeach()
