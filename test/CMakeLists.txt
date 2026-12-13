# The library itself only needs 3.23. The tests need 3.28 to keep Unity's own
# install rules out of cmake --install (EXCLUDE_FROM_ALL).
cmake_minimum_required(VERSION 3.28)

include(FetchContent)

FetchContent_Declare(
  unity
  GIT_REPOSITORY https://github.com/ThrowTheSwitch/Unity.git
  GIT_TAG v2.7.0
  EXCLUDE_FROM_ALL
)
FetchContent_MakeAvailable(unity)

# A test executable built from sources in the calling directory, plus the runner
# they all share. It tests the sanitized copy of the library.
function(stun_add_test_executable target)
  add_executable(${target} ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/runner.c ${ARGN})
  target_compile_features(${target} PRIVATE c_std_23)

  target_link_libraries(${target}
    PRIVATE
      stun_sanitized
      unity::framework)

  target_include_directories(${target}
    PRIVATE
      ${CMAKE_CURRENT_FUNCTION_LIST_DIR})

  # one ctest test per RUN_TEST(...) in the test sources, so tests only need to
  # be registered in their file's *_tests() function
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${ARGN})

  foreach(source IN LISTS ARGN)
    file(STRINGS ${source} lines REGEX "RUN_TEST\\([a-z0-9_]+\\);")
    foreach(line IN LISTS lines)
      string(REGEX REPLACE ".*RUN_TEST\\(([a-z0-9_]+)\\);.*" "\\1" test_case "${line}")
      add_test(NAME ${test_case} COMMAND ${target} ${test_case})
    endforeach()
  endforeach()
endfunction()

add_subdirectory(unit)
add_subdirectory(sim)

# The end-to-end test needs the example programs, which aren't built when
# libstun is pulled in by another project.
if(TARGET stun-server AND TARGET stun-client AND TARGET stun-nat)
  add_test(NAME examples
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/e2e/examples.sh
      $<TARGET_FILE:stun-server>
      $<TARGET_FILE:stun-client>
      $<TARGET_FILE:stun-nat>)
  # a client that gets no answer gives up after 39.5 s
  set_tests_properties(examples PROPERTIES
    TIMEOUT 60
    SKIP_RETURN_CODE 77)
endif()

# Applications only need C11 to include the public header. Only compiled, so
# the build fails if it stops being C11.
add_library(stun_header_c11 OBJECT header.c)
target_link_libraries(stun_header_c11 PRIVATE stun)
set_target_properties(stun_header_c11
  PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF)
target_compile_options(stun_header_c11 PRIVATE -pedantic-errors)

# Checks that every packet the generated code decodes encodes back to the same
# bytes, and that every message it builds decodes again. Run it with
# ./build/test/stun_fuzz -max_total_time=60
if(STUN_BUILD_FUZZER)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "STUN_BUILD_FUZZER needs clang for libFuzzer")
  endif()

  add_executable(stun_fuzz stun_wire_fuzz.c
    ${PROJECT_SOURCE_DIR}/lib/stun_wire_gen.c)
  target_compile_features(stun_fuzz PRIVATE c_std_23)
  target_include_directories(stun_fuzz PRIVATE ${PROJECT_SOURCE_DIR}/lib)
  target_compile_options(stun_fuzz
    PRIVATE
      -g
      -fsanitize=fuzzer,address,undefined)
  target_link_options(stun_fuzz
    PRIVATE -fsanitize=fuzzer,address,undefined)
  # stun_wire_fuzz.c is regenerated along with the library's sources
  add_dependencies(stun_fuzz stun)
endif()
