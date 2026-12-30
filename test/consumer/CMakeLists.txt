# A parent project that uses libstun the way a real consumer would:
# FetchContent, then link stun::stun. Locally, from libstun's root:
#
#   cmake -S test/consumer -B build/consumer \
#     -DFETCHCONTENT_SOURCE_DIR_STUN=$(pwd)
#   cmake --build build/consumer
#   ./build/consumer/stun-consumer

cmake_minimum_required(VERSION 3.23)

project(stun-consumer LANGUAGES C)

# libstun must never build its tests for a parent, so start with testing on
include(CTest)

include(FetchContent)

# GIT_TAG is only main because every build of this overrides the source with
# FETCHCONTENT_SOURCE_DIR_STUN; a real consumer pins a commit.
FetchContent_Declare(stun
  GIT_REPOSITORY https://github.com/davidlwesten/libstun.git
  GIT_TAG main)

FetchContent_MakeAvailable(stun)

# None of libstun's test or example targets may exist in a parent's build
foreach(target stun_sanitized stun_sanitizers stun_header_c11 unit_tests
               sim_tests stun-client stun-server stun-nat)
  if(TARGET ${target})
    message(FATAL_ERROR "libstun defined ${target} as a subproject")
  endif()
endforeach()

add_executable(stun-consumer main.c)

# The public headers must stay usable from C11
set_target_properties(stun-consumer
  PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
    COMPILE_WARNING_AS_ERROR ON)
target_compile_options(stun-consumer PRIVATE -Wall -Wextra -pedantic-errors)

target_link_libraries(stun-consumer PRIVATE stun::stun)
