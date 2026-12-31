cmake_minimum_required(VERSION 3.20)
project(rsSixOnly VERSION 3.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "rsSixOnly runs on Linux only")
endif()

option(RSSIXONLY_STATIC "Link the program statically" OFF)
option(RSSIXONLY_WERROR "Treat warnings as errors" OFF)

add_library(six STATIC src/addr.cpp src/asker.cpp src/dns.cpp src/judge.cpp src/loss.cpp src/netlink.cpp src/observer.cpp src/ports.cpp
                       src/relay.cpp src/report.cpp src/run.cpp src/same.cpp src/sandbox.cpp)
target_include_directories(six PUBLIC src)
target_compile_options(six PUBLIC -Wall -Wextra $<$<BOOL:${RSSIXONLY_WERROR}>:-Werror>)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 13)
  target_compile_options(six PUBLIC -Wno-restrict)  # GCC 12 warns about correct code
endif()

add_executable(rssixonly src/main.cpp)
target_link_libraries(rssixonly PRIVATE six)
target_compile_definitions(rssixonly PRIVATE RSSIXONLY_VERSION="${PROJECT_VERSION}")
if(RSSIXONLY_STATIC)
  target_link_options(rssixonly PRIVATE -static)
endif()
install(TARGETS rssixonly RUNTIME DESTINATION bin)

include(CTest)
if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
