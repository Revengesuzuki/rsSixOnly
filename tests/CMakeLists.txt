add_executable(unit unit.cpp)
target_link_libraries(unit PRIVATE six)
add_test(NAME unit COMMAND unit)

# A small program that uses the network in one chosen way.
add_executable(probe probe.cpp)

# Needs an IPv6 kernel and the right to create network namespaces.
add_executable(e2e e2e.cpp)
target_link_libraries(e2e PRIVATE six)
add_test(NAME e2e COMMAND e2e $<TARGET_FILE:rssixonly> $<TARGET_FILE:probe>)
set_tests_properties(e2e PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 600)
