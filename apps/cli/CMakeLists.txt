add_executable(tierctl src/main.cpp)
target_link_libraries(tierctl PRIVATE tier::net tier::core tier::app tier::msg tier::ledger tier::options)

include(GNUInstallDirs)
install(TARGETS tierctl RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
