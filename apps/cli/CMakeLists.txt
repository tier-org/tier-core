add_executable(tierctl src/main.cpp)
target_link_libraries(tierctl PRIVATE tier::core tier::app tier::msg tier::options)

include(GNUInstallDirs)
install(TARGETS tierctl RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
