if(NOT DEFINED EXECUTABLE OR NOT DEFINED EXPECTED_OUTPUT)
  message(FATAL_ERROR "EXECUTABLE and EXPECTED_OUTPUT are required")
endif()

execute_process(
  COMMAND "${EXECUTABLE}" --version
  RESULT_VARIABLE _result
  OUTPUT_VARIABLE _actual
  ERROR_VARIABLE _error
  OUTPUT_STRIP_TRAILING_WHITESPACE)

if(NOT _result EQUAL 0)
  message(FATAL_ERROR "${EXECUTABLE} --version failed: ${_error}")
endif()
if(NOT _actual STREQUAL EXPECTED_OUTPUT)
  message(FATAL_ERROR
    "${EXECUTABLE} --version returned '${_actual}', expected '${EXPECTED_OUTPUT}'")
endif()
