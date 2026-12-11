# LMDB is vendored as a pinned git submodule (vendor/lmdb, tag LMDB_0.9.33). The
# node's owned-object store (libs/ledger) persists coin locks to it: mmap,
# lock-free MVCC reads, single writer, crash-proof copy-on-write B+tree, durable
# fsync on commit. LMDB ships a Makefile, not CMake, so we compile the core
# library (mdb.c + midl.c) into a static lib here. Its C headers are exposed as
# SYSTEM includes so our strict -Werror never fires on them.
set(_lmdb_src "${CMAKE_CURRENT_SOURCE_DIR}/vendor/lmdb/libraries/liblmdb")
if(NOT EXISTS "${_lmdb_src}/mdb.c")
  message(FATAL_ERROR
    "vendor/lmdb is empty; run `git submodule update --init vendor/lmdb`.")
endif()

add_library(tier_lmdb STATIC
  "${_lmdb_src}/mdb.c"
  "${_lmdb_src}/midl.c")
add_library(tier::lmdb ALIAS tier_lmdb)

target_include_directories(tier_lmdb SYSTEM PUBLIC "${_lmdb_src}")
# Vendored C: silence its warnings, keep it position-independent, link pthreads
# (LMDB uses process-shared robust mutexes).
target_compile_options(tier_lmdb PRIVATE -w)
set_target_properties(tier_lmdb PROPERTIES POSITION_INDEPENDENT_CODE ON)
find_package(Threads REQUIRED)
target_link_libraries(tier_lmdb PUBLIC Threads::Threads)
