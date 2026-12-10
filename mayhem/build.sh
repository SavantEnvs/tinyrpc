#!/usr/bin/env bash
#
# mayhem/build.sh — build tinyrpc's fuzz harnesses and the codec known-answer test.
#
# Upstream's CMakeLists.txt and makefile do not work as shipped (CMake hardcodes
# /home/cmcc/tinyxml/libtinyxml.a and lists a tinyrpc/net/redis directory and testcases that were
# never committed), so this compiles the library sources directly, the way both build files do:
# every tinyrpc/**/*.cc plus coroutine/coctx_swap.S into one static library. Two include shims in
# mayhem/stub/ stand in for what the tree lacks: tinyrpc/net/redis/redis_data.h (included by
# tcp_connection.cc, never committed) and <tinyxml/tinyxml.h> (Debian installs <tinyxml.h>).
#
# Outputs:
#   /mayhem/fuzz_{http_codec,tinypb_codec,ftp_session}             libFuzzer targets
#   /mayhem/fuzz_{http_codec,tinypb_codec,ftp_session}-standalone  run-once reproducers
#   build/test/codec_test                                          the oracle mayhem/test.sh runs
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

INCLUDES="-I$SRC -I$SRC/mayhem/stub"
LIBS="-lprotobuf -ltinyxml -lpthread -ldl"
mapfile -t SOURCES < <(find tinyrpc -name '*.cc' | LC_ALL=C sort)

# build_lib <out dir> <c++ flags...>: compile the library into <out dir>/libtinyrpc.a
build_lib() {
  local out="$1"; shift
  local flags="$*"
  rm -rf "$out"
  mkdir -p "$out/obj"
  printf '%s\n' "${SOURCES[@]}" | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
    'o="$0/obj/$(echo "$1" | tr / _).o"; $CXX -std=c++17 $2 $3 -c "$1" -o "$o"' \
    "$out" {} "$flags" "$INCLUDES"
  $CC $flags -c tinyrpc/coroutine/coctx_swap.S -o "$out/obj/coctx_swap.o"
  ar rcs "$out/libtinyrpc.a" "$out"/obj/*.o
}

# 1) The library, sanitized and coverage-instrumented, with DWARF 3 (the code under fuzz).
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link -O1 $DEBUG_FLAGS"
build_lib build/fuzz "$FUZZ_FLAGS"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build/fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/fuzz/standalone_main.o

# 2) Each harness twice: libFuzzer binary and standalone reproducer.
for h in fuzz_http_codec fuzz_tinypb_codec fuzz_ftp_session; do
  $CXX -std=c++17 $SANITIZER_FLAGS -O1 $DEBUG_FLAGS $INCLUDES -c "mayhem/harnesses/$h.cc" -o "build/fuzz/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "build/fuzz/$h.o" build/fuzz/lsan_off.o \
    build/fuzz/libtinyrpc.a $LIBS -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS build/fuzz/standalone_main.o "build/fuzz/$h.o" build/fuzz/lsan_off.o \
    build/fuzz/libtinyrpc.a $LIBS -o "$SRC/$h-standalone"
done

# 3) The known-answer test, with normal flags (no sanitizers), independent of the fuzz build.
build_lib build/test "-O1 -g $COVERAGE_FLAGS"
$CXX -std=c++17 -O1 -g $COVERAGE_FLAGS $INCLUDES mayhem/tests/codec_test.cc build/test/libtinyrpc.a $LIBS \
  -o build/test/codec_test

echo "build.sh: done"
