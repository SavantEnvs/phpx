#!/usr/bin/env bash
# mayhem/build.sh — build phpx's fuzz harnesses (sanitized) and upstream's gtest suite (normal flags).
#
# phpx is a C++ wrapper library over the Zend Engine. PHP 8.4 (static embed SAPI, uninstrumented) is a
# dependency prebuilt by the Dockerfile at $PHP_PREFIX (/opt/toolchains/deps/php-8.4.15).
#  1. fuzz build: every phpx source (src/core, src/std, src/typephp, minus *_nano.cc — the same set as
#     upstream's CMake) + bundled mpdecimal + wren-gc, compiled with $SANITIZER_FLAGS $DEBUG_FLAGS into
#     build/fuzz/ (gitignored via upstream's /build/), then each mayhem/harnesses/fuzz_*.cc is linked twice
#     (libFuzzer -> /mayhem/<name>, standalone driver -> /mayhem/<name>-standalone).
#  2. test build: upstream's own CMake build (libphpx.so + bin/phpx-tests, GoogleTest) with normal flags
#     in build/tests/; outputs land in bin/ and lib/ (gitignored upstream).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${PHP_PREFIX:=/opt/toolchains/deps/php-8.4.15}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS
cd "$SRC"

PHP_CONFIG="$PHP_PREFIX/bin/php-config"
PHP_INCLUDES="$("$PHP_CONFIG" --includes)"
PHP_LIBS="$("$PHP_CONFIG" --libs)"
B="$SRC/build/fuzz"
rm -rf "$B/obj" && mkdir -p "$B/obj"

# ---- 1) sanitized objects (always recompiled: headers and flags change under a patch; ccache makes it cheap) ----
# -fsanitize=fuzzer-no-link: SanCov edges in phpx itself and in the harnesses (libFuzzer feedback).
FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fPIC -fsanitize=fuzzer-no-link"
INC="-I$SRC/include -I$SRC/src/misc -I$SRC/thirdparty/wren-gc/include -I$SRC/thirdparty/mpdecimal/libmpdec -I$SRC/thirdparty/mpdecimal/libmpdec++"
MPDEC_DEFS="-DCONFIG_64 -DANSI -DHAVE_UINT128_T"
jobs=()
compile() { # compile <lang> <src> <obj> <extra flags...>
  local lang="$1" src="$2" obj="$3"; shift 3
  if [ "$lang" = c ]; then $CC $FLAGS "$@" -c "$src" -o "$obj"
  else $CXX -std=c++17 $FLAGS "$@" -c "$src" -o "$obj"; fi
}
export -f compile; export FLAGS INC MPDEC_DEFS PHP_INCLUDES
{
  for f in src/core/*.cc src/std/*.cc src/typephp/*.cc; do
    case "$f" in *_nano.cc) continue;; esac
    echo "cxx $f $B/obj/$(echo "${f%.cc}" | tr / _).o $INC $PHP_INCLUDES"
  done
  for f in thirdparty/mpdecimal/libmpdec/*.c; do
    case "$f" in *bench*) continue;; esac
    echo "c $f $B/obj/$(echo "${f%.c}" | tr / _).o $MPDEC_DEFS -I$SRC/thirdparty/mpdecimal/libmpdec"
  done
  echo "cxx thirdparty/mpdecimal/libmpdec++/decimal.cc $B/obj/mpdecxx_decimal.o $MPDEC_DEFS -I$SRC/thirdparty/mpdecimal/libmpdec -I$SRC/thirdparty/mpdecimal/libmpdec++"
  echo "c thirdparty/wren-gc/src/wren_gc.c $B/obj/wren_gc.o -std=c11 -I$SRC/thirdparty/wren-gc/include"
} | xargs -P "$MAYHEM_JOBS" -L1 bash -c 'compile "$@"' _
rm -f "$B/libphpx_fuzz.a"
ar rcs "$B/libphpx_fuzz.a" "$B"/obj/*.o

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

LINK="$B/libphpx_fuzz.a $PHP_PREFIX/lib/libphp.a $PHP_LIBS -lgmpxx -lgmp -lmpfr -lresolv -ldl -lutil -lm -lpthread"
for h in mayhem/harnesses/fuzz_*.cc; do
  n="$(basename "${h%.cc}")"
  if [ "$n" = fuzz_wren_gc ]; then
    $CXX $FLAGS -I"$SRC/thirdparty/wren-gc/include" -c "$h" -o "$B/$n.o"
    $CXX $FLAGS $LIB_FUZZING_ENGINE "$B/$n.o" "$B/obj/wren_gc.o" "$B/lsan_off.o" -o "/mayhem/$n"
    $CXX $FLAGS "$B/$n.o" "$B/standalone_main.o" "$B/obj/wren_gc.o" "$B/lsan_off.o" -o "/mayhem/$n-standalone"
    continue
  fi
  $CXX -std=c++17 $FLAGS $INC $PHP_INCLUDES -I"$SRC/mayhem/harnesses" -c "$h" -o "$B/$n.o"
  $CXX $FLAGS $LIB_FUZZING_ENGINE "$B/$n.o" "$B/lsan_off.o" $LINK -o "/mayhem/$n"
  $CXX $FLAGS "$B/$n.o" "$B/standalone_main.o" "$B/lsan_off.o" $LINK -o "/mayhem/$n-standalone"
done

# ---- 2) upstream's own test suite (normal flags; not sanitized) ----
env -u CFLAGS -u CXXFLAGS -u LDFLAGS cmake -S "$SRC" -B "$SRC/build/tests" -DCMAKE_BUILD_TYPE=Release \
    -DPHP_CONFIG="$PHP_CONFIG" -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$SRC/build/tests" -j"$MAYHEM_JOBS" --target phpx-tests
