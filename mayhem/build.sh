#!/usr/bin/env bash
# mayhem/build.sh — build notcurses (sanitized) + the fuzz harnesses, and the
# upstream doctest suite (notcurses-tester) with normal flags for mayhem/test.sh.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export CC CXX
cd "$SRC"

# Options shared by both builds: no multimedia (ffmpeg/OIIO), no pandoc man
# pages, zlib instead of libdeflate, no FFI library.
COMMON=(-DUSE_MULTIMEDIA=none -DUSE_PANDOC=OFF -DUSE_DEFLATE=OFF -DBUILD_FFI_LIBRARY=OFF
        -DUSE_GPM=OFF -DUSE_STATIC=ON)

# 1) The project, instrumented. -DUSE_ASAN is upstream's own switch
#    (src/lib/unixsig.c) to leave the alternate signal stack to ASan; without it
#    every context teardown aborts in ASan's thread cleanup. Build dirs (build-*) are covered by upstream's
#    .gitignore ("build*").
FUZZ=build-fuzz
# UBSan's -fsanitize=function is relaxed (only it; ASan and the rest of UBSan
# stay halting): notcurses stores every widget's destructor as a generic
# void (*)(void*) (ncplane_set_widget) and calls it through that type, which
# trips on every widget teardown.
RELAX="-fno-sanitize=function"
mkdir -p "$FUZZ/mayhem"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$FUZZ/mayhem/lsan_off.o"
cmake -S . -B "$FUZZ" "${COMMON[@]}" -DUSE_QRCODEGEN=OFF -DUSE_CXX=OFF -DUSE_DOCTEST=OFF -DUSE_POC=OFF \
  -DBUILD_TESTING=OFF -DCMAKE_BUILD_TYPE=None \
  -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $RELAX -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1 -DUSE_ASAN" \
  -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS $RELAX -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1 -DUSE_ASAN" \
  -DCMAKE_EXE_LINKER_FLAGS="$SRC/$FUZZ/mayhem/lsan_off.o"
cmake --build "$FUZZ" -j"$MAYHEM_JOBS" --target notcurses-core-static

# 2) Harnesses: each linked twice, against libFuzzer and the standalone driver.
LIBS=("$FUZZ/libnotcurses-core.a" -lunistring -ltinfo -lz -lm -lpthread -lutil)
HFLAGS=(-D_GNU_SOURCE -Iinclude -I"$FUZZ/include" -Isrc -Imayhem/harnesses)
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FUZZ/mayhem/standalone_main.o"
build_harness(){ # name, extra sources...
  local name=$1; shift
  $CC $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${HFLAGS[@]}" "$@" \
    "$FUZZ/mayhem/lsan_off.o" "${LIBS[@]}" -lstdc++ -o "$SRC/$name"
  $CC $SANITIZER_FLAGS $RELAX $DEBUG_FLAGS "${HFLAGS[@]}" "$FUZZ/mayhem/standalone_main.o" "$@" \
    "$FUZZ/mayhem/lsan_off.o" "${LIBS[@]}" -lstdc++ -o "$SRC/$name-standalone"
}
for h in input text sixel blit plane reader pty_input pty_sixel pty_kitty widgets plot direct; do
  build_harness "fuzz_$h" "mayhem/harnesses/fuzz_$h.c"
done
# tfman: its own main() renamed so the harness can call it per input.
build_harness fuzz_tfman mayhem/harnesses/fuzz_tfman.c \
  -Dmain=tfman_main -fsanitize=fuzzer-no-link src/man/main.c src/man/parse.c src/man/structure.c

# 3) Upstream test suite, normal flags: everything upstream CI's `ctest` runs
#    (.github/workflows/ubuntu_test.yml configures with -DUSE_QRCODEGEN=on and
#    the default USE_POC=ON): the doctest notcurses-tester plus the PoC tests
#    (notcurses-info, ncpp_build*, input-devnull/-text/-utf8-split, sgr-*, rgb*,
#    qrcode). CMakeLists.txt only registers the PoC tests when TERM is set at
#    configure time, so pass one.
env -u CFLAGS -u CXXFLAGS -u LDFLAGS TERM="${TERM:-xterm-256color}" \
cmake -S . -B build-tests "${COMMON[@]}" -DUSE_QRCODEGEN=ON -DUSE_CXX=ON -DUSE_DOCTEST=ON -DUSE_POC=ON \
  -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build build-tests -j"$MAYHEM_JOBS"
