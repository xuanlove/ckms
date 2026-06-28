#!/bin/bash
set -e
SRC=/workspace/src
OUT=/workspace/release
rm -rf "$OUT"
mkdir -p "$OUT"

build() {
  local name=$1; shift
  local cc=$1; shift
  local extra_cflags=$1; shift
  local extra_ldflags=$1; shift
  local ext=$1; shift   # "" for ELF, ".exe" for PE
  local bdir=/tmp/build-$name
  rm -rf "$bdir"; mkdir -p "$bdir/build" "$bdir/bin" "$bdir/src"
  cp "$SRC"/*.c "$SRC"/*.h "$bdir/src/"
  cp "$SRC"/GNUmakefile "$bdir/src/"
  echo "=== Building $name ==="
  ( cd "$bdir/src" && make -j4 CC=$cc CFLAGS="$extra_cflags" LDFLAGS="$extra_ldflags" \
      PROGRAM_NAME=../bin/ckmsd$ext CLIENT_NAME=../bin/ckms$ext 2>&1 | tail -4 )
  cp "$bdir/bin/ckmsd$ext" "$OUT/ckmsd-$name$ext"
  cp "$bdir/bin/ckms$ext"   "$OUT/ckms-$name$ext"
  echo "$name OK"
}

build linux_amd64   gcc                       ""      ""     ""
build linux_i386    gcc                       "-m32"  "-m32" ""
build linux_arm64   aarch64-linux-gnu-gcc     ""      ""     ""
build windows_x64   x86_64-w64-mingw32-gcc    ""      ""     ".exe"
build windows_x86   i686-w64-mingw32-gcc      ""      ""     ".exe"

echo "=== Results ==="
ls -la "$OUT"
file "$OUT"/*
