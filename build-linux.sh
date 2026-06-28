#!/bin/bash
set -e
SRC=/mnt/d/opencode/vlmcsd-master/src
DIST=/mnt/d/opencode/vlmcsd-master/dist
cd $SRC

echo "=== CKMS Cross-Compile for Linux ==="

cleanall() {
    rm -rf ../build 2>/dev/null || true
    rm -rf ../bin 2>/dev/null || true
    rm -rf ../lib 2>/dev/null || true
    mkdir -p ../build ../bin ../lib
}

do_build() {
    local arch=$1
    local cc=$2
    local cflags=$3
    local ldflags=$4
    
    echo "--- Linux $arch ---"
    cleanall
    CFLAGS="$cflags" LDFLAGS="$ldflags" make -j4 CC="$cc" 2>&1 | grep -E "^(LD|error)" | head -5
    if [ -f ../bin/vlmcsd ]; then
        cp ../bin/vlmcsd $DIST/linux/$arch/ckmsd
        cp ../bin/vlmcs $DIST/linux/$arch/ckms 2>/dev/null || true
        echo "$arch: OK ($(file ../bin/vlmcsd | cut -d, -f1))"
    else
        echo "$arch: FAILED - no binary"
    fi
}

do_build "amd64" "gcc" "" ""
do_build "386" "gcc" "-m32" "-m32"
do_build "arm64" "aarch64-linux-gnu-gcc" "" ""

echo "=== All Done ==="
file $DIST/linux/*/ckmsd 2>/dev/null || echo "(checking dist...)"
ls -la $DIST/linux/*/ckmsd $DIST/linux/*/ckms 2>/dev/null
