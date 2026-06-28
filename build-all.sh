#!/bin/bash
set -e
SRC=/mnt/d/opencode/vlmcsd-master/src
DIST=/mnt/d/opencode/vlmcsd-master/dist
BLD=/mnt/d/opencode/vlmcsd-master/build-wsl

echo "=== CKMS Cross-Compile All Linux Targets ==="

# x86_64
echo "--- Linux x86_64 ---"
rm -rf ${BLD}/x64
mkdir -p ${BLD}/x64/build ${BLD}/x64/bin
cp ${SRC}/*.c ${SRC}/*.h ${BLD}/x64/
cp ${SRC}/GNUmakefile ${BLD}/x64/
cp ${SRC}/config.h ${BLD}/x64/
cd ${BLD}/x64
make -j4 CC=gcc 2>&1 | tail -3
cp bin/vlmcsd ${DIST}/linux/amd64/ckmsd
cp bin/vlmcs ${DIST}/linux/amd64/ckms
echo "x86_64 OK"

# i386
echo "--- Linux i386 ---"
rm -rf ${BLD}/x86
mkdir -p ${BLD}/x86/build ${BLD}/x86/bin
cp ${SRC}/*.c ${SRC}/*.h ${BLD}/x86/
cp ${SRC}/GNUmakefile ${BLD}/x86/
cp ${SRC}/config.h ${BLD}/x86/
cd ${BLD}/x86
CFLAGS="-m32" LDFLAGS="-m32" make -j4 CC=gcc 2>&1 | tail -3
cp bin/vlmcsd ${DIST}/linux/386/ckmsd
cp bin/vlmcs ${DIST}/linux/386/ckms
echo "i386 OK"

# ARM64
echo "--- Linux ARM64 ---"
rm -rf ${BLD}/arm64
mkdir -p ${BLD}/arm64/build ${BLD}/arm64/bin
cp ${SRC}/*.c ${SRC}/*.h ${BLD}/arm64/
cp ${SRC}/GNUmakefile ${BLD}/arm64/
cp ${SRC}/config.h ${BLD}/arm64/
cd ${BLD}/arm64
make -j4 CC=aarch64-linux-gnu-gcc 2>&1 | tail -3
cp bin/vlmcsd ${DIST}/linux/arm64/ckmsd
cp bin/vlmcs ${DIST}/linux/arm64/ckms
echo "ARM64 OK"

echo "=== Build Complete ==="
echo "Results:"
ls -la ${DIST}/linux/*/ckmsd ${DIST}/linux/*/ckms
file ${DIST}/linux/*/ckmsd
