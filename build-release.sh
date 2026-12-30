#!/bin/bash
# CKMS 全平台发布构建脚本
#
# 默认所有平台都内置 TLS（静态链接 OpenSSL，零外部运行库依赖）。
# 首次运行会自动下载并交叉编译 OpenSSL 3.0.16 静态库到 $OSSL_DIR。
# 同时下载离线 GeoIP 数据库 Merged-IP.mmdb（NetworkCats/Merged-IP-Data）
# 并打入各平台发布包（ckms-<平台>.zip）。
#
# 用法: ./build-release.sh
# 环境变量:
#   OSSL_DIR   OpenSSL 静态库前缀根目录（默认 /tmp/ossl）
#   OSSL_VER   OpenSSL 版本（默认 3.0.16）
#   GEOIP_DIR  离线 GeoIP 数据库缓存目录（默认 /tmp/ckms-geoip）
#   GEOIP_URL  Merged-IP.mmdb 下载地址
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="$ROOT/src"
OUT="$ROOT/release"
OSSL_DIR="${OSSL_DIR:-/tmp/ossl}"
OSSL_VER="${OSSL_VER:-3.0.16}"
OSSL_TARBALL="$OSSL_DIR/openssl-$OSSL_VER.tar.gz"
OSSL_SRC="$OSSL_DIR/src"
GEOIP_DIR="${GEOIP_DIR:-/tmp/ckms-geoip}"
GEOIP_URL="${GEOIP_URL:-https://github.com/NetworkCats/Merged-IP-Data/releases/latest/download/Merged-IP.mmdb}"
JOBS=$(nproc 2>/dev/null || echo 2)

# 发布版本号：优先环境变量 VERSION；其次在干净的源码树上取 git tag/描述；
# 都不满足时使用 src/config.h 中的 VERSION 默认值。
VER="${VERSION:-}"
if [ -z "$VER" ] && git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  if [ -z "$(git -C "$ROOT" status --porcelain -- src 2>/dev/null)" ]; then
    VER="$(git -C "$ROOT" describe --tags --always 2>/dev/null || true)"
  fi
fi
VER_ARGS=""
if [ -n "$VER" ]; then
  VER_ARGS="CKMS_VERSION=$VER VLMCSD_VERSION=$VER"
fi

rm -rf "$OUT"
mkdir -p "$OUT" "$OSSL_DIR"

# ---------------------------------------------------------------- OpenSSL
prepare_ossl() {
  if [ ! -x "$OSSL_SRC/Configure" ]; then
    echo "=== Downloading OpenSSL $OSSL_VER ==="
    curl -sL -o "$OSSL_TARBALL" \
      "https://github.com/openssl/openssl/releases/download/openssl-$OSSL_VER/openssl-$OSSL_VER.tar.gz" \
      || curl -sL -o "$OSSL_TARBALL" "https://www.openssl.org/source/openssl-$OSSL_VER.tar.gz"
    mkdir -p "$OSSL_DIR/src"
    tar xzf "$OSSL_TARBALL" -C "$OSSL_DIR/src" --strip-components=1
  fi

  local name=$1 target=$2 prefix=$3
  [ -f "$OSSL_DIR/$name/include/openssl/ssl.h" ] && return 0
  echo "=== Building static OpenSSL for $name ($target) ==="
  local bdir="$OSSL_DIR/b-$name"
  rm -rf "$bdir"
  cp -a "$OSSL_SRC" "$bdir"
  (
    cd "$bdir"
    if [ -n "$prefix" ]; then
      ./Configure "$target" no-shared no-tests --cross-compile-prefix="$prefix" --prefix="$OSSL_DIR/$name" > "$OSSL_DIR/cfg-$name.log" 2>&1
    else
      ./Configure "$target" no-shared no-tests --prefix="$OSSL_DIR/$name" > "$OSSL_DIR/cfg-$name.log" 2>&1
    fi
    make -j"$JOBS" build_libs > "$OSSL_DIR/build-$name.log" 2>&1
    make install_dev > "$OSSL_DIR/inst-$name.log" 2>&1
  )
  # OpenSSL 把 64 位库装到 lib64；统一拷一份到 lib 方便链接
  if [ -d "$OSSL_DIR/$name/lib64" ] && [ ! -d "$OSSL_DIR/$name/lib" ]; then
    cp -a "$OSSL_DIR/$name/lib64" "$OSSL_DIR/$name/lib"
  fi
  echo "$name OpenSSL OK"
}

# ---------------------------------------------------------------- ckmsd/ckms
build() {
  local name=$1; shift
  local cc=$1; shift
  local ossl=$1; shift       # OpenSSL 前缀目录（含 include/ 与 lib/）
  local extra_cflags=$1; shift
  local extra_ldflags=$1; shift
  local ext=$1; shift        # "" for ELF, ".exe" for PE
  local bdir="/tmp/build-$name"
  rm -rf "$bdir"; mkdir -p "$bdir/build" "$bdir/bin" "$bdir/src"
  cp "$SRC"/*.c "$SRC"/*.h "$bdir/src/"
  cp "$SRC"/GNUmakefile "$bdir/src/"
  echo "=== Building $name ==="
  # Keep debug symbols in Linux binaries so crash RIPs can be resolved with
  # addr2line; Windows binaries stay stripped (PE).
  STRIP_ARG="STRIP=0"
  [ -n "$ext" ] && STRIP_ARG=""
  ( cd "$bdir/src" && make -j"$JOBS" CC=$cc HAVE_SSL=1 $VER_ARGS $STRIP_ARG \
      CFLAGS="-I$ossl/include $extra_cflags" \
      LDFLAGS="-L$ossl/lib -L$ossl/lib64 $extra_ldflags" \
      PROGRAM_NAME=../bin/ckmsd$ext CLIENT_NAME=../bin/ckms$ext 2>&1 | tail -4 )
  cp "$bdir/bin/ckmsd$ext" "$OUT/ckmsd-$name$ext"
  cp "$bdir/bin/ckms$ext"   "$OUT/ckms-$name$ext"
  echo "$name OK"
}

prepare_ossl amd64   linux-x86_64  ""
prepare_ossl i386    linux-x86     "i686-linux-gnu-"
prepare_ossl arm64   linux-aarch64 "aarch64-linux-gnu-"
prepare_ossl mingw64 mingw64       "x86_64-w64-mingw32-"
prepare_ossl mingw32 mingw         "i686-w64-mingw32-"

# Linux: fully static binary (glibc + OpenSSL statically linked) so the
# release works on old distros (e.g. CentOS 7 / glibc 2.17) without any
# GLIBC_2.xx symbol version requirements.
LDLIBS_LINUX="-static -no-pie -ldl -lpthread"
# MinGW 静态 OpenSSL 需要补充的系统库
LDLIBS_MINGW="-lws2_32 -lcrypt32 -lbcrypt -lgdi32 -luser32 -ladvapi32 -lole32 -loleaut32"

CC_I386="i686-linux-gnu-gcc"
command -v "$CC_I386" >/dev/null 2>&1 || CC_I386="gcc"

build linux_amd64   gcc                       "$OSSL_DIR/amd64"   ""           "$LDLIBS_LINUX" ""
build linux_i386    "$CC_I386"                "$OSSL_DIR/i386"    ""           "$LDLIBS_LINUX" ""
build linux_arm64   aarch64-linux-gnu-gcc     "$OSSL_DIR/arm64"   ""           "$LDLIBS_LINUX" ""
build windows_x64   x86_64-w64-mingw32-gcc    "$OSSL_DIR/mingw64" ""           "$LDLIBS_MINGW" ".exe"
build windows_x86   i686-w64-mingw32-gcc      "$OSSL_DIR/mingw32" ""           "$LDLIBS_MINGW" ".exe"

# ---------------------------------------------------------------- GeoIP DB
prepare_geoip() {
  mkdir -p "$GEOIP_DIR"
  if [ ! -s "$GEOIP_DIR/Merged-IP.mmdb" ]; then
    echo "=== Downloading Merged-IP.mmdb ==="
    curl -fsSL --retry 3 -o "$GEOIP_DIR/Merged-IP.mmdb.part" "$GEOIP_URL"
    mv "$GEOIP_DIR/Merged-IP.mmdb.part" "$GEOIP_DIR/Merged-IP.mmdb"
  fi
  cp "$GEOIP_DIR/Merged-IP.mmdb" "$OUT/Merged-IP.mmdb"
  echo "GeoIP database OK: $(du -h "$OUT/Merged-IP.mmdb" | cut -f1)"
}
prepare_geoip

# ---------------------------------------------------------------- packages
package() {
  local name=$1 ext=$2
  local tmp="/tmp/relpkg-$$"
  local dir="$tmp/ckms-$name"
  rm -rf "$tmp"
  mkdir -p "$dir"
  cp "$OUT/ckmsd-$name$ext" "$dir/ckmsd$ext"
  cp "$OUT/ckms-$name$ext"  "$dir/ckms$ext"
  [ -f "$ROOT/config.ini" ] && cp "$ROOT/config.ini" "$dir/config.ini"
  [ -f "$ROOT/README.md" ] && cp "$ROOT/README.md" "$dir/README.md"
  [ -d "$ROOT/web" ] && cp -a "$ROOT/web" "$dir/web"
  cp "$OUT/Merged-IP.mmdb" "$dir/Merged-IP.mmdb"
  ( cd "$tmp" && zip -qr "$OUT/ckms-$name.zip" "ckms-$name" )
  rm -rf "$tmp"
  echo "Packaged ckms-$name.zip"
}
if command -v zip >/dev/null 2>&1; then
  package linux_amd64 ""
  package linux_i386  ""
  package linux_arm64 ""
  package windows_x64 ".exe"
  package windows_x86 ".exe"
else
  echo "zip not found, skipping package creation"
fi

echo "=== Results ==="
ls -la "$OUT"
file "$OUT"/ckmsd-* "$OUT"/ckms-* 2>/dev/null | grep -v '\.zip' || true
