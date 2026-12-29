#!/bin/bash
# Build the optional interpreter in a disposable, non-personal path. No
# root installation, dynamic OpenSSL library, JIT entitlement or networking.
set -euo pipefail
umask 077
if [[ $# != 1 || $(uname -sm) != "Darwin arm64" || $EUID == 0 ]]; then
  echo "Usage: Packaging/build-runtime.sh DIRECTORY_WITH_VERIFIED_SOURCE_ARCHIVES" >&2
  exit 64
fi
archives=$(cd "$1" && pwd -P)
root=$(mktemp -d /private/tmp/ixway-runtime.XXXXXXXX)
echo "Building under $root" >&2
unset ERL_FLAGS ERL_ZFLAGS ERL_AFLAGS ERL_LIBS MAKEFLAGS CFLAGS LDFLAGS CPPFLAGS
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export MACOSX_DEPLOYMENT_TARGET=14.0 LC_ALL=C
export HOME="$root" TMPDIR="$root/tmp"
mkdir "$TMPDIR"
cd "$root"
cp "$archives"/{otp_src_29.2.1.tar.gz,openssl-4.1.1.tar.gz} .
shasum -a 256 -c - >&2 <<'SUMS'
f0e009b4279f0ec8c1071b470e83203ffe510ba48ac978f1f5ab394552b72491  otp_src_29.2.1.tar.gz
cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62  openssl-4.1.1.tar.gz
SUMS
tar -xf openssl-4.1.1.tar.gz
tar -xf otp_src_29.2.1.tar.gz

# A static libcrypto makes the worker independent of the developer's machine.
# Build into a DESTDIR so its compiled-in prefix is a system path.
(
  cd openssl-4.1.1
  /usr/bin/perl Configure darwin64-arm64-cc no-shared no-module no-tests no-autoload-config \
    --prefix=/usr --libdir=lib --openssldir=/etc/ssl
  make -j3 build_sw
  make DESTDIR="$root/static" install_sw
) > "$root/openssl-build.log" 2>&1
(
  cd otp_src_29.2.1
  ./configure --prefix="$root/otp" --with-ssl="$root/static/usr" --disable-dynamic-ssl-lib \
    --with-ssl-rpath=no --disable-jit --enable-deterministic-build \
    --without-javac --without-wx --without-odbc --without-debugger --without-megaco \
    --without-observer --without-et --without-dialyzer --without-jinterface \
    --without-common_test --without-snmp --without-ssh --without-diameter --without-os_mon
  make -j3
  make install
) > "$root/otp-build.log" 2>&1
"$root/otp/bin/erl" +S 2:2 -noshell -eval 'emu = erlang:system_info(emu_flavor),
    [{<<"OpenSSL">>, _, <<"OpenSSL 4.1.1 ",_/binary>>}] = crypto:info_lib(), halt().'
echo "$root/otp"
