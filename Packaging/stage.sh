#!/bin/bash
# Stage one development component. Never install, register or sign it.
set -euo pipefail
umask 077

usage() {
  echo "Usage: Packaging/stage.sh access OUT | device OUT | worker OUT OTP_ROOT" >&2
  exit 64
}
[[ $(uname -sm) == "Darwin arm64" && $EUID != 0 ]] || usage
[[ $# == 2 && ( "$1" == access || "$1" == device ) || $# == 3 && "$1" == worker ]] || usage
output="$2"
[[ ! -e "$output" && ! -L "$output" ]] || { echo "Output already exists" >&2; exit 73; }
parent=$(cd "$(dirname "$output")" && pwd -P)
output="$parent/$(basename "$output")"
scratch=$(mktemp -d "$parent/.stage.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
payload="$scratch/payload"
mkdir "$payload"
if [[ "$1" == worker ]]; then otp=$(cd "$3" && pwd -P); fi
cd "$(dirname "$0")/.."

stage_device() {
  source Packaging/swift-env.sh
  swift_environment "$scratch"
  local contents="$payload/Contents" version
  version=$(cat VERSION)
  [[ "$version" =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]] || exit 65
  mkdir -p "$contents/MacOS" "$contents/Resources"
  plutil -lint Packaging/Device.entitlements Packaging/Device-Info.plist
  cp Packaging/Device-Info.plist "$contents/Info.plist"
  plutil -replace CFBundleShortVersionString -string "$version" "$contents/Info.plist"
  plutil -replace CFBundleVersion -string "$version" "$contents/Info.plist"
  cp VERSION LICENSE "$contents/Resources/"
  link_swift ixway-connect-device ConnectDevice "$contents/MacOS/ixway-connect-device"
}

stage_access() {
  source Packaging/swift-env.sh
  swift_environment "$scratch"
  local contents="$payload/Contents" plist=Packaging/ai.ixway.connect.service.plist
  local agent="$contents/Helpers/Ixway Connect Service.app/Contents"
  mkdir -p "$contents/MacOS" "$agent/MacOS" "$contents/Library/LaunchAgents" "$contents/Resources"
  plutil -lint "$plist" Packaging/Service.entitlements Packaging/App.entitlements Packaging/Info.plist Packaging/Service-Info.plist
  cp Packaging/Info.plist "$contents/"
  local version
  version=$(cat VERSION)
  [[ "$version" =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]] || exit 65
  plutil -replace CFBundleShortVersionString -string "$version" "$contents/Info.plist"
  plutil -replace CFBundleVersion -string "$version" "$contents/Info.plist"
  cp Packaging/Service-Info.plist "$agent/Info.plist"
  plutil -replace CFBundleShortVersionString -string "$version" "$agent/Info.plist"
  plutil -replace CFBundleVersion -string "$version" "$agent/Info.plist"
  cp "$plist" "$contents/Library/LaunchAgents/"
  cp VERSION LICENSE "$contents/Resources/"
  link_swift ixway-connect-service ConnectService "$agent/MacOS/ixway-connect-service"
  link_swift ixway-connect ConnectApp "$contents/MacOS/ixway-connect"
  "$agent/MacOS/ixway-connect-service" --check
}

link_swift() {
  local product="$1" module="$2" executable="$3"
  # SwiftPM adds development search paths even for release builds. Relink
  # the same objects for the system Swift runtime, without any LC_RPATH.
  swift build --scratch-path "$scratch/swift" -j 3 -c release --product "$product" \
    -Xswiftc -warnings-as-errors -Xswiftc -debug-prefix-map -Xswiftc "$(pwd -P)=."
  local list
  # Xcode's SwiftPM and Swift Build use different product layouts.
  list=$(find "$scratch/swift" -type f \
    \( -path "*Release*/$product.LinkFileList" -o \
       -path "*/release/$product.product/Objects.LinkFileList" \))
  [[ -f "$list" ]] || { echo "Expected one Swift Build link file" >&2; exit 1; }
  # Native SwiftPM namespaces the entry point and supplies a linker alias.
  local entry=()
  if [[ "$list" == */Objects.LinkFileList ]]; then
    entry=(-Xlinker -alias -Xlinker "_${module}_main" -Xlinker _main)
  fi
  swiftc -target arm64-apple-macosx14.0 -no-stdlib-rpath -no-toolchain-stdlib-rpath \
    -Xlinker -S ${entry[@]+"${entry[@]}"} -o "$executable" @"$list"

}

stage_worker() {
  local release="$scratch/mix-release" erts version
  export PATH="$otp/bin:$PATH" MIX_ENV=prod MIX_BUILD_PATH="$scratch/build"
  export ERL_COMPILER_OPTIONS=deterministic
  unset ERL_LIBS ERL_AFLAGS ERL_FLAGS ERL_ZFLAGS ELIXIR_ERL_OPTIONS
  [[ -x "$otp/bin/erl" ]] || exit 65
  elixir -e '
    "1.20.5" = System.version()
    :emu = :erlang.system_info(:emu_flavor)
    version = Path.join([:code.root_dir(), "releases", System.otp_release(), "OTP_VERSION"])
    "29.2.1" = File.read!(version) |> String.trim()
    [{~s(OpenSSL), _, "OpenSSL 4.1.1 " <> _}] = :crypto.info_lib()
  '
  (
    cd worker
    [[ $(git -C deps/tether rev-parse HEAD) == b63319acc6eb155342e6c4e9cc69d5cfe74744e7 ]] || exit 65
    [[ -z $(git -C deps/tether status --porcelain) ]] || exit 65
    cmp deps/tether/LICENSE ../Packaging/Notices/Tether.LICENSE
    mix compile --warnings-as-errors
    mix release --path "$release"
  )

  read -r erts version < <(cat "$release/releases/start_erl.data"; echo)
  [[ "$version" == "$(cat VERSION)" && "$erts" =~ ^[0-9.]+$ ]] || exit 65
  local runtime="erts-$erts/bin" metadata="releases/$version"
  mkdir -p "$payload/bin" "$payload/$runtime" "$payload/$metadata" "$payload/lib"
  cp "$release/$runtime"/{beam.smp,erlexec,erl_child_setup,inet_gethost} "$payload/$runtime/"
  cp "$release/releases/start_erl.data" "$payload/releases/"
  cp -R "$release/$metadata"/{start.boot,sys.config,vm.args,consolidated} "$payload/$metadata/"
  # Explicit allowlist avoids shipping Mix's remote shell, release cookie,
  # epmd, evaluation entrypoints, source headers or test crypto engine.
  for library in "$release"/lib/*; do
    mkdir "$payload/lib/$(basename "$library")"
    cp -R "$library/ebin" "$payload/lib/$(basename "$library")/"
  done
  for nif in "$release"/lib/{crypto-*/priv/lib/crypto.so,asn1-*/priv/lib/asn1rt_nif.so}; do
    local relative=${nif#"$release/"}
    mkdir -p "$payload/$(dirname "$relative")"
    cp "$nif" "$payload/$relative"
  done
  # The packaged parser can include an absolute build path in debug line
  # information. Drop that chunk only and check the executable is identical.
  elixir -e '
    [path] = System.argv()
    original = File.read!(path)
    {:ok, _, chunks} = :beam_lib.all_chunks(original)
    {:ok, cleaned} = :beam_lib.build_module(List.keydelete(chunks, ~c"Line", 0))
    {:ok, fingerprint} = :beam_lib.md5(original)
    {:ok, ^fingerprint} = :beam_lib.md5(cleaned)
    File.write!(path, cleaned)
  ' "$payload"/lib/elixir-*/ebin/elixir_parser.beam
  source Packaging/swift-env.sh
  swift_environment "$scratch"
  link_swift ixway-connect-attachment ConnectAttachment "$payload/bin/ixway-connect-attachment"
  cp Packaging/ixway-worker "$payload/bin/"
  cp LICENSE "$payload/"
  cp -R Packaging/Notices "$payload/"
  "$payload/bin/ixway-worker" --check
}

stage_"$1"
Packaging/audit.sh "$payload"
mv "$payload" "$output"
