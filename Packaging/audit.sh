#!/bin/bash
# Inspect an unsigned staging tree. Only Apple system libraries are allowed.
set -euo pipefail
export LC_ALL=C
[[ $# == 1 ]] || { echo "Usage: Packaging/audit.sh STAGING_DIRECTORY" >&2; exit 64; }
cd "$1"
special=$(find . ! -type d ! -type f -print -quit)
[[ -z "$special" ]] || { echo "Unexpected link or special file" >&2; exit 1; }
if grep -ralE '/Users/|/opt/homebrew/|/Library/Developer/' .; then
  echo "Developer path in staged contents" >&2
  exit 1
else
  [[ $? == 1 ]] || exit 1
fi

# Batch file identification. Use NUL-separated names and check every Mach-O
# file, including runtime plugins and universal binaries, regardless of suffix.
native_files() {
  # shellcheck disable=SC2016 # Variables belong to Perl.
  find . -type f -exec /usr/bin/perl -e '
    for my $p (@ARGV) {
      open my $file, "<", $p or die "$p: $!";
      defined(read $file, my $bytes, 4) or die "$p: $!";
      print "$p\0" if unpack("H*", $bytes) =~ /^(cffaedfe|cefaedfe|feedfac[ef]|cafebab[ef]|bebafeca|bfbafeca)$/;
    }' {} +
}

audit_native() {
  local seen=0
  while IFS= read -r -d '' path; do
    echo "Inspecting $path"
    [[ $(lipo -archs "$path") == arm64 ]] || exit 65
    otool -l "$path" | awk '
      $1 == "cmd" && $2 == "LC_RPATH" { exit 1 }
      $1 == "platform" && $2 ~ /^(1|MACOS)$/ { mac = 1 }
      $1 == "minos" && $2 == "14.0" { supported = 1 }
      END { if (!mac || !supported) exit 1 }
    '
    otool -L "$path" | awk '
      NR > 1 {
        print
        if ($1 !~ /^\/(usr\/lib|System\/Library)\// || $1 ~ /\/\.\.\//) exit 1
      }
      END { if (NR < 2) exit 1 }
    '
    seen=1
  done
  [[ $seen == 1 ]] || exit 65
}
native_files | audit_native
