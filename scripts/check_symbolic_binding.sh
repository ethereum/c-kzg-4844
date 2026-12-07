#!/usr/bin/env bash
# Fail if a Linux shared library calls its own exported symbols through the PLT/GOT.
# Those calls are bound at run time, so another library already loaded in the process
# (a different blst, say) can capture them. Linking with -Wl,-Bsymbolic prevents this.
set -euo pipefail

lib="${1:?usage: $0 <library.so>}"

exported=$(readelf --dyn-syms -W "$lib" |
  awk '$7 != "UND" && ($5 == "GLOBAL" || $5 == "WEAK") { sub(/@.*/, "", $8); print $8 }' | sort -u)
if [ -z "$exported" ]; then
  echo "::error::no exported symbols found in $lib"
  exit 1
fi
relocated=$(readelf -r -W "$lib" |
  awk '$3 ~ /JUMP_SLOT|GLOB_DAT/ { sub(/@.*/, "", $5); print $5 }' | sort -u)
self_bound=$(comm -12 <(echo "$exported") <(echo "$relocated"))

if [ -n "$self_bound" ]; then
  echo "::error::$lib binds $(grep -c . <<< "$self_bound") of its own exported symbols at run time"
  echo "$self_bound"
  exit 1
fi
echo "$lib: no exported symbol is bound at run time"
