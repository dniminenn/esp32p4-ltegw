#!/bin/sh
# Rust's prebuilt runtime for this target carries about thirty C helper objects (integer and negate routines) compiled
# for the soft-float ABI. The firmware is single-float and the linker refuses to mix them. The firmware's own compiler
# runtime already provides those routines, so they are dropped from a copy of the archive.
#   rust-archive-for-idf.sh <in.a> <out.a>
set -eu
in=$1 out=$2
cp "$in" "$out.tmp"
bad=$(riscv32-esp-elf-readelf -h "$in" 2>/dev/null | awk '/^File:/ { f = $2 } /Flags:/ && /soft-float/ { sub(/^.*\(/, "", f); sub(/\)$/, "", f); print f }')
[ -z "$bad" ] || riscv32-esp-elf-ar d "$out.tmp" $bad
if riscv32-esp-elf-readelf -h "$out.tmp" | grep -q "soft-float"; then
	echo "soft-float objects remain in $out" >&2
	exit 1
fi
mv "$out.tmp" "$out"
