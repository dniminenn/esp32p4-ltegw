#!/usr/bin/env bash
# Fails unless rust/UNSAFE-fw.md lists exactly the lines `grep -n unsafe src/*.rs` prints, and the same total.
set -euo pipefail
cd "$(dirname "$0")"
got=$(grep -n unsafe src/*.rs | cut -d: -f1,2 | sort)
listed=$(grep -oE '^\| `src/[a-z_]+\.rs:[0-9]+`' ../UNSAFE-fw.md | sed 's/^| `//; s/`$//' | sort)
total=$(sed -n 's/^Total: \*\*\([0-9]*\)\*\*.*/\1/p' ../UNSAFE-fw.md)
if [ "$got" != "$listed" ]; then
	echo "UNSAFE-fw.md does not match the source:" >&2
	diff <(echo "$got") <(echo "$listed") >&2 || true
	exit 1
fi
n=$(echo "$got" | wc -l)
if [ "$n" != "$total" ]; then
	echo "UNSAFE-fw.md says $total lines, the source has $n" >&2
	exit 1
fi
echo "unsafe inventory matches: $n lines"
