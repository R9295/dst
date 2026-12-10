#!/usr/bin/env bash
# Explore each test with dethv-dpor (inside DetHV) and with stock GenMC, and compare the
# number of complete and blocked executions, under every supported memory model.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
dpor="$here/.."
build="${DPOR_BUILD:-$dpor/build}"
genmc="$build/genmc-on/bin/genmc"
out="$build/tests"
mkdir -p "$out"

count() { grep -o "$1: [0-9]*" "$2" | grep -o '[0-9]*$' | head -1; }

run_one() {
	local name="$1" model="$2" src="$here/$1.c" log="$out/$1.$2"
	local verdict=PASS
		timeout 300 "$build/dethv-dpor" --model "$model" --keep-going "$out/$name.elf" >"$log.dpor.log" 2>&1; local drc=$?
	timeout 300 "$genmc" "--$model" --disable-estimation -- -I"$dpor/../include" "$src" >"$log.genmc.log" 2>&1; local grc=$?
	local dc db gc gb
	dc=$(count "complete executions explored" "$log.dpor.log"); db=$(count "blocked executions seen" "$log.dpor.log")
	gc=$(count "complete executions explored" "$log.genmc.log"); gb=$(count "blocked executions seen" "$log.genmc.log")
	[ "$drc" = 0 ] && [ "$grc" = 0 ] && [ -n "$dc" ] && [ "$dc" = "$gc" ] && [ "${db:-0}" = "${gb:-0}" ] || verdict=FAIL
	printf '%s %-12s %-5s dethv-dpor: %s complete, %s blocked (exit %s) | genmc: %s complete, %s blocked (exit %s)\n' \
		"$verdict" "$name" "$model" "${dc:-?}" "${db:-0}" "$drc" "${gc:-?}" "${gb:-0}" "$grc"
	[ "$verdict" = PASS ]
}

names=(mutex cas heap race_atomic sb); models=(sc tso ra rc11)
fail=0
for t in "${names[@]}"; do
	"$dpor/dpor-cc" -o "$out/$t.elf" "$here/$t.c" >"$out/$t.cc.log" 2>&1 ||
		{ echo "FAIL $t: dpor-cc failed (see $out/$t.cc.log)"; fail=1; }
done
pids=(); jobs=()
for t in "${names[@]}"; do
	[ -e "$out/$t.elf" ] || continue
	for m in "${models[@]}"; do
		run_one "$t" "$m" >"$out/$t.$m.result" 2>&1 & pids+=($!); jobs+=("$t.$m")
	done
done
for i in "${!pids[@]}"; do wait "${pids[$i]}" || fail=1; cat "$out/${jobs[$i]}.result"; done
exit $fail
