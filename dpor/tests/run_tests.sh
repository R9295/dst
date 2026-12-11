#!/usr/bin/env bash
# 1. Parity suite: explore each test with dethv-dpor (inside DetHV) and with stock GenMC,
#    comparing complete and blocked execution counts under every supported memory model.
# 2. Soundness regression suite: verify bug detection (races, weak CAS, UAF, double-free,
#    uninit, lock/join deadlocks, spinloop liveness, stack guard, --strict) and debug locs.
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

# Run a soundness regression check: check_case <label> <test> <want_rc> <grep1> [grep2] -- [dethv-dpor flags...]
check_case() {
	local label="$1" name="$2" want_rc="$3" pat1="$4" pat2="$5"
	shift 5
	local log="$out/sound.$label.log"
	local verdict=PASS
	timeout 60 "$build/dethv-dpor" "$@" "$out/$name.elf" >"$log" 2>&1
	local rc=$?
	[ "$rc" = "$want_rc" ] || verdict=FAIL
	if [ -n "$pat1" ] && ! grep -qF "$pat1" "$log"; then verdict=FAIL; fi
	if [ -n "$pat2" ] && ! grep -qF "$pat2" "$log"; then verdict=FAIL; fi
	printf '%s %-22s exit=%s (want %s)%s\n' \
		"$verdict" "$label" "$rc" "$want_rc" \
		"$([ "$verdict" = FAIL ] && printf ' [see %s]' "$log")"
	[ "$verdict" = PASS ]
}

names=(mutex cas heap race_atomic sb fence co_ram); models=(sc tso ra rc11)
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

echo "--- Soundness & runtime regression checks ---"
sound_tests=(mixed_na tls_escape na_rw_race na_ww_race weak_cas uaf dfree uninit deadlock spin_dead join_deadlock tls_rt stack_guard)
for t in "${sound_tests[@]}"; do
	"$dpor/dpor-cc" -o "$out/$t.elf" "$here/$t.c" >"$out/$t.cc.log" 2>&1 ||
		{ echo "FAIL $t: dpor-cc failed (see $out/$t.cc.log)"; fail=1; }
done

check_case "mixed_na"         mixed_na      0 "complete executions explored: 2"        ""              || fail=1
check_case "tls_escape"       tls_escape    0 "complete executions explored: 2"        ""              || fail=1
check_case "na_rw_race"       na_rw_race    1 "Non-atomic race"                        "na_rw_race.c:" || fail=1
check_case "na_ww_race"       na_ww_race    1 "Non-atomic race"                        "na_ww_race.c:" || fail=1
check_case "weak_cas"         weak_cas      1 "Safety violation"                       ""              || fail=1
check_case "uaf"              uaf           1 "Attempt to access freed memory"         "uaf.c:"        || fail=1
check_case "dfree"            dfree         1 "Double-free error"                      "dfree.c:"      || fail=1
check_case "uninit"           uninit        1 "Attempt to read from uninitialized memory" "uninit.c:"  || fail=1
check_case "deadlock_ipr"     deadlock      1 "deadlock:"                              "deadlock.c:"   || fail=1
check_case "deadlock_nolock"  deadlock      1 "deadlock:"                              "deadlock.c:"   --no-lock-opt || fail=1
check_case "spin_dead"        spin_dead     1 "non-terminating spinloop:"              ""              || fail=1
check_case "spin_noliveness"  spin_dead     0 "No errors were detected"                ""              --no-liveness || fail=1
check_case "join_deadlock"    join_deadlock 1 "deadlock:"                              ""              || fail=1
check_case "tls_rt"           tls_rt        0 "No errors were detected"                ""              || fail=1
check_case "stack_guard"      stack_guard   1 "CRASH_SIGSEGV"                          ""              || fail=1

if "$dpor/dpor-cc" --strict -o "$out/strict_i128.elf" "$here/strict_i128.c" >"$out/strict_i128.cc.log" 2>&1; then
	echo "FAIL strict_i128            expected --strict to fail"
	fail=1
else
	echo "PASS strict_i128            rejected unsupported i128 atomic under --strict"
fi

exit $fail
