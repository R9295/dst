#!/usr/bin/env bash
# Verify Rust soundness regressions (Result, #[ignore], #[should_panic], TLS Drop,
# multi-lock Mutex lowering, UnsafeCell NA race + debug loc, SeqCst fence under TSO).
set -u
here="$(cd "$(dirname "$0")" && pwd)"
dpor="$here/.."
crate="$here/rust-soundness"
logdir="$dpor/build/tests/rust-soundness"
mkdir -p "$logdir"
fail=0

run_check() {
	local label="$1" want="$2" pat="$3"; shift 3
	local log="$logdir/$label.log"
	(cd "$crate" && "$dpor/cargo-dpor" --skip-std-internals "$@") >"$log" 2>&1
	local verdict=PASS
	grep -qF "$want" "$log" || verdict=FAIL
	if [ -n "$pat" ] && ! grep -qF "$pat" "$log"; then verdict=FAIL; fi
	printf '%s %-26s%s\n' "$verdict" "$label" "$([ "$verdict" = FAIL ] && printf ' [see %s]' "$log")"
	[ "$verdict" = PASS ]
}

# Full default run (SC)
log_all="$logdir/default.log"
(cd "$crate" && "$dpor/cargo-dpor" --skip-std-internals) >"$log_all" 2>&1
check_line() {
	local label="$1" pat="$2"
	if grep -qF "$pat" "$log_all"; then
		printf 'PASS %-26s\n' "$label"
	else
		printf 'FAIL %-26s [missing: %s in %s]\n' "$label" "$pat" "$log_all"
		fail=1
	fi
}

check_line "rust:result_ok"                "test tests::result_ok ... ok"
check_line "rust:result_err"               "test tests::result_err ... FAILED"
check_line "rust:ignored_skipped"          "test tests::ignored_test ... ignored"
check_line "rust:should_panic_ok"          "test tests::should_panic_ok ... ok"
check_line "rust:should_panic_missing"     "test tests::should_panic_missing ... FAILED"
check_line "rust:should_panic_exp_ok"      "test tests::should_panic_expected_ok ... ok"
check_line "rust:should_panic_exp_bad"     "test tests::should_panic_expected_mismatch ... FAILED"
check_line "rust:tls_drop_on_child"        "test tests::tls_drop_runs_on_child ... ok"
check_line "rust:double_lock_same_mutex"   "test tests::double_lock_same_mutex ... ok"
check_line "rust:unsafe_cell_data_race"    "test tests::unsafe_cell_data_race ... FAILED"
check_line "rust:summary_counts"           "test result: FAILED. 6 passed; 4 failed; 1 ignored"

# Verify UnsafeCell race log contains Non-atomic race and src/lib.rs source location
race_log=$(grep -o '/[^ ]*unsafe_cell_data_race\.log' "$log_all" | head -1)
if [ -n "$race_log" ] && grep -qF "Non-atomic race" "$race_log" && grep -qF "lib.rs:" "$race_log"; then
	printf 'PASS %-26s\n' "rust:unsafe_cell_dbg_loc"
else
	printf 'FAIL %-26s [see %s]\n' "rust:unsafe_cell_dbg_loc" "${race_log:-$log_all}"
	fail=1
fi

# Verify --ignored runs the ignored test
run_check "rust:ignored_runs" "test tests::ignored_test ... FAILED" "0 passed; 1 failed; 0 ignored" --ignored || fail=1

# Verify SeqCst fence blocks store buffering under TSO (must explore 3 executions, ok)
run_check "rust:fence_sb_tso" "test tests::fence_sb_tso ... ok" "" --model tso -- fence_sb_tso || fail=1

exit $fail
