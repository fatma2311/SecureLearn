#!/usr/bin/env bash
# CSS404 Lecture 4 - C exercise test runner.
#
# Usage:  make clean && make && ./run_tests.sh
#
# Part 1  EVIDENCE   every input file x every build; output + exit code saved in results/.
#                    Nothing is asserted here: the vulnerable builds are SUPPOSED to misbehave.
# Part 2  DEMO       the vulnerable builds show the expected diagnostic (ASan, canary, leak).
#                    Undefined behaviour can differ between compilers and machines, so a
#                    different result is reported as DEMO-DIFF and does not fail the run.
# Part 3  ASSERT     the secure builds: expected messages, accepted record count, exit status,
#                    no ASan / UBSan report, no timeout, no crash. Any failure fails the run.
# Part 4  VALGRIND   secure build on every input: no invalid access, no definite/indirect leak.
#
# Exit status of this script: 0 = every assertion passed, 1 = at least one assertion failed,
# 2 = the programs are not built (run make first).
#
# Exit status of the secure parser (see README.md): 0 = all lines accepted,
# 1 = fatal input error (processing stopped), 2 = finished but some lines were rejected.
# Exit 124 = timeout, 134 = abort (canary/ASan), 139 = segmentation fault.

cd "$(dirname "$0")" || exit 2
PROGRAMS="vulnerable_noprotect vulnerable_canary vulnerable_asan secure secure_asan"
for program in $PROGRAMS; do
    if [ ! -x "./$program" ]; then
        echo "missing ./$program - run: make clean && make" >&2
        exit 2
    fi
done

mkdir -p results/generated
GEN=results/generated
PASS=0
FAIL=0
DEMO_OK=0
DEMO_DIFF=0
export ASAN_OPTIONS="detect_leaks=1:abort_on_error=0"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

# ---------------------------------------------------------------- generated inputs
# Large or binary inputs are generated instead of being committed to Git.
{ echo "COUNT 1000"; for i in $(seq 1 1000); do printf 'S%04d:Student %d:%d\n' "$i" "$i" $((i % 101)); done
  echo "SHOW 999"; echo "SHOW 1000"; } > "$GEN/g1_count_1000_records.txt"
{ echo "COUNT 1"; for i in $(seq 1 4095); do echo "ECHO 1 x"; done; } > "$GEN/g2_max_lines.txt"
{ echo "COUNT 1"; for i in $(seq 1 4096); do echo "ECHO 1 x"; done; } > "$GEN/g3_too_many_lines.txt"
{ echo "COUNT 1"; for i in $(seq 1 2000); do printf '%0200d\n' 0; done; } > "$GEN/g4_too_many_bytes.txt"
printf 'COUNT 1\nSTU0001:Mo\0na:80\n' > "$GEN/g5_embedded_nul.txt"

# ---------------------------------------------------------------- Part 1: evidence
echo "== Part 1: evidence (results/<input>__<program>.txt)"
for input in inputs/*.txt; do
    name=$(basename "$input" .txt)
    for program in $PROGRAMS; do
        out="results/${name}__${program}.txt"
        echo "### $program $input" > "$out"
        { timeout 10 "./$program" "$input" >> "$out" 2>&1; } 2>/dev/null   # crashes are expected here
        code=$?
        echo "### exit code: $code" >> "$out"
        printf '%-28s %-22s exit=%s\n' "$name" "$program" "$code"
    done
done

# ---------------------------------------------------------------- helpers
run() {           # run <program> <input>  -> sets OUT and CODE
    OUT=$(timeout 10 "./$1" "$2" 2>&1)
    CODE=$?
}

demo() {          # demo <id> <program> <input> <expected text>
    run "$2" "$3"
    if [[ "$OUT" == *"$4"* ]]; then
        DEMO_OK=$((DEMO_OK + 1)); printf 'DEMO-OK    %-8s %-20s %s\n' "$1" "$2" "$4"
    else
        DEMO_DIFF=$((DEMO_DIFF + 1)); printf 'DEMO-DIFF  %-8s %-20s expected "%s" (exit %s)\n' "$1" "$2" "$4" "$CODE"
    fi
}

# check <id> <input> <expected exit> <expected accepted records or -> [expected text]...
check() {
    local id=$1 input=$2 want_code=$3 want_records=$4
    shift 4
    local program problems
    for program in secure secure_asan; do
        run "$program" "$input"
        problems=""
        [ "$CODE" -eq 124 ] && problems+=" timeout;"
        [ "$CODE" -ge 128 ] && problems+=" crashed(signal $((CODE - 128)));"
        [ "$CODE" -ne "$want_code" ] && problems+=" exit $CODE (want $want_code);"
        [[ "$OUT" == *"AddressSanitizer"* || "$OUT" == *"LeakSanitizer"* ]] && problems+=" ASan report;"
        [[ "$OUT" == *"runtime error:"* ]] && problems+=" UBSan report;"
        if [ "$want_records" != "-" ] && [[ "$OUT" != *"$want_records records processed"* ]]; then
            problems+=" accepted records != $want_records;"
        fi
        local text
        for text in "$@"; do
            [[ "$OUT" != *"$text"* ]] && problems+=" missing \"$text\";"
        done
        if [ -z "$problems" ]; then
            PASS=$((PASS + 1)); printf 'PASS  %-7s %-12s %s\n' "$id" "$program" "$(basename "$input")"
        else
            FAIL=$((FAIL + 1)); printf 'FAIL  %-7s %-12s %s:%s\n' "$id" "$program" "$(basename "$input")" "$problems"
            printf '%s\n' "$OUT" | head -20 | sed 's/^/        /'
        fi
    done
}

# ---------------------------------------------------------------- Part 2: demo
echo
echo "== Part 2: vulnerable builds (educational diagnostics)"
demo TC-08  vulnerable_asan      inputs/02_long_name.txt        "stack-buffer-overflow"
demo TC-08  vulnerable_canary    inputs/03_long_line.txt        "stack smashing detected"
demo TC-09  vulnerable_asan      inputs/04_integer_overflow.txt "heap-buffer-overflow"
demo TC-09  vulnerable_noprotect inputs/05_grade_wrap.txt       "grade 4"
demo TC-10  vulnerable_asan      inputs/06_index_out_of_bounds.txt "AddressSanitizer"
demo TC-10  vulnerable_asan      inputs/07_over_read.txt        "AddressSanitizer"
demo TC-10  vulnerable_asan      inputs/08_use_after_free.txt   "heap-use-after-free"
demo TC-10  vulnerable_asan      inputs/01_valid.txt            "LeakSanitizer: detected memory leaks"

# ---------------------------------------------------------------- Part 3: assertions
echo
echo "== Part 3: secure builds (secure + secure_asan with ASan/UBSan)"
check M2-C01 inputs/01_valid.txt                 0 3 "Record 1: STU0002 Karim Hassan 82" "Hello" "0 lines rejected"
check TC-08  inputs/02_long_name.txt             2 0 "Rejected: id or name too long"
check TC-08  inputs/03_long_line.txt             2 0 "Rejected: line longer than 63 characters"
check M2-C11 inputs/04_integer_overflow.txt      1 - "Rejected: first line must be COUNT 1..1000"
check M2-C12 inputs/05_grade_wrap.txt            2 0 "Rejected: grade must be 0..100"
check M2-C14 inputs/06_index_out_of_bounds.txt   2 1 "Rejected: SHOW index out of range"
check M2-C15 inputs/07_over_read.txt             2 1 "Rejected: ECHO length larger than the text"
check TC-10  inputs/08_use_after_free.txt        2 2 "Rejected: bad record line" "Added Karim Hassan"
check M2-C16 inputs/09_strict_record_fields.txt  2 1 "5 lines rejected" "Added Layla Mostafa (STU0005)"
check M2-C02 inputs/10_id_boundary.txt           2 1 "Added Seven byte id (STU1234)" "Rejected: id or name too long"
check M2-C04 inputs/11_name_boundary.txt         2 1 "Added NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN (S1)" "1 lines rejected"
check M2-C06 inputs/12_line_length_boundary.txt  2 1 "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" "Rejected: line longer than 63 characters"
check M2-C13 inputs/13_grade_boundary.txt        2 3 "Added Zero (S1) grade 10" "Added Ninety (S2) grade 100" "Added Hundred (S3) grade 100" "4 lines rejected"
check M2-C14 inputs/14_show_echo_boundary.txt    2 2 "Record 0: STU0001" "Record 1: STU0002" "Hello" "3 lines rejected"
check M2-C08 inputs/15_count_zero.txt            1 - "Rejected: first line must be COUNT 1..1000"
check M2-C10 inputs/16_count_1001.txt            1 - "Rejected: first line must be COUNT 1..1000"
check M2-C11 inputs/17_count_negative.txt        1 - "Rejected: first line must be COUNT 1..1000"
check M2-C11 inputs/18_count_huge.txt            1 - "Rejected: first line must be COUNT 1..1000"
check M2-C09 inputs/19_count_one.txt             0 1 "Allocated 41 bytes for 1 records"
check M2-C25 inputs/20_malformed_then_valid.txt  2 2 "Record 1: STU0002 Karim Hassan 82" "2 lines rejected"
check M2-C01 inputs/21_crlf_line_endings.txt     0 1 "Record 0: STU0001 Mona Adel 90"
check M2-C09 "$GEN/g1_count_1000_records.txt"    2 1000 "Record 999: S1000" "Rejected: SHOW index out of range"
check M2-C21 "$GEN/g2_max_lines.txt"             0 0 "0 lines rejected"
check M2-C21 "$GEN/g3_too_many_lines.txt"        1 - "Fatal: input larger than 4096 lines"
check M2-C21 "$GEN/g4_too_many_bytes.txt"        1 - "Fatal: input larger than"
check M2-C18 "$GEN/g5_embedded_nul.txt"          1 - "Fatal: input contains a NUL byte"
check M2-C19 inputs/does_not_exist.txt           1 - "open: No such file or directory"
check M2-C20 inputs                              1 - "Fatal: read error on the input file"   # a directory: fopen works, reading fails

# ---------------------------------------------------------------- Part 4: valgrind
echo
echo "== Part 4: Valgrind"
if command -v valgrind >/dev/null 2>&1; then
    valgrind --leak-check=full --show-leak-kinds=all ./vulnerable_noprotect inputs/01_valid.txt \
        > results/valgrind_vulnerable.txt 2>&1
    echo "valgrind vulnerable (expected leak): $(grep -E 'definitely lost|All heap blocks' results/valgrind_vulnerable.txt | head -1 | sed 's/^==[0-9]*== //')"
    for input in inputs/*.txt "$GEN"/*.txt inputs; do
        name=$(basename "$input" .txt)
        log="results/valgrind_secure__${name}.txt"
        timeout 60 valgrind --leak-check=full --show-leak-kinds=all \
            --errors-for-leak-kinds=definite,indirect --error-exitcode=99 \
            ./secure "$input" > "$log" 2>&1
        code=$?
        if [ "$code" -eq 99 ] || [ "$code" -eq 124 ] || ! grep -q "ERROR SUMMARY: 0 errors" "$log"; then
            FAIL=$((FAIL + 1)); echo "FAIL  M2-C24  valgrind $name (exit $code, see $log)"
        else
            PASS=$((PASS + 1)); echo "PASS  M2-C24  valgrind $name: $(grep -E 'All heap blocks|definitely lost' "$log" | head -1 | sed 's/^==[0-9]*== //')"
        fi
    done
    cp results/valgrind_secure__01_valid.txt results/valgrind_secure.txt
else
    FAIL=$((FAIL + 1)); echo "FAIL  M2-C24  valgrind is not installed (sudo apt install valgrind)"
fi

# ---------------------------------------------------------------- summary
echo
echo "== Summary: $PASS passed, $FAIL failed (secure assertions); demo: $DEMO_OK as expected, $DEMO_DIFF different"
[ "$FAIL" -eq 0 ]
