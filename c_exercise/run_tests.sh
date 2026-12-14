#!/bin/sh
# SecureLearn C memory-safety regression tests.

set -u

mkdir -p results
failed=0

for input in inputs/*.txt; do
    name=$(basename "$input" .txt)

    for program in vulnerable_noprotect vulnerable_canary vulnerable_asan secure secure_asan; do
        out="results/${name}__${program}.txt"
        echo "### $program $input" > "$out"

        timeout 10 "./$program" "$input" >> "$out" 2>&1
        code=$?
        echo "### exit code: $code" >> "$out"

        printf '%-26s %-22s exit=%s\n' "$name" "$program" "$code"

        if [ "$program" = "secure" ] || [ "$program" = "secure_asan" ]; then
            expected=0
            if [ "$name" = "04_integer_overflow" ]; then
                expected=1
            fi

            if [ "$code" -ne "$expected" ]; then
                echo "FAIL: $program on $name: expected $expected, got $code"
                failed=1
            fi
        fi

        if [ "$program" = "secure_asan" ]; then
            if grep -Eiq 'ERROR: AddressSanitizer|ERROR: LeakSanitizer|runtime error:|AddressSanitizer:DEADLYSIGNAL|UndefinedBehaviorSanitizer' "$out"; then
                echo "FAIL: sanitizer finding in $out"
                failed=1
            fi
        fi
    done
done

if command -v valgrind >/dev/null 2>&1; then
    valgrind --leak-check=full --error-exitcode=99 ./vulnerable_noprotect inputs/01_valid.txt > results/valgrind_vulnerable.txt 2>&1
    vulnerable_code=$?

    valgrind --leak-check=full --error-exitcode=99 ./secure inputs/01_valid.txt > results/valgrind_secure.txt 2>&1
    secure_code=$?

    echo "valgrind vulnerable exit: $vulnerable_code"
    echo "valgrind secure exit: $secure_code"

    if [ "$vulnerable_code" -eq 0 ]; then
        echo "FAIL: expected memory error in vulnerable build"
        failed=1
    fi

    if [ "$secure_code" -ne 0 ]; then
        echo "FAIL: Valgrind error in secure build"
        failed=1
    fi
else
    echo "FAIL: Valgrind is required but was not found"
    failed=1
fi

if [ "$failed" -ne 0 ]; then
    echo "C memory-safety tests FAILED"
    exit 1
fi

echo "C memory-safety tests completed successfully"
