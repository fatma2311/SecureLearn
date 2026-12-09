#!/bin/sh
# Runs every input file against every build and saves the output + exit code in results/.
# Usage:  make && ./run_tests.sh
# Exit codes: 0 = normal, 1 = rejected by our checks, 134 = abort (canary/ASan/double free), 139 = segfault
mkdir -p results
for input in inputs/*.txt; do
    name=$(basename "$input" .txt)
    for program in vulnerable_noprotect vulnerable_canary vulnerable_asan secure secure_asan; do
        out="results/${name}__${program}.txt"
        echo "### $program $input" > "$out"
        timeout 10 ./$program "$input" >> "$out" 2>&1
        code=$?
        echo "### exit code: $code" >> "$out"
        printf '%-26s %-22s exit=%s\n' "$name" "$program" "$code"
    done
done

# Memory leak check (Valgrind) on the valid input: vulnerable leaks, secure must report 0 bytes
if command -v valgrind >/dev/null 2>&1; then
    valgrind --leak-check=full ./vulnerable_noprotect inputs/01_valid.txt > results/valgrind_vulnerable.txt 2>&1
    valgrind --leak-check=full ./secure inputs/01_valid.txt > results/valgrind_secure.txt 2>&1
    echo "valgrind vulnerable: $(grep -E 'definitely lost|All heap blocks' results/valgrind_vulnerable.txt)"
    echo "valgrind secure:     $(grep -E 'definitely lost|All heap blocks' results/valgrind_secure.txt)"
fi
