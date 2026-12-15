# Lecture 4 supplementary exercise: grade record parser (C)

SecureLearn is written in Python, which is memory-safe: Python strings and lists grow
automatically and every index is checked. Lecture 4 itself says that oversized input in Python
is "a missing application constraint, not a native buffer overflow". The assignment therefore
asks for a separate C/C++ exercise. This folder is that exercise.

`parser_vulnerable.c` and `parser_secure.c` read the same grade file format. The vulnerable
version contains 8 deliberate flaws (marked `FLAW n`). The secure version fixes each one
(marked `FIX n`).

| # | Flaw (vulnerable) | Lecture 4 topic | Fix (secure) |
|---|---|---|---|
| 1 | `fscanf("%[^\n]")` with no width into `char line[64]` | gets/scanf, stack overflow | bounded `fgetc` reader (max 63 bytes, NUL and read errors detected) + too-long line rejected |
| 2 | `count * sizeof(record)` in 32-bit unsigned math | integer overflow -> undersized malloc | range 1..1000 + `__builtin_mul_overflow` + `calloc` |
| 3 | `strcpy` into `display[32]`, `id[8]`, `name[32]` | strcpy, stack/heap overflow | length check + `snprintf(dst, sizeof dst, ...)` |
| 4 | `(unsigned char)(grade + 10)` | 8-bit wrap (255 + 1 = 0) | `strtol` range 0..100 before adding, result capped |
| 5 | `records[index]` with any index | array index boundary checking | index must be in 0..stored-1 |
| 6 | `memcpy(out, text, n)` with n from input | memory disclosure / Heartbleed | n must be <= real text length |
| 7 | `free(records)` then keep using it; free again at the end | use-after-free, double free | single cleanup path, `free(p); p = NULL;` |
| 8 | `strdup` never freed, file never closed | memory leak, resource leak | no heap copies; `fclose` in cleanup |

> **Safety notice.** `parser_vulnerable.c` is deliberately unsafe teaching code. Build and run it
> only in a local, isolated Linux/WSL environment. It is not part of the web application, is never
> reachable from the website, and must never be reused. Do not "fix" it: it exists for comparison.

## Requirements

GCC, Make and Valgrind (Ubuntu / WSL2):

```sh
sudo apt install build-essential valgrind
```

## Build and test

Always build from a clean state, so the tests run binaries built from the current source and not
old files (`make` alone may print "Nothing to be done for 'all'"):

```sh
make clean      # deletes the 5 programs AND results/ - save old evidence first
make            # builds 5 programs (see Makefile); the secure build must show no warning
./run_tests.sh  # prints PASS/FAIL per check and a summary; exit status 0 = all assertions passed
```

`make test` does all three steps.

The 5 builds show the compiler protections from Lecture 4:

- `vulnerable_noprotect`: no stack canary. Overflows corrupt memory silently or crash (exit 139 = SIGSEGV).
- `vulnerable_canary`: StackGuard canary (`-fstack-protector-all`). A stack overflow that hits the canary stops the program with `*** stack smashing detected ***` (exit 134).
- `vulnerable_asan`: AddressSanitizer (`-fsanitize=address`). Reports the exact line and the kind of error (stack-buffer-overflow, heap-buffer-overflow, heap-use-after-free, memory leak).
- `secure`: hardened release build (`-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -pie -fPIE`).
- `secure_asan`: the secure code under ASan + UBSan (`-fsanitize=address,undefined`).

Compiler hardening is an extra layer. It does not replace the checks in the secure source code.

## Input format

```
COUNT <n>                 first line: how many student records follow
<id>:<name>:<grade>       e.g. STU0042:Mona Adel:87   (exactly 3 non-empty fields; +10 bonus, max 100)
SHOW <index>              print stored record number <index> (0-based)
ECHO <n> <text>           print the first n bytes of text
```

## Input limits (secure parser)

| Item | Accepted | Rejected | Why |
|---|---|---|---|
| Line | up to 63 bytes of text (newline not counted; a trailing `\r` from Windows files is removed) | 64 bytes or more | `char line[64]` keeps 1 byte for `\0` |
| ID | up to 7 bytes | 8 bytes or more | `char id[8]` |
| Name | up to 31 bytes | 32 bytes or more | `char name[32]` |
| Record fields | exactly 3, none empty | empty ID/name/grade, a 4th field | strict `strchr` parsing |
| COUNT | 1 .. 1000 | 0, 1001, negative, non-numeric, too large for `long` | range check before `calloc` |
| Grade | 0 .. 100 (digits only) | 101, negative, `+50`, ` 50` | checked before adding the bonus; result capped at 100 |
| SHOW index | 0 .. stored-1 | stored or more, negative | array bounds |
| ECHO length | 0 .. real text length | text length + 1 or more | no over-read (Heartbleed) |
| Whole file | at most 4096 lines and 256 KiB | more | 1 header + 1000 records + commands, with margin; 4096 lines x 64 bytes = 256 KiB |
| NUL byte | never | any | C strings would silently stop at `\0` |

## Error handling and exit status

Policy: an invalid record or command line is **rejected and skipped**; a message is printed and
processing continues with the next line. A problem with the file itself **stops** processing.
At the end the parser prints `N records processed` and `M lines rejected`.

| Exit | Meaning |
|---|---|
| 0 | whole file processed, every line accepted |
| 1 | fatal error, processing stopped (usage, cannot open, bad `COUNT` header, read error, NUL byte, input over the limits, out of memory) |
| 2 | whole file processed, at least one line rejected |
| 124 / 134 / 139 | timeout / abort (canary, ASan) / segmentation fault - never expected from the secure builds |

Exit 0 therefore really means "everything accepted". Tests also check the rejection message and the
number of accepted records, not only the exit status. All memory is released and the file is closed
on every path (single `cleanup:` label).

## How `run_tests.sh` works

1. **Evidence** - every input x every build; output and exit code saved in `results/`. No assertions.
2. **Demo** - the vulnerable builds should show the expected diagnostic. Undefined behaviour can
   differ between compilers and machines, so a different result is shown as `DEMO-DIFF` and does
   not fail the run.
3. **Assertions** - `secure` and `secure_asan` on every input: expected exit status, expected
   messages, expected number of accepted records, no ASan/UBSan report, no timeout, no crash.
4. **Valgrind** - `secure` on every input with `--errors-for-leak-kinds=definite,indirect
   --error-exitcode=99`: `ERROR SUMMARY: 0 errors` and no definite/indirect leak is required.

Large and binary inputs (1000 records, line/byte limits, NUL byte) are generated into
`results/generated/` instead of being committed.

Reading the diagnostics: `stack-buffer-overflow`, `heap-buffer-overflow`, `heap-use-after-free` and
`LeakSanitizer` come from ASan; `runtime error:` comes from UBSan; `definitely lost` comes from
Valgrind. None of them may appear for the secure builds. Passing these tests shows that no memory
error was **detected for the tested inputs**; it does not prove that no error is possible.

## Test inputs (`inputs/`)

| File | Attack / boundary | Test case |
|---|---|---|
| 01_valid.txt | none (normal input) + memory leak check | TC-10, M2-C01 |
| 02_long_name.txt | 45-character name into a 32-byte buffer | TC-08 |
| 03_long_line.txt | 210-character line into a 64-byte buffer | TC-08 |
| 04_integer_overflow.txt | `COUNT 104755300` -> 4-byte allocation | TC-09, M2-C11 |
| 05_grade_wrap.txt | grade 250 (+10 bonus = 4), grade -5 | TC-09, M2-C12 |
| 06_index_out_of_bounds.txt | `SHOW 50000`, `SHOW -3` | TC-10, M2-C14 |
| 07_over_read.txt | `ECHO 500 Hi` (Heartbleed-style) | TC-10, M2-C15 |
| 08_use_after_free.txt | broken line -> free, then reuse and double free | TC-10 |
| 09_strict_record_fields.txt | extra field, empty ID/name/grade, missing fields | M2-C16, M2-C17 |
| 10_id_boundary.txt | ID of 7 bytes (accepted) and 8 bytes (rejected) | M2-C02, M2-C03 |
| 11_name_boundary.txt | name of 31 bytes (accepted) and 32 bytes (rejected) | M2-C04, M2-C05 |
| 12_line_length_boundary.txt | line of 63 bytes (accepted) and 64 bytes (rejected) | M2-C06, M2-C07 |
| 13_grade_boundary.txt | grades 0, 90, 100 accepted; 101, -1, `+50`, ` 50` rejected | M2-C12, M2-C13 |
| 14_show_echo_boundary.txt | SHOW 0/1 ok, 2/-1 rejected; ECHO length 5 ok, 6 rejected | M2-C14, M2-C15 |
| 15_count_zero.txt ... 19_count_one.txt | COUNT 0, 1001, -5, 10^22 rejected; COUNT 1 accepted | M2-C08..C11 |
| 20_malformed_then_valid.txt | rejected lines followed by valid lines | M2-C25 |
| 21_crlf_line_endings.txt | Windows line endings | M2-C01 |
| generated | COUNT 1000 with 1000 records; 4096 / 4097 lines; 256 KiB limit; NUL byte | M2-C09, M2-C18, M2-C21 |
| (missing file), `inputs/` (a directory) | open error; read error (`fopen` works, reading fails) | M2-C19, M2-C20 |

Note on ASLR and NX: both are on by default in Linux, and `-pie` makes the secure binary
position-independent so ASLR applies to it fully. We do not try to build a working exploit
(shellcode). The assignment only asks for prevention and demonstration in a safe environment.
