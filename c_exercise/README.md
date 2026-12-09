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
| 1 | `fscanf("%[^\n]")` with no width into `char line[64]` | gets/scanf, stack overflow | `fgets(line, sizeof line)` + too-long line rejected |
| 2 | `count * sizeof(record)` in 32-bit unsigned math | integer overflow -> undersized malloc | range 1..1000 + `__builtin_mul_overflow` + `calloc` |
| 3 | `strcpy` into `display[32]`, `id[8]`, `name[32]` | strcpy, stack/heap overflow | length check + `snprintf(dst, sizeof dst, ...)` |
| 4 | `(unsigned char)(grade + 10)` | 8-bit wrap (255 + 1 = 0) | `strtol` range 0..100 before adding, result capped |
| 5 | `records[index]` with any index | array index boundary checking | index must be in 0..stored-1 |
| 6 | `memcpy(out, text, n)` with n from input | memory disclosure / Heartbleed | n must be <= real text length |
| 7 | `free(records)` then keep using it; free again at the end | use-after-free, double free | single cleanup path, `free(p); p = NULL;` |
| 8 | `strdup` never freed, file never closed | memory leak, resource leak | no heap copies; `fclose` in cleanup |

## How to run (isolated Linux / WSL only)

```sh
sudo apt install build-essential valgrind   # once
make            # builds 5 programs (see Makefile)
./run_tests.sh  # runs 8 inputs x 5 programs, saves everything in results/
```

The 5 builds show the compiler protections from Lecture 4:

- `vulnerable_noprotect`: no stack canary. Overflows corrupt memory silently or crash (exit 139 = SIGSEGV).
- `vulnerable_canary`: StackGuard canary (`-fstack-protector-all`). A stack overflow that hits the canary stops the program with `*** stack smashing detected ***` (exit 134).
- `vulnerable_asan`: AddressSanitizer (`-fsanitize=address`). Reports the exact line and the kind of error (stack-buffer-overflow, heap-buffer-overflow, heap-use-after-free, memory leak).
- `secure`: hardened release build (`-Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -pie`).
- `secure_asan`: the secure code under ASan + UBSan. It must report **no** errors on any input.

## Test inputs (`inputs/`)

| File | Attack | Linked test case |
|---|---|---|
| 01_valid.txt | none (normal input) + memory leak check | TC-10 |
| 02_long_name.txt | 45-character name into a 32-byte buffer | TC-08 |
| 03_long_line.txt | 210-character line into a 64-byte buffer | TC-08 |
| 04_integer_overflow.txt | `COUNT 104755300` -> 4-byte allocation | TC-09 |
| 05_grade_wrap.txt | grade 250 (+10 bonus = 4), grade -5 | TC-09 |
| 06_index_out_of_bounds.txt | `SHOW 50000`, `SHOW -3` | TC-10 |
| 07_over_read.txt | `ECHO 500 Hi` (Heartbleed-style) | TC-10 |
| 08_use_after_free.txt | broken line -> free, then reuse and double free | TC-10 |

Note on ASLR and NX: both are on by default in Linux, and `-pie` makes the secure binary
position-independent so ASLR applies to it fully. We do not try to build a working exploit
(shellcode). The assignment only asks for prevention and demonstration in a safe environment.
