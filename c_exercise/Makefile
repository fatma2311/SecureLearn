# CSS404 Lecture 4 memory-safety exercise.
# Each target builds the same source with different protections so their effect can be compared.
CC = gcc
WARN = -Wall -Wextra

all: vulnerable_noprotect vulnerable_canary vulnerable_asan secure secure_asan

# No stack canary: shows what an unprotected program does with an overflow
vulnerable_noprotect: parser_vulnerable.c
	$(CC) -O0 -g -fno-stack-protector -o $@ $<

# StackGuard / ProPolice canary: the program stops with "stack smashing detected"
vulnerable_canary: parser_vulnerable.c
	$(CC) -O0 -g -fstack-protector-all -o $@ $<

# AddressSanitizer: reports the exact line of every out-of-bounds or freed-memory access
vulnerable_asan: parser_vulnerable.c
	$(CC) -O0 -g -fsanitize=address -fno-omit-frame-pointer -o $@ $<

# Secure version, built the way it would be shipped: all warnings are errors, hardening on
secure: parser_secure.c
	$(CC) $(WARN) -Werror -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -pie -fPIE -o $@ $<

# Secure version under AddressSanitizer: proves no memory errors on every test input
secure_asan: parser_secure.c
	$(CC) $(WARN) -O0 -g -fsanitize=address,undefined -fno-omit-frame-pointer -o $@ $<

test:
	$(MAKE) clean
	$(MAKE) all
	./run_tests.sh

.PHONY: all clean test

clean:
	rm -f vulnerable_noprotect vulnerable_canary vulnerable_asan secure secure_asan
	rm -rf results
