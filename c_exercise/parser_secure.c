/*
 * parser_secure.c  --  CSS404 Lecture 4 exercise: the corrected version of parser_vulnerable.c.
 *
 * Same input format and same output for valid input. Each FIX number matches a FLAW number
 * in parser_vulnerable.c and a technique from Lecture 4:
 *   bounded input functions, capacity checks, checked arithmetic, index boundary checks,
 *   read-length validation (Heartbleed), safe pointer lifetime, and no leaks.
 *
 * Input limits (documented in README.md, checked by run_tests.sh and tests/test_l4_memory_safety.py):
 *   line            at most MAX_LINE_LENGTH (63) bytes of text, newline not counted;
 *                   one trailing '\r' (Windows line ending) is removed before the check
 *   id / name       at most 7 / 31 bytes (one byte of each field is kept for the '\0')
 *   COUNT           1..MAX_RECORDS (1000)
 *   grade           0..100 before the bonus; the final grade is capped at 100
 *   whole file      at most MAX_INPUT_LINES (4096) lines and MAX_INPUT_BYTES (256 KiB)
 *   NUL bytes       never allowed: C strings would silently stop at them
 *
 * Error policy (M2-L4-06): an invalid record or command line is REJECTED, a message is printed
 * and processing CONTINUES with the next line. Problems with the file itself stop processing.
 *
 * Exit status:
 *   0  the whole file was processed and every line was accepted
 *   1  fatal error, processing stopped: usage, file cannot be opened, bad COUNT header,
 *      read error, NUL byte, input larger than the limits, out of memory
 *   2  the whole file was processed but at least one line was rejected
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RECORDS 1000
#define MAX_GRADE 100
#define BONUS 10

#define MAX_LINE_LENGTH 63                     /* text bytes per line, without newline */
#define MAX_INPUT_LINES 4096                   /* header + 1000 records + commands, with margin */
#define MAX_INPUT_BYTES (MAX_INPUT_LINES * (MAX_LINE_LENGTH + 1))   /* 4096 * 64 = 256 KiB */

#define EXIT_OK 0
#define EXIT_FATAL 1
#define EXIT_REJECTED_LINES 2

struct record {
    char id[8];
    char name[32];
    unsigned char grade;
};

enum read_result {
    LINE_OK,          /* a complete line is in the buffer */
    LINE_EOF,         /* normal end of file, nothing read */
    LINE_TOO_LONG,    /* the line was longer than MAX_LINE_LENGTH; the rest was skipped */
    LINE_NUL,         /* the line contained a NUL byte */
    LINE_READ_ERROR,  /* the operating system reported a read error (ferror) */
    LINE_LIMIT        /* MAX_INPUT_BYTES or MAX_INPUT_LINES exceeded */
};

struct reader {
    FILE *fp;
    size_t bytes_read;
    size_t lines_read;
};

/*
 * Bounded line reader (FIX 1, M2-L4-03/04/05).
 * Reads byte by byte with fgetc, so it knows the real number of bytes, can see NUL bytes,
 * and never writes more than size - 1 bytes plus the terminator into buffer.
 * A line of exactly MAX_LINE_LENGTH bytes followed by '\n' is accepted.
 */
static enum read_result read_line(struct reader *in, char *buffer, size_t size)
{
    size_t length = 0;
    int too_long = 0, has_nul = 0, pending_cr = 0, any = 0, ch;

    while ((ch = fgetc(in->fp)) != EOF) {
        any = 1;
        if (++in->bytes_read > MAX_INPUT_BYTES) {
            return LINE_LIMIT;
        }
        if (ch == '\n') {
            break;                             /* a '\r' right before '\n' is dropped (CRLF files) */
        }
        if (pending_cr) {                      /* a '\r' in the middle of a line is ordinary text */
            pending_cr = 0;
            if (length < size - 1) {
                buffer[length++] = '\r';
            } else {
                too_long = 1;
            }
        }
        if (ch == '\r') {
            pending_cr = 1;                    /* decide when the next byte is known */
        } else if (ch == '\0') {
            has_nul = 1;                       /* keep reading so the whole line is consumed */
        } else if (length < size - 1) {
            buffer[length++] = (char) ch;
        } else {
            too_long = 1;                      /* skip the rest of the line, buffer stays bounded */
        }
    }
    if (ch == EOF) {
        if (ferror(in->fp)) {                  /* M2-L4-03: EOF and read error are not the same */
            return LINE_READ_ERROR;
        }
        if (!any) {
            return LINE_EOF;                   /* a last line without '\n' is still returned below */
        }
    }
    if (++in->lines_read > MAX_INPUT_LINES) {
        return LINE_LIMIT;
    }
    buffer[length] = '\0';
    if (has_nul) {
        return LINE_NUL;
    }
    return too_long ? LINE_TOO_LONG : LINE_OK;
}

/*
 * Parse a whole decimal number inside [min, max]. Returns 0 on success.
 * Only an optional '-' followed by digits is accepted: no spaces, no '+', no "0x".
 */
static int parse_number(const char *text, long min, long max, long *result)
{
    const char *digits = (text[0] == '-') ? text + 1 : text;
    if (digits[0] < '0' || digits[0] > '9') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < min || value > max) {
        return -1;                                           /* not a number, or out of range */
    }
    *result = value;
    return 0;
}

/*
 * Split "<id>:<name>:<grade>" into exactly three NON-EMPTY fields (M2-L4-02).
 * strtok_r() was replaced: it merges empty fields ("A::80") and ignores a fourth field.
 * The line is modified in place (':' -> '\0'). Returns 0 on success.
 */
static int split_record(char *line, char **id, char **name, char **grade)
{
    char *first = strchr(line, ':');
    if (first == NULL) {
        return -1;
    }
    char *second = strchr(first + 1, ':');
    if (second == NULL || strchr(second + 1, ':') != NULL) {    /* fewer or more than 3 fields */
        return -1;
    }
    *first = '\0';
    *second = '\0';
    *id = line;
    *name = first + 1;
    *grade = second + 1;
    if (**id == '\0' || **name == '\0' || **grade == '\0') {     /* empty field */
        return -1;
    }
    return 0;
}

/* Print a message for a fatal reader result. Returns 1 if processing must stop. */
static int reader_failed(enum read_result result)
{
    switch (result) {
    case LINE_READ_ERROR:
        fprintf(stderr, "Fatal: read error on the input file\n");
        return 1;
    case LINE_NUL:
        fprintf(stderr, "Fatal: input contains a NUL byte\n");
        return 1;
    case LINE_LIMIT:
        fprintf(stderr, "Fatal: input larger than %d lines or %d bytes\n",
                MAX_INPUT_LINES, MAX_INPUT_BYTES);
        return 1;
    default:
        return 0;
    }
}

int main(int argc, char *argv[])
{
    char line[MAX_LINE_LENGTH + 1];
    struct record *records = NULL;
    size_t count = 0, stored = 0, rejected = 0;
    long value = 0;
    int status = EXIT_FATAL;
    enum read_result result;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <grade-file>\n", argv[0]);
        return EXIT_FATAL;
    }
    struct reader in = { fopen(argv[1], "r"), 0, 0 };
    if (in.fp == NULL) {
        perror("open");
        return EXIT_FATAL;
    }

    /* header line: "COUNT n" */
    result = read_line(&in, line, sizeof line);
    if (reader_failed(result)) {
        goto cleanup;
    }
    if (result != LINE_OK || strncmp(line, "COUNT ", 6) != 0
        || parse_number(line + 6, 1, MAX_RECORDS, &value) != 0) {       /* FIX 2: 1..1000 only */
        fprintf(stderr, "Rejected: first line must be COUNT 1..%d\n", MAX_RECORDS);
        goto cleanup;
    }
    count = (size_t) value;

    size_t bytes;
    /* FIX 2: checked multiply. With COUNT limited to 1..1000 above this branch cannot be reached
       by any input; it stays as a second, independent layer if MAX_RECORDS is ever changed. */
    if (__builtin_mul_overflow(count, sizeof(struct record), &bytes)) {
        fprintf(stderr, "Rejected: size calculation overflow\n");
        goto cleanup;
    }
    records = calloc(count, sizeof(struct record));          /* calloc also checks the multiply */
    if (records == NULL) {
        fprintf(stderr, "Rejected: out of memory\n");
        goto cleanup;
    }
    printf("Allocated %zu bytes for %zu records\n", bytes, count);

    while ((result = read_line(&in, line, sizeof line)) != LINE_EOF) {
        if (reader_failed(result)) {
            goto cleanup;                                    /* records and file released below */
        }
        if (result == LINE_TOO_LONG) {
            printf("Rejected: line longer than %d characters\n", MAX_LINE_LENGTH);
            rejected++;
            continue;
        }
        if (strncmp(line, "SHOW ", 5) == 0) {
            /* FIX 5: the index must be inside 0..stored-1 */
            if (stored == 0 || parse_number(line + 5, 0, (long) stored - 1, &value) != 0) {
                printf("Rejected: SHOW index out of range\n");
                rejected++;
                continue;
            }
            printf("Record %ld: %s %s %u\n", value, records[value].id, records[value].name,
                   records[value].grade);
        } else if (strncmp(line, "ECHO ", 5) == 0) {
            char *space = strchr(line + 5, ' ');
            if (space == NULL) {
                printf("Rejected: ECHO needs a length and a text\n");
                rejected++;
                continue;
            }
            *space = '\0';
            const char *text = space + 1;
            size_t text_length = strlen(text);               /* safe: NUL bytes were rejected */
            /* FIX 6 (Heartbleed): the requested length may not exceed the real text length */
            if (parse_number(line + 5, 0, (long) text_length, &value) != 0) {
                printf("Rejected: ECHO length larger than the text\n");
                rejected++;
                continue;
            }
            fwrite(text, 1, (size_t) value, stdout);
            printf("\n");
        } else {
            char *id = NULL, *name = NULL, *grade_text = NULL;
            /* FIX 7: a bad line is skipped; the table is never freed in the middle of the loop */
            if (split_record(line, &id, &name, &grade_text) != 0) {
                printf("Rejected: bad record line\n");
                rejected++;
                continue;
            }
            if (stored >= count) {                           /* FIX 2: never more than COUNT */
                printf("Rejected: more records than COUNT\n");
                rejected++;
                continue;
            }
            /* FIX 3: check capacity first, then copy with a bounded function (snprintf) */
            if (strlen(id) >= sizeof records[0].id || strlen(name) >= sizeof records[0].name) {
                printf("Rejected: id or name too long\n");
                rejected++;
                continue;
            }
            /* FIX 4: range check BEFORE arithmetic, and cap the result at MAX_GRADE */
            if (parse_number(grade_text, 0, MAX_GRADE, &value) != 0) {
                printf("Rejected: grade must be 0..%d\n", MAX_GRADE);
                rejected++;
                continue;
            }
            long with_bonus = value + BONUS;
            if (with_bonus > MAX_GRADE) {
                with_bonus = MAX_GRADE;
            }
            snprintf(records[stored].id, sizeof records[stored].id, "%s", id);
            snprintf(records[stored].name, sizeof records[stored].name, "%s", name);
            records[stored].grade = (unsigned char) with_bonus;
            printf("Added %s (%s) grade %u\n", records[stored].name, records[stored].id,
                   records[stored].grade);
            stored++;                                        /* FIX 8: no strdup, nothing to leak */
        }
    }
    printf("%zu records processed\n", stored);
    printf("%zu lines rejected\n", rejected);
    status = (rejected == 0) ? EXIT_OK : EXIT_REJECTED_LINES;

cleanup:                                                     /* single exit: everything released once */
    free(records);
    records = NULL;                                          /* FIX 7: no dangling pointer */
    fclose(in.fp);
    return status;
}
