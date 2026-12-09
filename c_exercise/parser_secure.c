/*
 * parser_secure.c  --  CSS404 Lecture 4 exercise: the corrected version of parser_vulnerable.c.
 *
 * Same input format and same output for valid input. Each FIX number matches a FLAW number
 * in parser_vulnerable.c and a technique from Lecture 4:
 *   bounded input functions, capacity checks, checked arithmetic, index boundary checks,
 *   read-length validation (Heartbleed), safe pointer lifetime, and no leaks.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RECORDS 1000
#define MAX_GRADE 100
#define BONUS 10

struct record {
    char id[8];
    char name[32];
    unsigned char grade;
};

/* Read one line with fgets (bounded). Returns 1 = ok, 0 = end of file, -1 = line too long. */
static int read_line(FILE *fp, char *buffer, size_t size)
{
    if (fgets(buffer, (int) size, fp) == NULL) {            /* FIX 1: never writes more than size */
        return 0;
    }
    size_t length = strcspn(buffer, "\n");
    if (buffer[length] != '\n' && !feof(fp)) {               /* no newline: the line was too long */
        int ch;
        while ((ch = fgetc(fp)) != '\n' && ch != EOF) {      /* skip the rest of that line */
        }
        return -1;
    }
    buffer[length] = '\0';
    return 1;
}

/* Parse a whole decimal number inside [min, max]. Returns 0 on success. */
static int parse_number(const char *text, long min, long max, long *result)
{
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < min || value > max) {
        return -1;                                           /* not a number, or out of range */
    }
    *result = value;
    return 0;
}

int main(int argc, char *argv[])
{
    char line[64];
    struct record *records = NULL;
    size_t count = 0, stored = 0;
    long value = 0;
    int status = 1;
    int result;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <grade-file>\n", argv[0]);
        return 1;
    }
    FILE *fp = fopen(argv[1], "r");
    if (fp == NULL) {
        perror("open");
        return 1;
    }

    /* header line: "COUNT n" */
    if (read_line(fp, line, sizeof line) != 1 || strncmp(line, "COUNT ", 6) != 0
        || parse_number(line + 6, 1, MAX_RECORDS, &value) != 0) {       /* FIX 2: 1..1000 only */
        fprintf(stderr, "Rejected: first line must be COUNT 1..%d\n", MAX_RECORDS);
        goto cleanup;
    }
    count = (size_t) value;

    size_t bytes;
    if (__builtin_mul_overflow(count, sizeof(struct record), &bytes)) {  /* FIX 2: checked multiply */
        fprintf(stderr, "Rejected: size calculation overflow\n");
        goto cleanup;
    }
    records = calloc(count, sizeof(struct record));          /* calloc also checks the multiply */
    if (records == NULL) {
        fprintf(stderr, "Rejected: out of memory\n");
        goto cleanup;
    }
    printf("Allocated %zu bytes for %zu records\n", bytes, count);

    while ((result = read_line(fp, line, sizeof line)) != 0) {
        if (result < 0) {
            printf("Rejected: line longer than %zu characters\n", sizeof line - 1);
            continue;
        }
        if (strncmp(line, "SHOW ", 5) == 0) {
            /* FIX 5: the index must be inside 0..stored-1 */
            if (stored == 0 || parse_number(line + 5, 0, (long) stored - 1, &value) != 0) {
                printf("Rejected: SHOW index out of range\n");
                continue;
            }
            printf("Record %ld: %s %s %u\n", value, records[value].id, records[value].name,
                   records[value].grade);
        } else if (strncmp(line, "ECHO ", 5) == 0) {
            char *space = strchr(line + 5, ' ');
            if (space == NULL) {
                printf("Rejected: ECHO needs a length and a text\n");
                continue;
            }
            *space = '\0';
            const char *text = space + 1;
            size_t text_length = strlen(text);
            /* FIX 6 (Heartbleed): the requested length may not exceed the real text length */
            if (parse_number(line + 5, 0, (long) text_length, &value) != 0) {
                printf("Rejected: ECHO length larger than the text\n");
                continue;
            }
            fwrite(text, 1, (size_t) value, stdout);
            printf("\n");
        } else {
            char *saveptr = NULL;
            char *id = strtok_r(line, ":", &saveptr);
            char *name = strtok_r(NULL, ":", &saveptr);
            char *grade_text = strtok_r(NULL, ":", &saveptr);
            /* FIX 7: a bad line is skipped; the table is never freed in the middle of the loop */
            if (id == NULL || name == NULL || grade_text == NULL) {
                printf("Rejected: bad record line\n");
                continue;
            }
            if (stored >= count) {                           /* FIX 2: never more than COUNT */
                printf("Rejected: more records than COUNT\n");
                continue;
            }
            /* FIX 3: check capacity first, then copy with a bounded function (snprintf) */
            if (strlen(id) >= sizeof records[0].id || strlen(name) >= sizeof records[0].name) {
                printf("Rejected: id or name too long\n");
                continue;
            }
            /* FIX 4: range check BEFORE arithmetic, and cap the result at MAX_GRADE */
            if (parse_number(grade_text, 0, MAX_GRADE, &value) != 0) {
                printf("Rejected: grade must be 0..%d\n", MAX_GRADE);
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
    status = 0;

cleanup:                                                     /* single exit: everything released once */
    free(records);
    records = NULL;                                          /* FIX 7: no dangling pointer */
    fclose(fp);
    return status;
}
