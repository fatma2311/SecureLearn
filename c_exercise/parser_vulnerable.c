/*
 * parser_vulnerable.c  --  CSS404 Lecture 4 exercise: DELIBERATELY UNSAFE CODE.
 *
 * Reads a grade file and prints a small report. Compile and run it ONLY in the isolated
 * lab environment (WSL/Linux or Docker) as described in README.md. Never reuse this code.
 *
 * Input format (one item per line):
 *   COUNT <n>                 how many student records follow
 *   <id>:<name>:<grade>       e.g. STU0042:Mona Adel:87     (a 10-point bonus is added)
 *   SHOW <index>              print one stored record
 *   ECHO <n> <text>           print the first n bytes of text
 *
 * Every FLAW comment matches a slide in Lecture 4 and is fixed in parser_secure.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct record {
    char id[8];
    char name[32];
    unsigned char grade;              /* 8-bit: 0..255 only */
};

int main(int argc, char *argv[])
{
    char line[64];
    struct record *records;
    unsigned int count, bytes, stored = 0;
    int freed = 0;

    FILE *fp = fopen(argv[1], "r");   /* FLAW: argc never checked */

    /* FLAW 1 (buffer overflow): %[^\n] has no width, like scanf("%s") or gets().
       A line longer than 63 characters writes past line[] on the stack. */
    fscanf(fp, "%[^\n]\n", line);
    count = (unsigned int) strtoul(line + 6, NULL, 10);

    /* FLAW 2 (integer overflow): 32-bit multiplication can wrap around.
       sizeof(struct record) is 41, so COUNT 104755300 gives 104755300 * 41 = 4,294,967,300,
       which is 4 more than the 32-bit maximum and wraps around to just 4 bytes. */
    bytes = count * (unsigned int) sizeof(struct record);
    records = malloc(bytes);          /* FLAW: result never checked for NULL */
    printf("Allocated %u bytes for %u records\n", bytes, count);

    while (fscanf(fp, "%[^\n]\n", line) == 1) {           /* FLAW 1 again */
        if (strncmp(line, "SHOW ", 5) == 0) {
            int index = atoi(line + 5);
            /* FLAW 5 (no index boundary check): any index is used, even negative or huge. */
            printf("Record %d: %s %s %u\n", index, records[index].id, records[index].name,
                   records[index].grade);
        } else if (strncmp(line, "ECHO ", 5) == 0) {
            char out[64];
            int n = atoi(line + 5);
            char *text = strchr(line + 5, ' ') + 1;
            /* FLAW 6 (memory disclosure, like Heartbleed): n is trusted. With "ECHO 500 Hi"
               500 bytes are copied although the text has 2, reading (and writing) out of bounds. */
            memcpy(out, text, n);
            fwrite(out, 1, n, stdout);
            printf("\n");
        } else {
            char *id = strtok(line, ":");
            char *name = strtok(NULL, ":");
            char *grade_text = strtok(NULL, ":");
            if (grade_text == NULL) {
                printf("Bad record, discarding the table\n");
                free(records);        /* FLAW 7 (use-after-free): records is freed here ... */
                freed = 1;
                continue;             /* ... but the loop keeps writing into it */
            }
            char display[32];
            char *name_copy = strdup(name);    /* FLAW 8 (memory leak): never freed */
            /* FLAW 3 (stack buffer overflow): strcpy does not check the size of display[32]. */
            strcpy(display, name_copy);
            strcpy(records[stored].id, id);     /* FLAW 3: id[8] can overflow too */
            strcpy(records[stored].name, name_copy);
            /* FLAW 4 (integer wrap): 250 + 10 = 260 does not fit in 8 bits and becomes 4. */
            records[stored].grade = (unsigned char) (atoi(grade_text) + 10);
            printf("Added %s (%s) grade %u\n", display, records[stored].id, records[stored].grade);
            stored++;                 /* FLAW 2 again: never compared with count */
        }
    }
    printf("%u records processed (freed=%d)\n", stored, freed);
    free(records);                    /* FLAW 7 (double free) if it was already freed above */
    return 0;                         /* FLAW: fp is never closed (resource leak) */
}
