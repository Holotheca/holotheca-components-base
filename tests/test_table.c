/* SPDX-License-Identifier: Apache-2.0 */
/* holo-table 自测：行切分、引号、行读取、越界、10 万行定位性能。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <process.h>
#define get_pid() _getpid()
#else
#include <unistd.h>
#define get_pid() getpid()
#endif

#include "holo/table.h"

static int failures = 0;

static void check(const char *name, int condition) {
    if (condition) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        failures++;
    }
}

static int write_file(const char *path, const char *text) {
    FILE *file = fopen(path, "wb");
    if (file == NULL) {
        return -1;
    }
    size_t len = strlen(text);
    int ok = fwrite(text, 1, len, file) == len;
    fclose(file);
    return ok ? 0 : -1;
}

int main(void) {
    char path[512];
    snprintf(path, sizeof(path), "holo-table-%d.csv", (int)get_pid());
    const char *csv =
        "name,dynasty,note\r\n"
        "东坡肉,宋,\"braised, sweet\"\r\n"
        "宫保鸡丁,清,\"line one\nline two\"\r\n"
        "\"quoted \"\"name\"\"\",明,plain\r\n";
    check("write a quoted CSV", write_file(path, csv) == 0);

    char error[256] = {0};
    HoloTable *table = holo_table_open(path, error, sizeof(error));
    check("open the CSV", table != NULL);
    if (table != NULL) {
        check("row count includes embedded newline rows",
              holo_table_rows(table) == 4);
        {
            const char *header = "name,dynasty,note";
            const char *row1 = "东坡肉,宋,\"braised, sweet\"";
            const char *row2 = "宫保鸡丁,清,\"line one\nline two\"";
            const char *row3 = "\"quoted \"\"name\"\"\",明,plain";
            const unsigned char *view = NULL;
            size_t len = 0;
            check("row 0 is the header",
                  holo_table_row_view(table, 0, &view, &len) == 0 &&
                      len == strlen(header) && memcmp(view, header, len) == 0);
            check("row 1 keeps quoted commas",
                  holo_table_row_view(table, 1, &view, &len) == 0 &&
                      len == strlen(row1) && memcmp(view, row1, len) == 0);
            check("row 2 keeps a quoted newline",
                  holo_table_row_view(table, 2, &view, &len) == 0 &&
                      len == strlen(row2) && memcmp(view, row2, len) == 0);
            check("row 3 keeps escaped quotes",
                  holo_table_row_view(table, 3, &view, &len) == 0 &&
                      len == strlen(row3) && memcmp(view, row3, len) == 0);
            unsigned char *copy = NULL;
            size_t copy_len = 0;
            check("row copy matches",
                  holo_table_row(table, 1, &copy, &copy_len, error, sizeof(error)) == 0 &&
                      copy_len == strlen(row1) && memcmp(copy, row1, copy_len) == 0);
            free(copy);
            check("out-of-range row is rejected",
                  holo_table_row_view(table, 99, &view, &len) != 0);
        }
        holo_table_free(table);
    }

    /* Unterminated quote is rejected. */
    snprintf(path, sizeof(path), "holo-table-bad-%d.csv", (int)get_pid());
    check("write an unterminated quote", write_file(path, "a,\"b\n") == 0);
    check("unterminated quote is rejected",
          holo_table_open(path, error, sizeof(error)) == NULL);
    remove(path);

    /* 100k-row lookup timing: index once, then 1000 random row reads. */
    snprintf(path, sizeof(path), "holo-table-big-%d.csv", (int)get_pid());
    {
        FILE *file = fopen(path, "wb");
        if (file == NULL) {
            failures++;
        } else {
            fputs("id,value\n", file);
            for (int i = 0; i < 100000; i++) {
                fprintf(file, "%d,payload-%d\n", i, i);
            }
            fclose(file);
        }
    }
    double open_ms = 0;
    clock_t started = clock();
    HoloTable *big = holo_table_open(path, error, sizeof(error));
    open_ms = (double)(clock() - started) * 1000.0 / CLOCKS_PER_SEC;
    check("open 100k rows", big != NULL && holo_table_rows(big) == 100001);
    if (big != NULL) {
        started = clock();
        unsigned long long total = 0;
        for (int i = 0; i < 1000; i++) {
            size_t index = (size_t)((i * 7919) % 100001);
            const unsigned char *view = NULL;
            size_t len = 0;
            if (holo_table_row_view(big, index, &view, &len) == 0) {
                total += len;
            }
        }
        double read_us = (double)(clock() - started) * 1000000.0 / CLOCKS_PER_SEC;
        printf("INFO 100k rows: open %.1f ms, 1000 lookups %.1f us (%.3f us/row), bytes %llu\n",
               open_ms, read_us, read_us / 1000.0, total);
        check("1000 lookups under 10 ms", read_us < 10000.0);
        check("100k rows scan under 200 ms", open_ms < 200.0);
        holo_table_free(big);
    }
    remove(path);


    /* Schema + field extraction (item 1 / D5: table.json is the column truth). */
    snprintf(path, sizeof(path), "holo-table-schema-%d.json", (int)get_pid());
    check("write table.json",
          write_file(path,
                     "{\"version\":1,\"name\":\"recipes\",\"delimiter\":\",\","
                     "\"columns\":[{\"name\":\"菜名\",\"type\":\"text\"},"
                     "{\"name\":\"时代\",\"type\":\"text\"},"
                     "{\"name\":\"rows\",\"type\":\"integer\"}]}\n") == 0);
    {
        HoloTableSchema schema;
        check("read the schema",
              holo_table_schema_read(path, &schema, error, sizeof(error)) == 0 &&
                  strcmp(schema.name, "recipes") == 0 &&
                  schema.column_count == 3 && schema.delimiter == ',');
        check("column lookup by name",
              holo_table_column_index(&schema, "时代") == 1 &&
                  holo_table_column_index(&schema, "rows") == 2 &&
                  holo_table_column_index(&schema, "missing") == -1);
        check("integer column is typed",
              schema.columns[2].is_integer == 1 &&
                  schema.columns[0].is_integer == 0);
        const char *row = "东坡肉,\"宋, 清\",4924";
        char cell[64];
        check("field count",
              holo_table_field_count(&schema, row, strlen(row)) == 3);
        check("plain field",
              holo_table_field(&schema, row, strlen(row), 0, cell,
                               sizeof(cell)) == 0 &&
                  strcmp(cell, "东坡肉") == 0);
        check("quoted field unescapes",
              holo_table_field(&schema, row, strlen(row), 1, cell,
                               sizeof(cell)) == 0 &&
                  strcmp(cell, "宋, 清") == 0);
        check("missing field is rejected",
              holo_table_field(&schema, row, strlen(row), 5, cell,
                               sizeof(cell)) != 0);
        check("short buffer is rejected",
              holo_table_field(&schema, row, strlen(row), 0, cell, 2) != 0);
        const char *quoted = "\"say \"\"hi\"\"\",x";
        check("doubled quote unescapes",
              holo_table_field(&schema, quoted, strlen(quoted), 0, cell,
                               sizeof(cell)) == 0 &&
                  strcmp(cell, "say \"hi\"") == 0);
    }
    remove(path);

    snprintf(path, sizeof(path), "holo-table-dupe-%d.json", (int)get_pid());
    check("write table.json with a duplicate column",
          write_file(path,
                     "{\"name\":\"d\",\"columns\":[{\"name\":\"a\"},"
                     "{\"name\":\"a\"}]}\n") == 0);
    {
        HoloTableSchema schema;
        check("duplicate column is rejected",
              holo_table_schema_read(path, &schema, error, sizeof(error)) != 0);
    }
    remove(path);

    printf("table tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
