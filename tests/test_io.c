/* SPDX-License-Identifier: Apache-2.0 */
/* holo-io 自测：非 ASCII 路径必须能打开（Windows ANSI 代码页缺口）。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#define get_pid() _getpid()
#else
#include <unistd.h>
#define get_pid() getpid()
#endif

#include "holo/io.h"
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

int main(void) {
    char path[512];
    snprintf(path, sizeof(path), "测试表-%d.csv", (int)get_pid());
    const char *text = "name,value\n甲,1\n乙,2\n";

    FILE *file = holo_fopen(path, "wb");
    check("holo_fopen creates a non-ASCII path", file != NULL);
    if (file != NULL) {
        size_t len = strlen(text);
        check("write succeeds", fwrite(text, 1, len, file) == len);
        fclose(file);
    }

    char error[256] = {0};
    HoloTable *table = holo_table_open(path, error, sizeof(error));
    check("holo_table_open reads a non-ASCII path", table != NULL);
    if (table != NULL) {
        check("non-ASCII table has three rows", holo_table_rows(table) == 3);
        holo_table_free(table);
    }
    check("holo_remove deletes a non-ASCII path", holo_remove(path) == 0);

    printf("io tests: %s\n", failures == 0 ? "ok" : "FAILED");
    return failures == 0 ? 0 : 1;
}
