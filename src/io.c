/* SPDX-License-Identifier: Apache-2.0 */
/* holo-io: UTF-8 aware stdio opening plus the atomic replace / tree removal
 * primitives the store's publish path needs. */
#include "holo/io.h"

#ifdef _WIN32
#include <windows.h>

static void write_error(char *error, size_t error_len, const char *text) {
    if (error != NULL && error_len > 0) {
        _snprintf_s(error, error_len, _TRUNCATE, "%s", text);
    }
}

static int to_wide(const char *path, wchar_t *out, size_t out_count) {
    if (path == NULL) {
        return -1;
    }
    return MultiByteToWideChar(CP_UTF8, 0, path, -1, out, (int)out_count) > 0 ? 0 : -1;
}

FILE *holo_fopen(const char *path, const char *mode) {
    if (path == NULL || mode == NULL) {
        return NULL;
    }
    wchar_t wide_path[4096];
    wchar_t wide_mode[16];
    int path_len = MultiByteToWideChar(CP_UTF8, 0, path, -1, wide_path, 4096);
    int mode_len = MultiByteToWideChar(CP_UTF8, 0, mode, -1, wide_mode, 16);
    if (path_len <= 0 || mode_len <= 0) {
        return NULL;
    }
    return _wfopen(wide_path, wide_mode);
}

int holo_remove(const char *path) {
    if (path == NULL) {
        return -1;
    }
    wchar_t wide_path[4096];
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wide_path, 4096) <= 0) {
        return -1;
    }
    return _wremove(wide_path) == 0 ? 0 : -1;
}

int holo_file_replace_atomic(const char *from, const char *to, char *error,
                      size_t error_len) {
    wchar_t wide_from[4096];
    wchar_t wide_to[4096];
    if (to_wide(from, wide_from, 4096) != 0 || to_wide(to, wide_to, 4096) != 0) {
        write_error(error, error_len, "invalid path");
        return -1;
    }
    /* MOVEFILE_WRITE_THROUGH means the rename is flushed before returning. The
     * destination is replaced, not deleted first, so its name is never absent.
     *
     * A reader that merely opens the destination for a stat (or an indexer or
     * a virus scanner) takes a share mode that forbids delete, which makes the
     * replace fail with ERROR_SHARING_VIOLATION. That window is short and
     * transitory, so retry it instead of turning a concurrent observer into a
     * publish failure. Giving up after the budget keeps a real lock visible.
     */
    DWORD last_error = 0;
    for (int attempt = 0; attempt < 200; attempt++) {
        if (MoveFileExW(wide_from, wide_to,
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return 0;
        }
        last_error = GetLastError();
        if (last_error != ERROR_SHARING_VIOLATION &&
            last_error != ERROR_ACCESS_DENIED &&
            last_error != ERROR_LOCK_VIOLATION) {
            break;
        }
        Sleep(2);
    }
    if (error != NULL && error_len > 0) {
        _snprintf_s(error, error_len, _TRUNCATE,
                    "cannot replace file (win32 error %lu)",
                    (unsigned long)last_error);
    }
    return -1;
}

static int remove_tree_wide(const wchar_t *path) {
    wchar_t pattern[4096];
    int n = _snwprintf_s(pattern, 4096, _TRUNCATE, L"%s\\*", path);
    if (n <= 0) {
        return -1;
    }
    WIN32_FIND_DATAW entry;
    HANDLE handle = FindFirstFileW(pattern, &entry);
    if (handle != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(entry.cFileName, L".") == 0 ||
                wcscmp(entry.cFileName, L"..") == 0) {
                continue;
            }
            wchar_t child[4096];
            if (_snwprintf_s(child, 4096, _TRUNCATE, L"%s\\%s", path,
                             entry.cFileName) <= 0) {
                continue;
            }
            if ((entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                remove_tree_wide(child);
            } else {
                /* Clear read-only so a published-then-protected file can still
                 * be reclaimed; the caller owns this tree. */
                SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(child);
            }
        } while (FindNextFileW(handle, &entry));
        FindClose(handle);
    }
    return RemoveDirectoryW(path) ? 0 : (GetFileAttributesW(path) ==
                                                 INVALID_FILE_ATTRIBUTES
                                             ? 0
                                             : -1);
}

int holo_remove_tree_all(const char *path) {
    wchar_t wide[4096];
    if (to_wide(path, wide, 4096) != 0) {
        return -1;
    }
    if (GetFileAttributesW(wide) == INVALID_FILE_ATTRIBUTES) {
        return 0;
    }
    return remove_tree_wide(wide);
}

int holo_dir_is_empty(const char *path) {
    wchar_t wide[4096];
    if (to_wide(path, wide, 4096) != 0) {
        return -1;
    }
    DWORD attributes = GetFileAttributesW(wide);
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        return -1;
    }
    wchar_t pattern[4096];
    if (_snwprintf_s(pattern, 4096, _TRUNCATE, L"%s\\*", wide) <= 0) {
        return -1;
    }
    WIN32_FIND_DATAW entry;
    HANDLE handle = FindFirstFileW(pattern, &entry);
    if (handle == INVALID_HANDLE_VALUE) {
        return -1;
    }
    int empty = 1;
    do {
        if (wcscmp(entry.cFileName, L".") == 0 ||
            wcscmp(entry.cFileName, L"..") == 0) {
            continue;
        }
        empty = 0;
        break;
    } while (FindNextFileW(handle, &entry));
    FindClose(handle);
    return empty;
}

int holo_path_state(const char *path) {
    wchar_t wide[4096];
    if (to_wide(path, wide, 4096) != 0) {
        return -1;
    }
    DWORD attributes = GetFileAttributesW(wide);
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        return 1;
    }
    DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ||
        error == ERROR_INVALID_NAME) {
        return 0;
    }
    return -1;
}
#else
#include <errno.h>
#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void write_error(char *error, size_t error_len, const char *text) {
    if (error != NULL && error_len > 0) {
        snprintf(error, error_len, "%s", text);
    }
}

FILE *holo_fopen(const char *path, const char *mode) {
    return fopen(path, mode);
}

int holo_remove(const char *path) {
    return remove(path) == 0 ? 0 : -1;
}

int holo_file_replace_atomic(const char *from, const char *to, char *error,
                      size_t error_len) {
    if (from == NULL || to == NULL) {
        write_error(error, error_len, "invalid path");
        return -1;
    }
    if (rename(from, to) != 0) {
        write_error(error, error_len, "cannot replace file");
        return -1;
    }
    return 0;
}

int holo_remove_tree_all(const char *path) {
    if (path == NULL) {
        return -1;
    }
    struct stat info;
    if (lstat(path, &info) != 0) {
        return 0;
    }
    if (!S_ISDIR(info.st_mode)) {
        return remove(path) == 0 ? 0 : -1;
    }
    DIR *dir = opendir(path);
    if (dir == NULL) {
        return -1;
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char child[4096];
        int n = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) {
            continue;
        }
        holo_remove_tree_all(child);
    }
    closedir(dir);
    return rmdir(path) == 0 ? 0 : -1;
}

int holo_dir_is_empty(const char *path) {
    if (path == NULL) {
        return -1;
    }
    struct stat info;
    if (stat(path, &info) != 0 || !S_ISDIR(info.st_mode)) {
        return -1;
    }
    DIR *dir = opendir(path);
    if (dir == NULL) {
        return -1;
    }
    int empty = 1;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        empty = 0;
        break;
    }
    closedir(dir);
    return empty;
}

int holo_path_state(const char *path) {
    if (path == NULL) {
        return -1;
    }
    struct stat info;
    if (lstat(path, &info) == 0) {
        return 1;
    }
    if (errno == ENOENT || errno == ENOTDIR) {
        return 0;
    }
    return -1;
}
#endif
