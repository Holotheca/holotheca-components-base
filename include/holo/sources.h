/* SPDX-License-Identifier: Apache-2.0 */
/* T06 federated multi-source full-text search (holo.sources.v1 manifest). */
#ifndef HOLO_SOURCES_H
#define HOLO_SOURCES_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Returns 0 and a malloc'd JSON result in *out_json on success; -1 with a
 * diagnostic in error on failure.  The caller frees *out_json with
 * holo_sources_free(). */
int holo_sources_search_json(const char *manifest_path, const char *query,
                             int text_profile, const char *tradsimpl_dict,
                             int fuzzy_threshold, int top_k, int offset,
                             const char *page_token, int allow_partial,
                             int group_by_content, int max_handles,
                             long long max_steps, long long timeout_ms, char **out_json,
                             char *error, size_t error_len);
void holo_sources_free(char *p);
#ifdef __cplusplus
}
#endif
#endif
