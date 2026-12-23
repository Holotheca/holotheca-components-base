/* SPDX-License-Identifier: Apache-2.0 */
/* holo-sql (F11): access path selection and EXPLAIN from one plan.
 *
 * The plan is computed from the resolved Query plus the live index state of
 * the store.  Execution asks sql_plan_access() for the path it must take, and
 * EXPLAIN prints the result of that same call, so the reported access cannot
 * drift from the access actually performed.  Index staleness is resolved by
 * the store's has_index/has_text_index/has_edge_index predicates here; a
 * stale or absent index is reported as full_scan, never as an index.
 */
#include "sql_internal.h"

#include <stdio.h>
#include <string.h>

/* G1: a single decision used by both EXPLAIN and execution, so the reported
 * access path cannot drift from the one actually taken. */
AccessPlan sql_plan_access(const Query *query, const HoloStore *store) {
    /* Joins are driven from the node collection: collect_join() visits every
     * node, applies the node-side predicates there, and only then probes the
     * inner edge adjacency for matching nodes.  Edge-side WHERE terms filter
     * the probed edges; they do not choose an outer access path. */
    if (query->joined) {
        return ACCESS_FULL_SCAN;
    }
    int has_prop = 0;
    int has_type = 0;
    int has_match = 0;
    int has_edge = 0;
    for (size_t c = 0; c < query->cond_count; c++) {
        const Cond *cond = &query->conds[c];
        if (cond->is_match) {
            has_match = 1;
        } else if (cond->is_edge) {
            has_edge = 1;
        } else if (cond->is_type) {
            has_type = 1;
        } else {
            has_prop = 1;
        }
    }
    if (has_prop && holo_store_has_index(store)) {
        return ACCESS_PROP_INDEX;
    }
    if (has_type && holo_store_has_type_index(store)) {
        return ACCESS_TYPE_INDEX;
    }
    if (has_match && holo_store_has_text_index(store)) {
        return ACCESS_TEXT_INDEX;
    }
    if (has_edge && holo_store_has_edge_index(store)) {
        return ACCESS_EDGE_INDEX;
    }
    return ACCESS_FULL_SCAN;
}

const char *sql_plan_access_name(AccessPlan plan) {
    switch (plan) {
    case ACCESS_PROP_INDEX:
        return "index";
    case ACCESS_TEXT_INDEX:
        return "text_index";
    case ACCESS_EDGE_INDEX:
        return "edge_index";
    case ACCESS_TYPE_INDEX:
        return "type_index";
    default:
        return "full_scan";
    }
}

int sql_plan_materializes(const Query *query) {
    /* ORDER BY has to sort the matches before the first row can be emitted;
     * COUNT/GROUP BY has to finish its group table before the first group. */
    return query->has_order || query->aggregate;
}

int sql_plan_explain(const HoloStore *store, const HoloSqlTables *tables,
                     const Query *query, char *out, size_t out_cap, char *error,
                     size_t error_len) {
    char plan[800];
    char join[192];
    join[0] = '\0';
    if (query->joined) {
        snprintf(join, sizeof(join),
                 ",\"join\":{\"outer\":\"nodes\",\"inner\":\"edges\","
                 "\"on\":\"id=%s\",\"access\":\"edge_index\"}",
                 query->join_via_src ? "src" : "dst");
    }
    char aggregate[128];
    aggregate[0] = '\0';
    if (query->aggregate) {
        if (query->has_group) {
            snprintf(aggregate, sizeof(aggregate),
                     ",\"aggregate\":\"count\",\"group_by\":\"%s\"",
                     query->group_field.name);
        } else {
            snprintf(aggregate, sizeof(aggregate), ",\"aggregate\":\"count\"");
        }
    }
    const char *table_name = "nodes";
    const char *access = "full_scan";
    if (query->source == SQL_SOURCE_EDGES) {
        table_name = "edges";
        access = "edge_index";
    } else if (query->source >= 0 && tables != NULL) {
        table_name = tables->items[query->source].schema.name;
    } else {
        access = sql_plan_access_name(sql_plan_access(query, store));
    }
    char textinfo[320];
    textinfo[0] = '\0';
    {
        int has_match = 0;
        for (size_t c = 0; c < query->cond_count; c++) {
            if (query->conds[c].is_match) {
                has_match = 1;
            }
        }
        if (has_match) {
            const char *state = "degraded";
            const char *source = "scan";
            if (holo_store_has_text_index(store)) {
                state = "valid";
                if (holo_store_text_backend(store) != 2 &&
                    strcmp(holo_store_index_v1_state_name(store), "ok") == 0) {
                    source = "v1";
                } else {
                    source = "legacy";
                }
            }
            snprintf(textinfo, sizeof(textinfo),
                     ",\"text\":{\"state\":\"%s\",\"source\":\"%s\","
                     "\"v1_state\":\"%s\",\"backend\":\"%s\"}",
                     state, source, holo_store_index_v1_state_name(store),
                     holo_store_text_backend_name(holo_store_text_backend(store)));
        }
    }
    snprintf(plan, sizeof(plan),
             "{\"table\":\"%s\",\"access\":\"%s\",\"conditions\":%lu,"
             "\"order_by\":%s,\"limit\":%ld,\"offset\":%ld,"
             "\"materialized\":%s%s%s%s}\n",
             table_name, access, (unsigned long)query->cond_count,
             query->has_order ? "true" : "false", query->limit,
             query->offset, sql_plan_materializes(query) ? "true" : "false",
             join, aggregate, textinfo);
    size_t used = 0;
    if (sql_append_text(out, out_cap, &used, plan) != 0) {
        snprintf(error, error_len, "output buffer is too small");
        return -1;
    }
    out[used] = '\0';
    return 0;
}
