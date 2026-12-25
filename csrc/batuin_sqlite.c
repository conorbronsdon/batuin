#include <sqlite3.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static char *dup_cstr(const uint8_t *s, size_t len) {
    char *buf = (char *)malloc(len + 1);
    if (!buf) return NULL;
    if (len > 0 && s) memcpy(buf, s, len);
    buf[len] = '\0';
    return buf;
}

void *batuin_sqlite_open(
    const uint8_t *path,
    size_t path_len,
    int32_t readonly,
    int32_t create,
    int32_t *out_rc
) {
    if (out_rc) *out_rc = -1;
    char *cpath = dup_cstr(path, path_len);
    if (!cpath) {
        if (out_rc) *out_rc = -2;
        return NULL;
    }

    int flags = readonly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE;
    if (!readonly && create) flags |= SQLITE_OPEN_CREATE;
    flags |= SQLITE_OPEN_URI;

    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(cpath, &db, flags, NULL);
    free(cpath);
    if (rc != SQLITE_OK) {
        if (db) sqlite3_close_v2(db);
        if (out_rc) *out_rc = -rc;
        return NULL;
    }

    sqlite3_busy_timeout(db, 5000);
    if (!readonly) {
        sqlite3_exec(
            db,
            "PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY;",
            NULL,
            NULL,
            NULL
        );
    }

    if (out_rc) *out_rc = 0;
    return (void *)db;
}

int32_t batuin_sqlite_close(void *db) {
    if (!db) return 0;
    int rc = sqlite3_close_v2((sqlite3 *)db);
    return rc == SQLITE_OK ? 0 : -rc;
}

int32_t batuin_sqlite_exec(void *db, const uint8_t *sql, size_t sql_len) {
    if (!db) return -1;
    char *csql = dup_cstr(sql, sql_len);
    if (!csql) return -2;
    int rc = sqlite3_exec((sqlite3 *)db, csql, NULL, NULL, NULL);
    free(csql);
    return rc == SQLITE_OK ? 0 : -rc;
}

void *batuin_sqlite_prepare(
    void *db,
    const uint8_t *sql,
    size_t sql_len,
    int32_t *out_rc
) {
    if (out_rc) *out_rc = -1;
    if (!db) return NULL;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2((sqlite3 *)db, (const char *)sql, (int)sql_len, &stmt, NULL);
    if (rc != SQLITE_OK) {
        if (out_rc) *out_rc = -rc;
        return NULL;
    }
    if (out_rc) *out_rc = 0;
    return (void *)stmt;
}

int32_t batuin_sqlite_finalize(void *stmt) {
    if (!stmt) return 0;
    int rc = sqlite3_finalize((sqlite3_stmt *)stmt);
    return rc == SQLITE_OK ? 0 : -rc;
}

int32_t batuin_sqlite_reset(void *stmt) {
    if (!stmt) return -1;
    int rc = sqlite3_reset((sqlite3_stmt *)stmt);
    return rc == SQLITE_OK ? 0 : -rc;
}

int32_t batuin_sqlite_clear_bindings(void *stmt) {
    if (!stmt) return -1;
    int rc = sqlite3_clear_bindings((sqlite3_stmt *)stmt);
    return rc == SQLITE_OK ? 0 : -rc;
}

int32_t batuin_sqlite_bind_null(void *stmt, int32_t idx) {
    if (!stmt) return -1;
    int rc = sqlite3_bind_null((sqlite3_stmt *)stmt, idx);
    return rc == SQLITE_OK ? 0 : -rc;
}

int32_t batuin_sqlite_bind_i64(void *stmt, int32_t idx, int64_t val) {
    if (!stmt) return -1;
    int rc = sqlite3_bind_int64((sqlite3_stmt *)stmt, idx, (sqlite3_int64)val);
    return rc == SQLITE_OK ? 0 : -rc;
}

int32_t batuin_sqlite_bind_text(void *stmt, int32_t idx, const uint8_t *s, size_t len) {
    if (!stmt) return -1;
    const char *p = (s && len > 0) ? (const char *)s : "";
    int rc = sqlite3_bind_text64((sqlite3_stmt *)stmt, idx, p, (sqlite3_uint64)len, SQLITE_TRANSIENT, SQLITE_UTF8);
    return rc == SQLITE_OK ? 0 : -rc;
}

int32_t batuin_sqlite_bind_blob(void *stmt, int32_t idx, const uint8_t *b, size_t len) {
    if (!stmt) return -1;
    const void *p = (b && len > 0) ? (const void *)b : (const void *)"";
    int rc = sqlite3_bind_blob64((sqlite3_stmt *)stmt, idx, p, (sqlite3_uint64)len, SQLITE_TRANSIENT);
    return rc == SQLITE_OK ? 0 : -rc;
}

int32_t batuin_sqlite_step(void *stmt) {
    if (!stmt) return -1;
    int rc = sqlite3_step((sqlite3_stmt *)stmt);
    if (rc == SQLITE_ROW) return 1;
    if (rc == SQLITE_DONE) return 0;
    return -rc;
}

int64_t batuin_sqlite_changes(void *db) {
    if (!db) return 0;
    return (int64_t)sqlite3_changes64((sqlite3 *)db);
}

int32_t batuin_sqlite_col_is_null(void *stmt, int32_t col) {
    if (!stmt) return 1;
    return sqlite3_column_type((sqlite3_stmt *)stmt, col) == SQLITE_NULL ? 1 : 0;
}

int64_t batuin_sqlite_col_i64(void *stmt, int32_t col) {
    if (!stmt) return 0;
    return (int64_t)sqlite3_column_int64((sqlite3_stmt *)stmt, col);
}

uint64_t batuin_sqlite_col_len(void *stmt, int32_t col) {
    if (!stmt) return 0;
    int t = sqlite3_column_type((sqlite3_stmt *)stmt, col);
    if (t == SQLITE_NULL) return 0;
    int n = sqlite3_column_bytes((sqlite3_stmt *)stmt, col);
    return n > 0 ? (uint64_t)n : 0;
}

int32_t batuin_sqlite_col_copy(
    void *stmt,
    int32_t col,
    uint8_t *dst,
    size_t dst_cap,
    uint64_t *out_len
) {
    if (!stmt || !out_len) return -1;
    int t = sqlite3_column_type((sqlite3_stmt *)stmt, col);
    if (t == SQLITE_NULL) {
        *out_len = 0;
        return 0;
    }
    const void *src = (t == SQLITE_BLOB) ? sqlite3_column_blob((sqlite3_stmt *)stmt, col)
                                         : (const void *)sqlite3_column_text((sqlite3_stmt *)stmt, col);
    int n = sqlite3_column_bytes((sqlite3_stmt *)stmt, col);
    if (n <= 0 || !src) {
        *out_len = 0;
        return 0;
    }
    *out_len = (uint64_t)n;
    if ((size_t)n > dst_cap) return -2;
    if (dst) memcpy(dst, src, (size_t)n);
    return 0;
}

int32_t batuin_sqlite_errmsg(
    void *db,
    uint8_t *dst,
    size_t dst_cap,
    uint64_t *out_len
) {
    if (!out_len) return -1;
    const char *msg = db ? sqlite3_errmsg((sqlite3 *)db) : "null db";
    size_t n = msg ? strlen(msg) : 0;
    size_t c = n < dst_cap ? n : dst_cap;
    if (c > 0 && dst) memcpy(dst, msg, c);
    *out_len = (uint64_t)c;
    return 0;
}

int32_t batuin_sqlite_version(uint8_t *dst, size_t dst_cap, uint64_t *out_len) {
    if (!out_len) return -1;
    const char *v = sqlite3_libversion();
    size_t n = v ? strlen(v) : 0;
    size_t c = n < dst_cap ? n : dst_cap;
    if (c > 0 && dst) memcpy(dst, v, c);
    *out_len = (uint64_t)c;
    return 0;
}

typedef struct {
    int64_t *meta;
    size_t rows;
    size_t meta_cap;
    uint8_t *blob;
    size_t blob_len;
    size_t blob_cap;
} HistoryBuf;

void *batuin_sqlite_load_history(
    void *stmt_ptr,
    uint64_t max_rows,
    uint64_t *out_rows,
    uint64_t *out_bytes,
    int32_t *out_rc
) {
    if (out_rc) *out_rc = -1;
    if (!stmt_ptr || !out_rows || !out_bytes) return NULL;
    *out_rows = 0;
    *out_bytes = 0;

    sqlite3_stmt *stmt = (sqlite3_stmt *)stmt_ptr;
    const size_t STRIDE = 13;

    HistoryBuf *hb = (HistoryBuf *)calloc(1, sizeof(HistoryBuf));
    if (!hb) {
        if (out_rc) *out_rc = -2;
        return NULL;
    }

    size_t init_rows = (max_rows > 0 && max_rows < 4096) ? (size_t)max_rows : 4096;
    hb->meta_cap = init_rows;
    hb->meta = (int64_t *)malloc(hb->meta_cap * STRIDE * sizeof(int64_t));
    hb->blob_cap = init_rows * 128;
    hb->blob = (uint8_t *)malloc(hb->blob_cap);
    if (!hb->meta || !hb->blob) {
        free(hb->meta);
        free(hb->blob);
        free(hb);
        if (out_rc) *out_rc = -2;
        return NULL;
    }

    while (max_rows == 0 || hb->rows < (size_t)max_rows) {
        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
            free(hb->meta);
            free(hb->blob);
            free(hb);
            if (out_rc) *out_rc = -rc;
            return NULL;
        }

        const unsigned char *s_id   = sqlite3_column_text(stmt, 0);
        int l_id                    = sqlite3_column_bytes(stmt, 0);
        int64_t ts                  = sqlite3_column_int64(stmt, 1);
        int64_t dur                 = sqlite3_column_int64(stmt, 2);
        int64_t ex                  = sqlite3_column_int64(stmt, 3);
        const unsigned char *s_cmd  = sqlite3_column_text(stmt, 4);
        int l_cmd                   = sqlite3_column_bytes(stmt, 4);
        const unsigned char *s_cwd  = sqlite3_column_text(stmt, 5);
        int l_cwd                   = sqlite3_column_bytes(stmt, 5);
        const unsigned char *s_sess = sqlite3_column_text(stmt, 6);
        int l_sess                  = sqlite3_column_bytes(stmt, 6);
        const unsigned char *s_host = sqlite3_column_text(stmt, 7);
        int l_host                  = sqlite3_column_bytes(stmt, 7);

        if (l_id < 0) l_id = 0;
        if (l_cmd < 0) l_cmd = 0;
        if (l_cwd < 0) l_cwd = 0;
        if (l_sess < 0) l_sess = 0;
        if (l_host < 0) l_host = 0;

        if (hb->rows == hb->meta_cap) {
            size_t new_cap = hb->meta_cap * 2;
            int64_t *nm = (int64_t *)realloc(hb->meta, new_cap * STRIDE * sizeof(int64_t));
            if (!nm) {
                free(hb->meta);
                free(hb->blob);
                free(hb);
                if (out_rc) *out_rc = -2;
                return NULL;
            }
            hb->meta = nm;
            hb->meta_cap = new_cap;
        }

        size_t need = (size_t)l_id + (size_t)l_cmd + (size_t)l_cwd + (size_t)l_sess + (size_t)l_host;
        if (hb->blob_len + need > hb->blob_cap) {
            size_t new_cap = hb->blob_cap * 2;
            while (new_cap < hb->blob_len + need) new_cap *= 2;
            uint8_t *nb = (uint8_t *)realloc(hb->blob, new_cap);
            if (!nb) {
                free(hb->meta);
                free(hb->blob);
                free(hb);
                if (out_rc) *out_rc = -2;
                return NULL;
            }
            hb->blob = nb;
            hb->blob_cap = new_cap;
        }

        int64_t *m = hb->meta + hb->rows * STRIDE;
        size_t used = hb->blob_len;
        m[0] = ts;
        m[1] = dur;
        m[2] = ex;

        m[3] = (int64_t)used; m[4] = (int64_t)l_id;
        if (l_id > 0 && s_id) { memcpy(hb->blob + used, s_id, (size_t)l_id); used += (size_t)l_id; }

        m[5] = (int64_t)used; m[6] = (int64_t)l_cmd;
        if (l_cmd > 0 && s_cmd) { memcpy(hb->blob + used, s_cmd, (size_t)l_cmd); used += (size_t)l_cmd; }

        m[7] = (int64_t)used; m[8] = (int64_t)l_cwd;
        if (l_cwd > 0 && s_cwd) { memcpy(hb->blob + used, s_cwd, (size_t)l_cwd); used += (size_t)l_cwd; }

        m[9] = (int64_t)used; m[10] = (int64_t)l_sess;
        if (l_sess > 0 && s_sess) { memcpy(hb->blob + used, s_sess, (size_t)l_sess); used += (size_t)l_sess; }

        m[11] = (int64_t)used; m[12] = (int64_t)l_host;
        if (l_host > 0 && s_host) { memcpy(hb->blob + used, s_host, (size_t)l_host); used += (size_t)l_host; }

        hb->blob_len = used;
        hb->rows++;
    }

    *out_rows = (uint64_t)hb->rows;
    *out_bytes = (uint64_t)hb->blob_len;
    if (out_rc) *out_rc = 0;
    return (void *)hb;
}

int32_t batuin_sqlite_hbuf_copy(
    void *hbuf_ptr,
    int64_t *meta,
    size_t meta_cap_i64,
    uint8_t *blob,
    size_t blob_cap
) {
    if (!hbuf_ptr) return -1;
    HistoryBuf *hb = (HistoryBuf *)hbuf_ptr;
    const size_t STRIDE = 13;
    if (meta_cap_i64 < hb->rows * STRIDE) return -2;
    if (blob_cap < hb->blob_len) return -3;
    if (hb->rows > 0 && meta) {
        memcpy(meta, hb->meta, hb->rows * STRIDE * sizeof(int64_t));
    }
    if (hb->blob_len > 0 && blob) {
        memcpy(blob, hb->blob, hb->blob_len);
    }
    return 0;
}

void batuin_sqlite_hbuf_free(void *hbuf_ptr) {
    if (!hbuf_ptr) return;
    HistoryBuf *hb = (HistoryBuf *)hbuf_ptr;
    free(hb->meta);
    free(hb->blob);
    free(hb);
}
