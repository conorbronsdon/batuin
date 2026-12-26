#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <zstd.h>

#define BATUIN_ZSTD_MAX_OUTPUT (64u * 1024u * 1024u)

int32_t batuin_zstd_compress(
    const uint8_t *src, size_t src_len,
    int32_t level,
    uint8_t *dst, size_t dst_cap,
    uint64_t *out_len
) {
    if (!out_len) return -1;
    *out_len = 0;
    if (src_len > 0 && !src) return -1;
    if (!dst || dst_cap == 0) return -2;

    size_t r = ZSTD_compress(dst, dst_cap, src ? (const void *)src : (const void *)"", src_len, (int)level);
    if (ZSTD_isError(r)) {
        return -3;
    }
    *out_len = (uint64_t)r;
    return 0;
}

uint64_t batuin_zstd_compress_bound(uint64_t src_len) {
    return (uint64_t)ZSTD_compressBound((size_t)src_len);
}

/*
 * Streaming zstd decompression into a caller-supplied buffer.
 * Returns:
 *   0  on success (*out_len set to decompressed size)
 *  -1  invalid args
 *  -2  buffer too small (caller should grow buffer and retry)
 *  -3  zstd stream / corrupt input error
 *  -4  output exceeded BATUIN_ZSTD_MAX_OUTPUT (64 MiB)
 */
int32_t batuin_zstd_decompress(
    const uint8_t *src, size_t src_len,
    uint8_t *dst, size_t dst_cap,
    uint64_t *out_len
) {
    if (!out_len) return -1;
    *out_len = 0;
    if (src_len == 0 || !src) return -1;
    if (!dst && dst_cap > 0) return -1;

    ZSTD_DStream *ds = ZSTD_createDStream();
    if (!ds) return -3;

    size_t init_res = ZSTD_initDStream(ds);
    if (ZSTD_isError(init_res)) {
        ZSTD_freeDStream(ds);
        return -3;
    }

    ZSTD_inBuffer in_buf = { src, src_len, 0 };
    ZSTD_outBuffer out_buf = { dst, dst_cap, 0 };

    size_t last_ret = 1;
    while (in_buf.pos < in_buf.size || last_ret > 0) {
        size_t prev_in = in_buf.pos;
        size_t prev_out = out_buf.pos;
        size_t ret = ZSTD_decompressStream(ds, &out_buf, &in_buf);
        if (ZSTD_isError(ret)) {
            ZSTD_freeDStream(ds);
            return -3;
        }
        last_ret = ret;
        if (out_buf.pos > BATUIN_ZSTD_MAX_OUTPUT) {
            ZSTD_freeDStream(ds);
            return -4;
        }
        if (ret == 0 && in_buf.pos >= in_buf.size) {
            break;
        }
        if (out_buf.pos == out_buf.size && (in_buf.pos < in_buf.size || ret > 0)) {
            ZSTD_freeDStream(ds);
            return -2;
        }
        if (in_buf.pos == prev_in && out_buf.pos == prev_out) {
            if (ret == 0) break;
            ZSTD_freeDStream(ds);
            return -3;
        }
    }

    ZSTD_freeDStream(ds);
    *out_len = (uint64_t)out_buf.pos;
    return 0;
}
