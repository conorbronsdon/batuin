#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <errno.h>
#include <arpa/inet.h>

#define MAX_TLS_SLOTS 64

typedef struct {
    int in_use;
    uint32_t gen;
    int fd;
    int established;
    int alpn; // 0 = None, 1 = Http11, 2 = H2
    SSL_CTX *ctx;
    SSL *ssl;
    char last_err[256];
} TlsSlot;

static TlsSlot g_slots[MAX_TLS_SLOTS];
static uint32_t g_next_gen = 1;

static void set_err(TlsSlot *s, const char *prefix) {
    unsigned long e = ERR_get_error();
    if (e != 0) {
        char ebuf[192];
        ERR_error_string_n(e, ebuf, sizeof(ebuf));
        snprintf(s->last_err, sizeof(s->last_err), "%s: %s", prefix, ebuf);
    } else {
        snprintf(s->last_err, sizeof(s->last_err), "%s", prefix);
    }
}

static int64_t now_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int wait_fd(int fd, int want_write, int64_t timeout_ns) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = want_write ? POLLOUT : POLLIN;
    pfd.revents = 0;
    int ms = -1;
    if (timeout_ns >= 0) {
        int64_t m = (timeout_ns + 999999LL) / 1000000LL;
        if (m < 0) m = 0;
        if (m > 600000) m = 600000;
        ms = (int)m;
    }
    int rc;
    do {
        rc = poll(&pfd, 1, ms);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

static TlsSlot *lookup_slot(uint32_t slot, uint32_t gen) {
    if (slot >= MAX_TLS_SLOTS) return NULL;
    TlsSlot *s = &g_slots[slot];
    if (!s->in_use || s->gen != gen) return NULL;
    return s;
}

static int is_ip_literal(const char *host) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) return 4;
    if (inet_pton(AF_INET6, host, &a6) == 1) return 6;
    return 0;
}

int32_t batuin_tls_connect_start(
    int32_t fd,
    const uint8_t *host,
    size_t host_len,
    int32_t alpn_h2,
    uint64_t timeout_ms,
    uint32_t *out_slot,
    uint32_t *out_gen
) {
    (void)timeout_ms;
    if (fd < 0 || !out_slot || !out_gen) return -1;

    uint32_t idx = MAX_TLS_SLOTS;
    for (uint32_t i = 0; i < MAX_TLS_SLOTS; i++) {
        if (!g_slots[i].in_use) { idx = i; break; }
    }
    if (idx == MAX_TLS_SLOTS) return -2;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return -3;

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    const char *custom_ca = getenv("BATUIN_CA_CERT");
    if (custom_ca && custom_ca[0] != '\0') {
        if (SSL_CTX_load_verify_locations(ctx, custom_ca, NULL) != 1) {
            SSL_CTX_free(ctx);
            return -4;
        }
    } else {
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            SSL_CTX_free(ctx);
            return -4;
        }
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        return -5;
    }

    char *chost = (char *)malloc(host_len + 1);
    if (!chost) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -6;
    }
    if (host_len > 0 && host) memcpy(chost, host, host_len);
    chost[host_len] = '\0';

    if (host_len > 0) {
        int ip_kind = is_ip_literal(chost);
        if (ip_kind == 0) {
            SSL_set_tlsext_host_name(ssl, chost);
            SSL_set1_host(ssl, chost);
        } else {
            X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
            X509_VERIFY_PARAM_set1_ip_asc(param, chost);
        }
    }
    free(chost);

    if (alpn_h2) {
        static const unsigned char protos[] = { 8, 'h','t','t','p','/','1','.','1' };
        SSL_set_alpn_protos(ssl, protos, sizeof(protos));
    } else {
        static const unsigned char protos[] = { 8, 'h','t','t','p','/','1','.','1' };
        SSL_set_alpn_protos(ssl, protos, sizeof(protos));
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    if (SSL_set_fd(ssl, fd) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -7;
    }

    TlsSlot *s = &g_slots[idx];
    memset(s, 0, sizeof(*s));
    s->in_use = 1;
    s->gen = g_next_gen++;
    if (g_next_gen == 0) g_next_gen = 1;
    s->fd = fd;
    s->established = 0;
    s->alpn = 1;
    s->ctx = ctx;
    s->ssl = ssl;

    *out_slot = idx;
    *out_gen = s->gen;
    return 0;
}

// Returns: 1 = established, 0 = timed out (still handshaking), <0 = error
int32_t batuin_tls_handshake_within(
    uint32_t slot,
    uint32_t gen,
    int64_t timeout_ns,
    int32_t *out_alpn
) {
    TlsSlot *s = lookup_slot(slot, gen);
    if (!s || !s->ssl) return -1;
    if (s->established) {
        if (out_alpn) *out_alpn = s->alpn;
        return 1;
    }

    int64_t deadline = timeout_ns >= 0 ? (now_mono_ns() + timeout_ns) : -1;
    for (;;) {
        ERR_clear_error();
        int rc = SSL_connect(s->ssl);
        if (rc == 1) {
            s->established = 1;
            const unsigned char *alpn_data = NULL;
            unsigned int alpn_len = 0;
            SSL_get0_alpn_selected(s->ssl, &alpn_data, &alpn_len);
            if (alpn_data && alpn_len == 2 && memcmp(alpn_data, "h2", 2) == 0) {
                s->alpn = 2;
            } else if (alpn_data && alpn_len == 8 && memcmp(alpn_data, "http/1.1", 8) == 0) {
                s->alpn = 1;
            } else {
                s->alpn = 0;
            }
            if (out_alpn) *out_alpn = s->alpn;
            return 1;
        }
        int err = SSL_get_error(s->ssl, rc);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            int64_t rem = -1;
            if (deadline >= 0) {
                rem = deadline - now_mono_ns();
                if (rem <= 0) return 0;
            }
            int prc = wait_fd(s->fd, err == SSL_ERROR_WANT_WRITE, rem);
            if (prc == 0) return 0;
            if (prc < 0) {
                set_err(s, "poll failed during handshake");
                return -2;
            }
            continue;
        }
        set_err(s, "SSL_connect failed");
        return -3;
    }
}

// Returns: 1 = read ok (0 bytes means clean EOF), 0 = timed out, <0 = error
int32_t batuin_tls_read_within(
    uint32_t slot,
    uint32_t gen,
    uint8_t *buf,
    size_t cap,
    int64_t timeout_ns,
    uint64_t *out_n
) {
    if (!out_n) return -1;
    *out_n = 0;
    TlsSlot *s = lookup_slot(slot, gen);
    if (!s || !s->ssl || !s->established) return -2;
    if (cap == 0) return 1;
    if (!buf) return -1;

    int64_t deadline = timeout_ns >= 0 ? (now_mono_ns() + timeout_ns) : -1;
    for (;;) {
        ERR_clear_error();
        int n = SSL_read(s->ssl, buf, (int)(cap > 0x7fffffffU ? 0x7fffffffU : cap));
        if (n > 0) {
            *out_n = (uint64_t)n;
            return 1;
        }
        int err = SSL_get_error(s->ssl, n);
        if (err == SSL_ERROR_ZERO_RETURN) {
            *out_n = 0;
            return 1;
        }
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            int64_t rem = -1;
            if (deadline >= 0) {
                rem = deadline - now_mono_ns();
                if (rem <= 0) return 0;
            }
            int prc = wait_fd(s->fd, err == SSL_ERROR_WANT_WRITE, rem);
            if (prc == 0) return 0;
            if (prc < 0) {
                set_err(s, "poll failed during read");
                return -3;
            }
            continue;
        }
        // Handle peer EOF without close_notify gracefully when no error queued
        if (err == SSL_ERROR_SYSCALL && errno == 0) {
            *out_n = 0;
            return 1;
        }
        set_err(s, "SSL_read failed");
        return -4;
    }
}

// Returns: 1 = wrote ok, 0 = timed out, <0 = error
int32_t batuin_tls_write_within(
    uint32_t slot,
    uint32_t gen,
    const uint8_t *buf,
    size_t len,
    int64_t timeout_ns,
    uint64_t *out_n
) {
    if (!out_n) return -1;
    *out_n = 0;
    TlsSlot *s = lookup_slot(slot, gen);
    if (!s || !s->ssl || !s->established) return -2;
    if (len == 0) return 1;
    if (!buf) return -1;

    int64_t deadline = timeout_ns >= 0 ? (now_mono_ns() + timeout_ns) : -1;
    for (;;) {
        ERR_clear_error();
        int n = SSL_write(s->ssl, buf, (int)(len > 0x7fffffffU ? 0x7fffffffU : len));
        if (n > 0) {
            *out_n = (uint64_t)n;
            return 1;
        }
        int err = SSL_get_error(s->ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            int64_t rem = -1;
            if (deadline >= 0) {
                rem = deadline - now_mono_ns();
                if (rem <= 0) return 0;
            }
            int prc = wait_fd(s->fd, err == SSL_ERROR_WANT_WRITE, rem);
            if (prc == 0) return 0;
            if (prc < 0) {
                set_err(s, "poll failed during write");
                return -3;
            }
            continue;
        }
        set_err(s, "SSL_write failed");
        return -4;
    }
}

void batuin_tls_close(uint32_t slot, uint32_t gen) {
    TlsSlot *s = lookup_slot(slot, gen);
    if (!s) return;
    if (s->ssl) {
        SSL_shutdown(s->ssl);
        SSL_free(s->ssl);
        s->ssl = NULL;
    }
    if (s->ctx) {
        SSL_CTX_free(s->ctx);
        s->ctx = NULL;
    }
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    s->in_use = 0;
}

void batuin_tls_last_error(
    uint32_t slot,
    uint32_t gen,
    uint8_t *dst,
    size_t cap,
    uint64_t *out_len
) {
    if (!out_len) return;
    TlsSlot *s = lookup_slot(slot, gen);
    const char *msg = (s && s->last_err[0]) ? s->last_err : "openssl tls error";
    size_t n = strlen(msg);
    if (n > cap) n = cap;
    if (n > 0 && dst) memcpy(dst, msg, n);
    *out_len = (uint64_t)n;
}
