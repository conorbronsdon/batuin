#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>

int64_t batuin_sys_wall_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

int64_t batuin_sys_local_utc_offset_secs(int64_t epoch_secs) {
    time_t t = (time_t)epoch_secs;
    struct tm lt;
    struct tm gt;
    if (!localtime_r(&t, &lt)) return 0;
    if (!gmtime_r(&t, &gt)) return 0;
    // Compute offset in seconds using calendar difference
    int day_diff = lt.tm_yday - gt.tm_yday;
    if (lt.tm_year > gt.tm_year) day_diff = 1;
    else if (lt.tm_year < gt.tm_year) day_diff = -1;
    int64_t l_sec = (int64_t)lt.tm_hour * 3600 + (int64_t)lt.tm_min * 60 + (int64_t)lt.tm_sec;
    int64_t g_sec = (int64_t)gt.tm_hour * 3600 + (int64_t)gt.tm_min * 60 + (int64_t)gt.tm_sec;
    return (int64_t)day_diff * 86400 + (l_sec - g_sec);
}

int32_t batuin_sys_hostname(uint8_t *dst, size_t cap, uint64_t *out_len) {
    if (!out_len) return -1;
    char buf[256];
    if (gethostname(buf, sizeof(buf)) != 0) {
        const char *fb = "localhost";
        size_t n = strlen(fb);
        if (n > cap) n = cap;
        if (n > 0 && dst) memcpy(dst, fb, n);
        *out_len = (uint64_t)n;
        return 0;
    }
    buf[sizeof(buf) - 1] = '\0';
    size_t n = strlen(buf);
    if (n > cap) n = cap;
    if (n > 0 && dst) memcpy(dst, buf, n);
    *out_len = (uint64_t)n;
    return 0;
}

int32_t batuin_sys_username(uint8_t *dst, size_t cap, uint64_t *out_len) {
    if (!out_len) return -1;
    const char *u = getenv("USER");
    if (!u || !u[0]) {
        struct passwd *pw = getpwuid(geteuid());
        if (pw && pw->pw_name) u = pw->pw_name;
    }
    if (!u || !u[0]) u = "unknown";
    size_t n = strlen(u);
    if (n > cap) n = cap;
    if (n > 0 && dst) memcpy(dst, u, n);
    *out_len = (uint64_t)n;
    return 0;
}

int32_t batuin_sys_cwd(uint8_t *dst, size_t cap, uint64_t *out_len) {
    if (!out_len) return -1;
    char buf[4096];
    if (!getcwd(buf, sizeof(buf))) {
        *out_len = 0;
        return -1;
    }
    size_t n = strlen(buf);
    if (n > cap) n = cap;
    if (n > 0 && dst) memcpy(dst, buf, n);
    *out_len = (uint64_t)n;
    return 0;
}

int32_t batuin_sys_chmod_0600(const uint8_t *path, size_t path_len) {
    char *p = (char *)malloc(path_len + 1);
    if (!p) return -1;
    if (path_len > 0 && path) memcpy(p, path, path_len);
    p[path_len] = '\0';
    int rc = chmod(p, 0600);
    free(p);
    return rc == 0 ? 0 : -2;
}

int32_t batuin_sys_isatty_stdin(void) {
    return isatty(0) ? 1 : 0;
}

int32_t batuin_sys_isatty_stdout(void) {
    return isatty(1) ? 1 : 0;
}
