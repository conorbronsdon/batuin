#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pwd.h>
#include <time.h>
#include <regex.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>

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

int32_t batuin_sys_regex_match(
    const uint8_t *pat, size_t pat_len,
    const uint8_t *text, size_t text_len,
    int32_t icase
) {
    if (!pat || pat_len == 0) return 0;
    char *p = (char *)malloc(pat_len + 1);
    if (!p) return -2;
    memcpy(p, pat, pat_len);
    p[pat_len] = '\0';

    char *t = (char *)malloc(text_len + 1);
    if (!t) {
        free(p);
        return -2;
    }
    if (text_len > 0 && text) memcpy(t, text, text_len);
    t[text_len] = '\0';

    regex_t re;
    int flags = REG_EXTENDED | REG_NOSUB | (icase ? REG_ICASE : 0);
    int rc = regcomp(&re, p, flags);
    free(p);
    if (rc != 0) {
        free(t);
        return -1;
    }
    int m = regexec(&re, t, 0, NULL, 0);
    regfree(&re);
    free(t);
    return (m == 0) ? 1 : 0;
}

int32_t batuin_sys_regex_valid(const uint8_t *pat, size_t pat_len) {
    if (!pat || pat_len == 0) return 0;
    char *p = (char *)malloc(pat_len + 1);
    if (!p) return 0;
    memcpy(p, pat, pat_len);
    p[pat_len] = '\0';

    regex_t re;
    int rc = regcomp(&re, p, REG_EXTENDED | REG_NOSUB);
    free(p);
    if (rc != 0) return 0;
    regfree(&re);
    return 1;
}

int32_t batuin_sys_write_tty(const uint8_t *data, size_t len) {
    if (!data || len == 0) return 0;
    int fd = open("/dev/tty", O_WRONLY | O_NOCTTY);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) {
            close(fd);
            return -2;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int run_pipe_stdin_cmd(char *const argv[], const uint8_t *data, size_t len) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[1]);
        dup2(pipefd[0], STDIN_FILENO);
        close(pipefd[0]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    close(pipefd[0]);
    struct sigaction sa_ign, sa_old;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    int sig_ok = (sigaction(SIGPIPE, &sa_ign, &sa_old) == 0);

    size_t off = 0;
    int write_err = 0;
    while (off < len) {
        ssize_t w = write(pipefd[1], data + off, len - off);
        if (w <= 0) {
            write_err = 1;
            break;
        }
        off += (size_t)w;
    }
    close(pipefd[1]);
    if (sig_ok) sigaction(SIGPIPE, &sa_old, NULL);

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (write_err) return -1;
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return 0;
    return -1;
}

/*
 * Copies UTF-8 text to the native OS clipboard via wl-copy / xclip / xsel / pbcopy.
 * Returns 0 on success, -1 if no native clipboard tool succeeded.
 */
int32_t batuin_sys_copy_clipboard(const uint8_t *data, size_t len) {
    if (len > 0 && !data) return -1;
#ifdef __APPLE__
    {
        char *argv_pb[] = { "pbcopy", NULL };
        if (run_pipe_stdin_cmd(argv_pb, data, len) == 0) return 0;
    }
#else
    const char *wl = getenv("WAYLAND_DISPLAY");
    if (wl && wl[0]) {
        char *argv_wl[] = { "wl-copy", NULL };
        if (run_pipe_stdin_cmd(argv_wl, data, len) == 0) return 0;
    }
    const char *disp = getenv("DISPLAY");
    if (disp && disp[0]) {
        char *argv_xclip[] = { "xclip", "-selection", "clipboard", NULL };
        if (run_pipe_stdin_cmd(argv_xclip, data, len) == 0) return 0;
        char *argv_xsel[] = { "xsel", "--clipboard", "--input", NULL };
        if (run_pipe_stdin_cmd(argv_xsel, data, len) == 0) return 0;
    }
#endif
    return -1;
}

/*
 * Best-effort non-blocking browser opener matching Atuin hub.rs:
 * Skips when SSH_CONNECTION or SSH_TTY is set, or when no GUI display is present on Linux.
 * Returns 1 if spawned, 0 if skipped/failed.
 */
int32_t batuin_sys_open_browser(const uint8_t *url, size_t url_len) {
    if (!url || url_len == 0) return 0;
    const char *ssh_conn = getenv("SSH_CONNECTION");
    const char *ssh_tty = getenv("SSH_TTY");
    if ((ssh_conn && ssh_conn[0]) || (ssh_tty && ssh_tty[0])) return 0;

    const char *prog = NULL;
#ifdef __APPLE__
    prog = "open";
#else
    const char *disp = getenv("DISPLAY");
    const char *wl = getenv("WAYLAND_DISPLAY");
    if ((disp && disp[0]) || (wl && wl[0])) {
        prog = "xdg-open";
    }
#endif
    if (!prog) return 0;

    char *u = (char *)malloc(url_len + 1);
    if (!u) return 0;
    memcpy(u, url, url_len);
    u[url_len] = '\0';

    /* Double-fork so the launcher never lingers as a zombie while polling Hub auth. */
    pid_t pid = fork();
    if (pid < 0) {
        free(u);
        return 0;
    }
    if (pid == 0) {
        pid_t pid2 = fork();
        if (pid2 == 0) {
            int devnull = open("/dev/null", O_RDWR);
            if (devnull >= 0) {
                dup2(devnull, STDIN_FILENO);
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
            char *argv[] = { (char *)prog, u, NULL };
            execvp(prog, argv);
            _exit(127);
        }
        _exit(0);
    }
    int status = 0;
    (void)waitpid(pid, &status, 0);
    free(u);
    return 1;
}
