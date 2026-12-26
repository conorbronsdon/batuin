/*
 * csrc/batuin_daemon.c — Pure MIT clean-room POSIX daemon, Unix domain socket,
 * PID file, signal handling, stdio line reader, and transparent PTY proxy layer.
 */
#if defined(__APPLE__)
#  ifndef _DARWIN_C_SOURCE
#    define _DARWIN_C_SOURCE 1
#  endif
#else
#  ifndef _XOPEN_SOURCE
#    define _XOPEN_SOURCE 700
#  endif
#  ifndef _DEFAULT_SOURCE
#    define _DEFAULT_SOURCE 1
#  endif
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sodium.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#  include <mach-o/dyld.h>
#endif

static volatile sig_atomic_t g_daemon_stop_flag = 0;
static volatile sig_atomic_t g_pty_winch_flag = 0;

static void daemon_sig_stop(int sig) {
    (void)sig;
    g_daemon_stop_flag = 1;
}

static void daemon_sig_chld(int sig) {
    (void)sig;
    int saved = errno;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
        /* reap */
    }
    errno = saved;
}

static void pty_sig_winch(int sig) {
    (void)sig;
    g_pty_winch_flag = 1;
}

static char *dup_cstr(const uint8_t *s, size_t len) {
    char *buf = (char *)malloc(len + 1);
    if (!buf) return NULL;
    if (len > 0 && s) memcpy(buf, s, len);
    buf[len] = '\0';
    return buf;
}

static void ensure_parent_dirs(const char *path) {
    if (!path || !path[0]) return;
    size_t n = strlen(path);
    char *tmp = (char *)malloc(n + 1);
    if (!tmp) return;
    memcpy(tmp, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0700);
            tmp[i] = '/';
        }
    }
    free(tmp);
}

static char **split_nul_argv(const uint8_t *argv_nul, size_t argv_len, char **out_backing) {
    *out_backing = NULL;
    if (!argv_nul || argv_len == 0) return NULL;

    char *backing = (char *)malloc(argv_len + 2);
    if (!backing) return NULL;
    memcpy(backing, argv_nul, argv_len);
    backing[argv_len] = '\0';
    backing[argv_len + 1] = '\0';

    size_t count = 0;
    size_t i = 0;
    while (i < argv_len) {
        if (backing[i] != '\0') {
            count++;
            while (i < argv_len && backing[i] != '\0') i++;
        }
        while (i < argv_len && backing[i] == '\0') i++;
    }
    if (count == 0) {
        free(backing);
        return NULL;
    }

    char **argv = (char **)calloc(count + 1, sizeof(char *));
    if (!argv) {
        free(backing);
        return NULL;
    }

    size_t idx = 0;
    i = 0;
    while (i < argv_len && idx < count) {
        if (backing[i] != '\0') {
            argv[idx++] = &backing[i];
            while (i < argv_len && backing[i] != '\0') i++;
        }
        while (i < argv_len && backing[i] == '\0') i++;
    }
    argv[idx] = NULL;
    *out_backing = backing;
    return argv;
}

static void set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

/* ---------- Process, Signal & Executable Helpers ---------- */

int64_t batuin_daemon_getpid(void) {
    return (int64_t)getpid();
}

int64_t batuin_daemon_getuid(void) {
    return (int64_t)getuid();
}

int64_t batuin_daemon_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

/*
 * Standard sd_listen_fds validation helper: returns SD_LISTEN_FDS_START (3)
 * when listen_pid == expected_pid and listen_fds >= 1, else -1.
 */
int32_t batuin_daemon_systemd_validate(
    int64_t expected_pid,
    const uint8_t *listen_pid,
    size_t listen_pid_len,
    const uint8_t *listen_fds,
    size_t listen_fds_len
) {
    if (expected_pid <= 0) return -1;
    if (!listen_pid || listen_pid_len == 0 || !listen_fds || listen_fds_len == 0) return -1;

    char *cpid = dup_cstr(listen_pid, listen_pid_len);
    char *cfds = dup_cstr(listen_fds, listen_fds_len);
    if (!cpid || !cfds) {
        free(cpid);
        free(cfds);
        return -1;
    }

    char *endp1 = NULL;
    long long parsed_pid = strtoll(cpid, &endp1, 10);
    int pid_ok = (endp1 != cpid && *endp1 == '\0' && parsed_pid == (long long)expected_pid);

    char *endp2 = NULL;
    long long parsed_fds = strtoll(cfds, &endp2, 10);
    int fds_ok = (endp2 != cfds && *endp2 == '\0' && parsed_fds >= 1);

    free(cpid);
    free(cfds);
    return (pid_ok && fds_ok) ? 3 : -1;
}

/*
 * Systemd socket activation (sd_listen_fds protocol):
 * checks LISTEN_PID == getpid() and LISTEN_FDS >= 1, verifies fd 3 is open,
 * sets FD_CLOEXEC and O_NONBLOCK on fd 3, and returns 3 (or -1 if not present).
 */
int32_t batuin_daemon_systemd_listen_fd(void) {
    const char *env_pid = getenv("LISTEN_PID");
    const char *env_fds = getenv("LISTEN_FDS");
    if (!env_pid || !env_fds) return -1;

    int32_t fd = batuin_daemon_systemd_validate(
        (int64_t)getpid(),
        (const uint8_t *)env_pid,
        strlen(env_pid),
        (const uint8_t *)env_fds,
        strlen(env_fds)
    );
    if (fd < 0) return -1;

    int fd_flags = fcntl(fd, F_GETFD, 0);
    if (fd_flags < 0) return -1;
    (void)fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    return fd;
}

/*
 * Cross-process autostart cooldown guard using an advisory fcntl lock + timestamp file.
 * Returns:
 *   1 = caller won the lock and cooldown elapsed (safe to spawn daemon)
 *   0 = another process holds the lock or cooldown has not elapsed (skip spawn)
 *  -1 = invalid path or I/O error
 */
int32_t batuin_daemon_try_autostart_lock(
    const uint8_t *lock_path,
    size_t lock_len,
    int64_t cooldown_ms
) {
    if (!lock_path || lock_len == 0) return -1;
    char *cpath = dup_cstr(lock_path, lock_len);
    if (!cpath) return -1;
    ensure_parent_dirs(cpath);

    int fd = open(cpath, O_RDWR | O_CREAT, 0600);
    free(cpath);
    if (fd < 0) return -1;
    set_cloexec(fd);

    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    if (fcntl(fd, F_SETLK, &fl) != 0) {
        close(fd);
        return 0;
    }

    int64_t now_ms = batuin_daemon_now_ns() / 1000000LL;
    char buf[64];
    ssize_t n = pread(fd, buf, sizeof(buf) - 1, 0);
    if (n > 0 && cooldown_ms > 0) {
        buf[n] = '\0';
        char *endp = NULL;
        long long prev_ms = strtoll(buf, &endp, 10);
        if (endp != buf && prev_ms > 0 && (now_ms - (int64_t)prev_ms) >= 0 && (now_ms - (int64_t)prev_ms) < cooldown_ms) {
            fl.l_type = F_UNLCK;
            (void)fcntl(fd, F_SETLK, &fl);
            close(fd);
            return 0;
        }
    }

    int wn = snprintf(buf, sizeof(buf), "%lld\n", (long long)now_ms);
    if (wn > 0) {
        if (ftruncate(fd, 0) == 0) {
            ssize_t wrc = pwrite(fd, buf, (size_t)wn, 0);
            (void)wrc;
        }
    }
    fl.l_type = F_UNLCK;
    (void)fcntl(fd, F_SETLK, &fl);
    close(fd);
    return 1;
}

int32_t batuin_daemon_pid_alive(int64_t pid) {
    if (pid <= 0) return 0;
    if (kill((pid_t)pid, 0) == 0) return 1;
    return errno == EPERM ? 1 : 0;
}

int32_t batuin_daemon_kill_sig(int64_t pid, int32_t sig) {
    if (pid <= 0) return -EINVAL;
    if (kill((pid_t)pid, (int)sig) == 0) return 0;
    return -errno;
}

void batuin_daemon_sleep_ms(int64_t ms) {
    if (ms <= 0) return;
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000LL);
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        if (g_daemon_stop_flag) break;
    }
}

void batuin_daemon_install_signals(void) {
    g_daemon_stop_flag = 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = daemon_sig_stop;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    (void)sigaction(SIGPIPE, &sa_ign, NULL);

    struct sigaction sa_chld;
    memset(&sa_chld, 0, sizeof(sa_chld));
    sa_chld.sa_handler = daemon_sig_chld;
    sa_chld.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    sigemptyset(&sa_chld.sa_mask);
    (void)sigaction(SIGCHLD, &sa_chld, NULL);
}

int32_t batuin_daemon_should_stop(void) {
    return g_daemon_stop_flag != 0 ? 1 : 0;
}

void batuin_daemon_reset_stop(void) {
    g_daemon_stop_flag = 0;
}

int32_t batuin_daemon_self_exe(uint8_t *dst, size_t cap, uint64_t *out_len) {
    if (!out_len) return -1;
    *out_len = 0;
    char buf[4096];
    size_t n = 0;
#if defined(__APPLE__)
    uint32_t sz = (uint32_t)sizeof(buf);
    if (_NSGetExecutablePath(buf, &sz) != 0) return -2;
    buf[sizeof(buf) - 1] = '\0';
    n = strlen(buf);
#else
    ssize_t r = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (r <= 0) return -2;
    buf[r] = '\0';
    n = (size_t)r;
#endif
    if (n > cap) n = cap;
    if (n > 0 && dst) memcpy(dst, buf, n);
    *out_len = (uint64_t)n;
    return 0;
}

int64_t batuin_daemon_spawn_bg(
    const uint8_t *argv_nul,
    size_t argv_len,
    const uint8_t *log_path,
    size_t log_len
) {
    char *backing = NULL;
    char **argv = split_nul_argv(argv_nul, argv_len, &backing);
    if (!argv) return -EINVAL;

    char *clog = NULL;
    if (log_path && log_len > 0) {
        clog = dup_cstr(log_path, log_len);
        if (clog) ensure_parent_dirs(clog);
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        free(argv);
        free(backing);
        free(clog);
        return -e;
    }
    if (pid == 0) {
        (void)setsid();
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            if (!clog) {
                (void)dup2(devnull, STDOUT_FILENO);
                (void)dup2(devnull, STDERR_FILENO);
            }
            if (devnull > STDERR_FILENO) close(devnull);
        }
        if (clog) {
            int lfd = open(clog, O_WRONLY | O_CREAT | O_APPEND, 0600);
            if (lfd >= 0) {
                (void)dup2(lfd, STDOUT_FILENO);
                (void)dup2(lfd, STDERR_FILENO);
                if (lfd > STDERR_FILENO) close(lfd);
            }
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    free(argv);
    free(backing);
    free(clog);
    return (int64_t)pid;
}

int32_t batuin_daemon_exec_replace(
    const uint8_t *cwd,
    size_t cwd_len,
    const uint8_t *argv_nul,
    size_t argv_len
) {
    char *backing = NULL;
    char **argv = split_nul_argv(argv_nul, argv_len, &backing);
    if (!argv) return -EINVAL;

    if (cwd && cwd_len > 0) {
        char *ccwd = dup_cstr(cwd, cwd_len);
        if (ccwd) {
            if (chdir(ccwd) != 0) {
                int e = errno;
                free(ccwd);
                free(argv);
                free(backing);
                return -e;
            }
            free(ccwd);
        }
    }

    execvp(argv[0], argv);
    int e = errno;
    free(argv);
    free(backing);
    return -e;
}

/* ---------- PID File Helpers ---------- */

int32_t batuin_daemon_pidfile_write(const uint8_t *path, size_t path_len, int64_t pid) {
    char *cpath = dup_cstr(path, path_len);
    if (!cpath) return -ENOMEM;
    ensure_parent_dirs(cpath);

    int fd = open(cpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        int e = errno;
        free(cpath);
        return -e;
    }
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%lld\n", (long long)pid);
    ssize_t wr = (n > 0) ? write(fd, buf, (size_t)n) : -1;
    (void)fchmod(fd, 0600);
    close(fd);
    free(cpath);
    return wr == n ? 0 : -EIO;
}

int64_t batuin_daemon_pidfile_read(const uint8_t *path, size_t path_len) {
    char *cpath = dup_cstr(path, path_len);
    if (!cpath) return -1;
    int fd = open(cpath, O_RDONLY);
    free(cpath);
    if (fd < 0) return -1;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    char *endp = NULL;
    long long v = strtoll(buf, &endp, 10);
    if (endp == buf || v <= 0) return -1;
    return (int64_t)v;
}

int32_t batuin_daemon_unlink(const uint8_t *path, size_t path_len) {
    char *cpath = dup_cstr(path, path_len);
    if (!cpath) return -ENOMEM;
    int rc = unlink(cpath);
    int e = errno;
    free(cpath);
    if (rc == 0 || e == ENOENT) return 0;
    return -e;
}

int32_t batuin_daemon_file_mtime_size(
    const uint8_t *path,
    size_t path_len,
    int64_t *out_mtime_ns,
    int64_t *out_size
) {
    if (out_mtime_ns) *out_mtime_ns = 0;
    if (out_size) *out_size = 0;
    if (!path || path_len == 0) return -EINVAL;
    char *cpath = dup_cstr(path, path_len);
    if (!cpath) return -ENOMEM;

    struct stat st;
    int rc = stat(cpath, &st);
    int e = errno;
    free(cpath);
    if (rc != 0) {
        return -e;
    }

    int64_t mtime_ns = 0;
#if defined(__APPLE__)
    mtime_ns = (int64_t)st.st_mtimespec.tv_sec * 1000000000LL + (int64_t)st.st_mtimespec.tv_nsec;
#else
    mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + (int64_t)st.st_mtim.tv_nsec;
#endif
    if (out_mtime_ns) *out_mtime_ns = mtime_ns;
    if (out_size) *out_size = (int64_t)st.st_size;
    return 0;
}

int32_t batuin_file_mtime_size(
    const uint8_t *path,
    size_t path_len,
    int64_t *out_mtime_ns,
    int64_t *out_size
) {
    return batuin_daemon_file_mtime_size(path, path_len, out_mtime_ns, out_size);
}

/* ---------- Stdin Helpers (for MCP stdio, threads push, agent hooks) ---------- */

int32_t batuin_daemon_stdin_read_line(uint8_t *dst, size_t cap, uint64_t *out_len) {
    if (!out_len) return -1;
    *out_len = 0;
    size_t pos = 0;
    while (1) {
        uint8_t ch = 0;
        ssize_t r = read(STDIN_FILENO, &ch, 1);
        if (r == 0) {
            *out_len = (uint64_t)pos;
            return pos > 0 ? 1 : 0;
        }
        if (r < 0) {
            if (errno == EINTR) {
                if (g_daemon_stop_flag) {
                    *out_len = (uint64_t)pos;
                    return pos > 0 ? 1 : 0;
                }
                continue;
            }
            return -errno;
        }
        if (ch == '\n') {
            if (pos > 0 && dst && dst[pos - 1] == '\r') pos--;
            *out_len = (uint64_t)pos;
            return 1;
        }
        if (pos < cap && dst) {
            dst[pos++] = ch;
        }
    }
}

int32_t batuin_daemon_stdin_read_all(uint8_t *dst, size_t cap, uint64_t *out_len) {
    if (!out_len) return -1;
    *out_len = 0;
    size_t pos = 0;
    while (pos < cap) {
        ssize_t r = read(STDIN_FILENO, dst + pos, cap - pos);
        if (r == 0) break;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        pos += (size_t)r;
    }
    *out_len = (uint64_t)pos;
    return 0;
}

/* ---------- Unix Domain Socket Server & Client ---------- */

/*
 * Safely binds/connects a Unix socket even when `cpath` exceeds `sun_path` (108 bytes)
 * by temporarily chdir-ing into the parent directory if needed (or using relative path
 * via open(O_DIRECTORY)+fchdir). Actually uses open(".", O_RDONLY) + chdir(parent) + fchdir.
 */
static int fill_sockaddr_un_or_rel(
    const char *cpath,
    struct sockaddr_un *addr,
    int *out_saved_dir_fd
) {
    *out_saved_dir_fd = -1;
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    size_t len = strlen(cpath);
    if (len < sizeof(addr->sun_path)) {
        memcpy(addr->sun_path, cpath, len + 1);
        return 0;
    }
    const char *slash = strrchr(cpath, '/');
    if (!slash || slash == cpath) return -ENAMETOOLONG;
    const char *base = slash + 1;
    size_t blen = strlen(base);
    if (blen == 0 || blen >= sizeof(addr->sun_path)) return -ENAMETOOLONG;

    size_t dlen = (size_t)(slash - cpath);
    char *dir = (char *)malloc(dlen + 1);
    if (!dir) return -ENOMEM;
    memcpy(dir, cpath, dlen);
    dir[dlen] = '\0';

    int saved_fd = open(".", O_RDONLY);
    if (saved_fd < 0) {
        int e = errno;
        free(dir);
        return -e;
    }
    if (chdir(dir) != 0) {
        int e = errno;
        close(saved_fd);
        free(dir);
        return -e;
    }
    free(dir);
    memcpy(addr->sun_path, base, blen + 1);
    *out_saved_dir_fd = saved_fd;
    return 0;
}

static void restore_saved_dir(int saved_dir_fd) {
    if (saved_dir_fd >= 0) {
        int saved_err = errno;
        if (fchdir(saved_dir_fd) != 0) {
            /* best effort */
        }
        close(saved_dir_fd);
        errno = saved_err;
    }
}

int32_t batuin_daemon_unix_listen(const uint8_t *path, size_t path_len, int32_t backlog) {
    if (!path || path_len == 0) return -EINVAL;
    char *cpath = dup_cstr(path, path_len);
    if (!cpath) return -ENOMEM;

    ensure_parent_dirs(cpath);
    (void)unlink(cpath);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        int e = errno;
        free(cpath);
        return -e;
    }
    set_cloexec(fd);

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_un addr;
    int saved_dir_fd = -1;
    int frc = fill_sockaddr_un_or_rel(cpath, &addr, &saved_dir_fd);
    if (frc != 0) {
        close(fd);
        free(cpath);
        return frc;
    }

    int brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    int berr = errno;
    restore_saved_dir(saved_dir_fd);
    if (brc != 0) {
        close(fd);
        free(cpath);
        return -berr;
    }
    (void)chmod(cpath, 0600);

    int bl = backlog > 0 ? backlog : 32;
    if (listen(fd, bl) != 0) {
        int e = errno;
        close(fd);
        (void)unlink(cpath);
        free(cpath);
        return -e;
    }
    free(cpath);
    return (int32_t)fd;
}

/* Returns >=0 accepted fd, -2 on timeout/EINTR, -1 on fatal error. */
int32_t batuin_daemon_unix_accept(int32_t listen_fd, int32_t timeout_ms) {
    if (listen_fd < 0) return -1;
    struct pollfd pfd;
    pfd.fd = listen_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int prc = poll(&pfd, 1, timeout_ms);
    if (prc == 0) return -2;
    if (prc < 0) {
        if (errno == EINTR) return -2;
        return -1;
    }
    if ((pfd.revents & POLLIN) == 0) {
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
        return -2;
    }
    int cfd = accept(listen_fd, NULL, NULL);
    if (cfd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return -2;
        return -1;
    }
    set_cloexec(cfd);
    return (int32_t)cfd;
}

int32_t batuin_daemon_unix_connect(const uint8_t *path, size_t path_len, int32_t timeout_ms) {
    if (!path || path_len == 0) return -EINVAL;
    char *cpath = dup_cstr(path, path_len);
    if (!cpath) return -ENOMEM;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        int e = errno;
        free(cpath);
        return -e;
    }
    set_cloexec(fd);

    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    struct sockaddr_un addr;
    int saved_dir_fd = -1;
    int frc = fill_sockaddr_un_or_rel(cpath, &addr, &saved_dir_fd);
    free(cpath);
    if (frc != 0) {
        close(fd);
        return frc;
    }

    int crc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    int cerr = errno;
    restore_saved_dir(saved_dir_fd);
    if (crc != 0) {
        close(fd);
        return -cerr;
    }
    return (int32_t)fd;
}

/* ---------- Loopback-Only TCP Server & Client (daemon.tcp_port) ---------- */

int32_t batuin_daemon_tcp_listen(uint16_t port, int32_t backlog) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -errno;
    set_cloexec(fd);

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); /* 127.0.0.1 only for security */
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }

    int bl = backlog > 0 ? backlog : 32;
    if (listen(fd, bl) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    return (int32_t)fd;
}

int32_t batuin_daemon_sock_local_port(int32_t fd) {
    if (fd < 0) return -EINVAL;
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        return -errno;
    }
    if (addr.sin_family != AF_INET) return -EAFNOSUPPORT;
    return (int32_t)ntohs(addr.sin_port);
}

int32_t batuin_daemon_tcp_connect(uint16_t port, int32_t timeout_ms) {
    if (port == 0) return -EINVAL;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -errno;
    set_cloexec(fd);

    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); /* 127.0.0.1 only */
    addr.sin_port = htons(port);

    int crc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (crc != 0) {
        if (errno != EINPROGRESS) {
            int e = errno;
            close(fd);
            return -e;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int eff_timeout = timeout_ms > 0 ? timeout_ms : 1000;
        int prc = poll(&pfd, 1, eff_timeout);
        if (prc <= 0) {
            int e = (prc == 0) ? ETIMEDOUT : errno;
            close(fd);
            return -e;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            int e = so_err != 0 ? so_err : errno;
            close(fd);
            return -e;
        }
    }

    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    return (int32_t)fd;
}

int32_t batuin_daemon_fd_write_all(int32_t fd, const uint8_t *buf, size_t len, int32_t timeout_ms) {
    if (fd < 0) return -EBADF;
    if (len == 0) return 0;
    size_t sent = 0;
    int eff_timeout = timeout_ms > 0 ? timeout_ms : 5000;
    while (sent < len) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, eff_timeout);
        if (prc == 0) return -ETIMEDOUT;
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return -EPIPE;
#if defined(MSG_NOSIGNAL)
        ssize_t w = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
#else
        ssize_t w = write(fd, buf + sent, len - sent);
#endif
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -errno;
        }
        if (w == 0) return -EPIPE;
        sent += (size_t)w;
    }
    return 0;
}

/* Returns: 1 = line read, 0 = EOF, -2 = timeout, -1 = error. */
int32_t batuin_daemon_fd_read_line(
    int32_t fd,
    uint8_t *dst,
    size_t cap,
    int32_t timeout_ms,
    uint64_t *out_len
) {
    if (!out_len) return -1;
    *out_len = 0;
    if (fd < 0) return -1;

    size_t pos = 0;
    while (1) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, timeout_ms);
        if (prc == 0) {
            *out_len = (uint64_t)pos;
            return -2;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                if (g_daemon_stop_flag) {
                    *out_len = (uint64_t)pos;
                    return -2;
                }
                continue;
            }
            return -1;
        }
        uint8_t ch = 0;
        ssize_t r = read(fd, &ch, 1);
        if (r == 0) {
            *out_len = (uint64_t)pos;
            return pos > 0 ? 1 : 0;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
        if (ch == '\n') {
            if (pos > 0 && dst && dst[pos - 1] == '\r') pos--;
            *out_len = (uint64_t)pos;
            return 1;
        }
        if (pos < cap && dst) {
            dst[pos++] = ch;
        }
    }
}

int32_t batuin_daemon_fd_close(int32_t fd) {
    if (fd < 0) return 0;
    return close(fd) == 0 ? 0 : -errno;
}

/*
 * Non-destructive MSG_PEEK read of initial bytes on a socket (used to auto-detect
 * HTTP/2 h2c connection preface vs BatUin NDJSON line IPC without consuming bytes).
 * Returns: 1 = bytes peeked (*out_len > 0), 0 = EOF, -2 = timeout, -1 = error.
 */
int32_t batuin_daemon_fd_peek(
    int32_t fd,
    uint8_t *dst,
    size_t cap,
    int32_t timeout_ms,
    uint64_t *out_len
) {
    if (!out_len) return -1;
    *out_len = 0;
    if (fd < 0 || !dst || cap == 0) return -1;

    while (1) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, timeout_ms);
        if (prc == 0) return -2;
        if (prc < 0) {
            if (errno == EINTR) {
                if (g_daemon_stop_flag) return -2;
                continue;
            }
            return -1;
        }
        ssize_t r = recv(fd, dst, cap, MSG_PEEK);
        if (r == 0) return 0;
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
        *out_len = (uint64_t)r;
        return 1;
    }
}

/*
 * Reads exactly `len` bytes from `fd` into `dst` (for binary HTTP/2 framing).
 * Returns: 0 = exact `len` bytes read, 1 = clean EOF before any byte read,
 *         -2 = timeout, -1 = error or truncated EOF.
 */
int32_t batuin_daemon_fd_read_exact(
    int32_t fd,
    uint8_t *dst,
    size_t len,
    int32_t timeout_ms
) {
    if (fd < 0) return -1;
    if (len == 0) return 0;
    if (!dst) return -1;

    size_t got = 0;
    int eff_timeout = timeout_ms > 0 ? timeout_ms : 2000;
    while (got < len) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, eff_timeout);
        if (prc == 0) return -2;
        if (prc < 0) {
            if (errno == EINTR) {
                if (g_daemon_stop_flag) return -2;
                continue;
            }
            return -1;
        }
        ssize_t r = read(fd, dst + got, len - got);
        if (r == 0) {
            return got == 0 ? 1 : -1;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

/* ---------- libsodium XSalsa20-Poly1305 Secretbox (Atuin Sync v1) ---------- */

int32_t batuin_sodium_secretbox_easy(
    uint8_t *out,
    size_t out_cap,
    uint64_t *out_len,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *nonce,
    size_t nonce_len,
    const uint8_t *key,
    size_t key_len
) {
    if (sodium_init() < 0) return -1;
    if (!out || !out_len || !nonce || !key) return -2;
    if (nonce_len != crypto_secretbox_NONCEBYTES) return -3;
    if (key_len != crypto_secretbox_KEYBYTES) return -4;
    if (out_cap < msg_len + crypto_secretbox_MACBYTES) return -5;
    const unsigned char *m = (msg_len > 0 && msg) ? msg : (const unsigned char *)"";
    int rc = crypto_secretbox_easy(out, m, (unsigned long long)msg_len, nonce, key);
    if (rc != 0) return -6;
    *out_len = (uint64_t)(msg_len + crypto_secretbox_MACBYTES);
    return 0;
}

int32_t batuin_sodium_secretbox_open_easy(
    uint8_t *out,
    size_t out_cap,
    uint64_t *out_len,
    const uint8_t *ct,
    size_t ct_len,
    const uint8_t *nonce,
    size_t nonce_len,
    const uint8_t *key,
    size_t key_len
) {
    if (sodium_init() < 0) return -1;
    if (!out_len || !ct || !nonce || !key) return -2;
    if (nonce_len != crypto_secretbox_NONCEBYTES) return -3;
    if (key_len != crypto_secretbox_KEYBYTES) return -4;
    if (ct_len < crypto_secretbox_MACBYTES) return -5;
    size_t need = ct_len - crypto_secretbox_MACBYTES;
    if (out_cap < need) return -6;
    unsigned char dummy = 0;
    unsigned char *dst = (need > 0 && out) ? out : &dummy;
    int rc = crypto_secretbox_open_easy(dst, ct, (unsigned long long)ct_len, nonce, key);
    if (rc != 0) return -7;
    *out_len = (uint64_t)need;
    return 0;
}

/* ---------- PTY Proxy & Command Output Capture ---------- */

static void set_termios_raw(struct termios *t) {
    t->c_iflag &= (tcflag_t)~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    t->c_oflag &= (tcflag_t)~OPOST;
    t->c_lflag &= (tcflag_t)~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t->c_cflag &= (tcflag_t)~(CSIZE | PARENB);
    t->c_cflag |= (tcflag_t)CS8;
    t->c_cc[VMIN] = 1;
    t->c_cc[VTIME] = 0;
}

static void write_best_effort(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (w == 0) break;
        off += (size_t)w;
    }
}

/*
 * Spawns `argv_nul` inside a real POSIX PTY, transparently forwarding stdin/stdout
 * and SIGWINCH, optionally highlighting OSC 18188735 markers, and appending raw
 * PTY output to `capture_path` (if non-empty) so batuin can index command output.
 */
int32_t batuin_daemon_pty_run(
    const uint8_t *argv_nul,
    size_t argv_len,
    const uint8_t *capture_path,
    size_t capture_len,
    int32_t debug_markers,
    int32_t *out_exit_code
) {
    if (out_exit_code) *out_exit_code = 1;
    char *backing = NULL;
    char **argv = split_nul_argv(argv_nul, argv_len, &backing);
    if (!argv) return -EINVAL;

    int master_fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (master_fd < 0) {
        int e = errno;
        free(argv);
        free(backing);
        return -e;
    }
    if (grantpt(master_fd) != 0 || unlockpt(master_fd) != 0) {
        int e = errno;
        close(master_fd);
        free(argv);
        free(backing);
        return -e;
    }
    const char *slave_name = ptsname(master_fd);
    if (!slave_name) {
        int e = errno;
        close(master_fd);
        free(argv);
        free(backing);
        return -e;
    }
    char slave_copy[256];
    strncpy(slave_copy, slave_name, sizeof(slave_copy) - 1);
    slave_copy[sizeof(slave_copy) - 1] = '\0';

    int stdin_is_tty = isatty(STDIN_FILENO);
    struct termios saved_termios;
    int have_termios = 0;
    struct winsize ws;
    int have_ws = 0;
    if (stdin_is_tty) {
        if (tcgetattr(STDIN_FILENO, &saved_termios) == 0) {
            have_termios = 1;
        }
        if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0) {
            have_ws = 1;
            (void)ioctl(master_fd, TIOCSWINSZ, &ws);
        }
    }

    int cap_fd = -1;
    if (capture_path && capture_len > 0) {
        char *ccap = dup_cstr(capture_path, capture_len);
        if (ccap) {
            ensure_parent_dirs(ccap);
            cap_fd = open(ccap, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            free(ccap);
        }
    }

    pid_t child = fork();
    if (child < 0) {
        int e = errno;
        if (cap_fd >= 0) close(cap_fd);
        close(master_fd);
        free(argv);
        free(backing);
        return -e;
    }

    if (child == 0) {
        close(master_fd);
        if (cap_fd >= 0) close(cap_fd);
        (void)setsid();
        int slave_fd = open(slave_copy, O_RDWR);
        if (slave_fd < 0) _exit(126);
#ifdef TIOCSCTTY
        (void)ioctl(slave_fd, TIOCSCTTY, 0);
#endif
        if (have_ws) {
            (void)ioctl(slave_fd, TIOCSWINSZ, &ws);
        }
        (void)dup2(slave_fd, STDIN_FILENO);
        (void)dup2(slave_fd, STDOUT_FILENO);
        (void)dup2(slave_fd, STDERR_FILENO);
        if (slave_fd > STDERR_FILENO) close(slave_fd);

        (void)setenv("ATUIN_PTY_PROXY", "1", 1);
        (void)setenv("BATUIN_PTY_PROXY", "1", 1);
        execvp(argv[0], argv);
        _exit(127);
    }

    free(argv);
    free(backing);

    if (have_termios) {
        struct termios raw = saved_termios;
        set_termios_raw(&raw);
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    }

    struct sigaction sa_winch, old_winch;
    memset(&sa_winch, 0, sizeof(sa_winch));
    sa_winch.sa_handler = pty_sig_winch;
    sigemptyset(&sa_winch.sa_mask);
    g_pty_winch_flag = 0;
    (void)sigaction(SIGWINCH, &sa_winch, &old_winch);

    int stdin_open = 1;
    uint8_t buf[4096];
    while (1) {
        if (g_pty_winch_flag) {
            g_pty_winch_flag = 0;
            if (stdin_is_tty && ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0) {
                (void)ioctl(master_fd, TIOCSWINSZ, &ws);
            }
        }

        struct pollfd fds[2];
        nfds_t nfds = 0;
        fds[nfds].fd = master_fd;
        fds[nfds].events = POLLIN;
        fds[nfds].revents = 0;
        nfds++;

        int stdin_idx = -1;
        if (stdin_open) {
            stdin_idx = (int)nfds;
            fds[nfds].fd = STDIN_FILENO;
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            nfds++;
        }

        int prc = poll(fds, nfds, 100);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) {
            int st = 0;
            if (waitpid(child, &st, WNOHANG) == child) {
                if (out_exit_code) {
                    *out_exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
                }
                child = -1;
                break;
            }
            continue;
        }

        if (fds[0].revents & (POLLIN | POLLHUP)) {
            ssize_t n = read(master_fd, buf, sizeof(buf));
            if (n <= 0) break;
            if (cap_fd >= 0) write_best_effort(cap_fd, buf, (size_t)n);
            if (debug_markers) {
                /* Highlight OSC 18188735 markers visually when debugging */
                const char *needle = "\x1b]18188735;";
                size_t nlen = strlen(needle);
                size_t pos = 0;
                while (pos < (size_t)n) {
                    if (pos + nlen <= (size_t)n && memcmp(buf + pos, needle, nlen) == 0) {
                        const char *tag = "[OSC:18188735]";
                        write_best_effort(STDOUT_FILENO, (const uint8_t *)tag, strlen(tag));
                    }
                    write_best_effort(STDOUT_FILENO, buf + pos, 1);
                    pos++;
                }
            } else {
                write_best_effort(STDOUT_FILENO, buf, (size_t)n);
            }
        }
        if (fds[0].revents & (POLLERR | POLLNVAL)) break;

        if (stdin_idx >= 0 && (fds[stdin_idx].revents & POLLIN)) {
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n <= 0) {
                stdin_open = 0;
            } else {
                write_best_effort(master_fd, buf, (size_t)n);
            }
        }
        if (stdin_idx >= 0 && (fds[stdin_idx].revents & (POLLHUP | POLLERR | POLLNVAL))) {
            stdin_open = 0;
        }
    }

    (void)sigaction(SIGWINCH, &old_winch, NULL);
    if (have_termios) {
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &saved_termios);
    }
    close(master_fd);
    if (cap_fd >= 0) close(cap_fd);

    if (child > 0) {
        int st = 0;
        while (waitpid(child, &st, 0) < 0 && errno == EINTR) {}
        if (out_exit_code) {
            *out_exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
        }
    }
    return 0;
}

typedef struct BatuinPtySession {
    int master_fd;
    pid_t child;
    int stdin_is_tty;
    int have_termios;
    struct termios saved_termios;
    int have_ws;
    struct sigaction old_winch;
    int stdin_open;
    int debug_markers;
    int exited;
    int exit_code;
} BatuinPtySession;

static void pty_write_stdout_maybe_debug(const uint8_t *buf, size_t n, int debug_markers) {
    if (n == 0) return;
    if (debug_markers) {
        const char *needle = "\x1b]18188735;";
        size_t nlen = strlen(needle);
        size_t pos = 0;
        while (pos < n) {
            if (pos + nlen <= n && memcmp(buf + pos, needle, nlen) == 0) {
                const char *tag = "[OSC:18188735]";
                write_best_effort(STDOUT_FILENO, (const uint8_t *)tag, strlen(tag));
            }
            write_best_effort(STDOUT_FILENO, buf + pos, 1);
            pos++;
        }
    } else {
        write_best_effort(STDOUT_FILENO, buf, n);
    }
}

void *batuin_daemon_pty_start(
    const uint8_t *argv_nul,
    size_t argv_len,
    int32_t debug_markers,
    int32_t *out_rc
) {
    if (out_rc) *out_rc = 0;
    char *backing = NULL;
    char **argv = split_nul_argv(argv_nul, argv_len, &backing);
    if (!argv) {
        if (out_rc) *out_rc = -EINVAL;
        return NULL;
    }

    int master_fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (master_fd < 0) {
        if (out_rc) *out_rc = -errno;
        free(argv);
        free(backing);
        return NULL;
    }
    if (grantpt(master_fd) != 0 || unlockpt(master_fd) != 0) {
        if (out_rc) *out_rc = -errno;
        close(master_fd);
        free(argv);
        free(backing);
        return NULL;
    }
    const char *slave_name = ptsname(master_fd);
    if (!slave_name) {
        if (out_rc) *out_rc = -errno;
        close(master_fd);
        free(argv);
        free(backing);
        return NULL;
    }
    char slave_copy[256];
    strncpy(slave_copy, slave_name, sizeof(slave_copy) - 1);
    slave_copy[sizeof(slave_copy) - 1] = '\0';

    BatuinPtySession *sess = (BatuinPtySession *)calloc(1, sizeof(BatuinPtySession));
    if (!sess) {
        if (out_rc) *out_rc = -ENOMEM;
        close(master_fd);
        free(argv);
        free(backing);
        return NULL;
    }
    sess->master_fd = master_fd;
    sess->child = -1;
    sess->stdin_is_tty = isatty(STDIN_FILENO);
    sess->stdin_open = 1;
    sess->debug_markers = debug_markers != 0 ? 1 : 0;
    sess->exit_code = 1;

    struct winsize ws;
    if (sess->stdin_is_tty) {
        if (tcgetattr(STDIN_FILENO, &sess->saved_termios) == 0) {
            sess->have_termios = 1;
        }
        if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0) {
            sess->have_ws = 1;
            (void)ioctl(master_fd, TIOCSWINSZ, &ws);
        }
    }

    pid_t child = fork();
    if (child < 0) {
        if (out_rc) *out_rc = -errno;
        close(master_fd);
        free(sess);
        free(argv);
        free(backing);
        return NULL;
    }

    if (child == 0) {
        close(master_fd);
        (void)setsid();
        int slave_fd = open(slave_copy, O_RDWR);
        if (slave_fd < 0) _exit(126);
#ifdef TIOCSCTTY
        (void)ioctl(slave_fd, TIOCSCTTY, 0);
#endif
        if (sess->have_ws) {
            (void)ioctl(slave_fd, TIOCSWINSZ, &ws);
        }
        (void)dup2(slave_fd, STDIN_FILENO);
        (void)dup2(slave_fd, STDOUT_FILENO);
        (void)dup2(slave_fd, STDERR_FILENO);
        if (slave_fd > STDERR_FILENO) close(slave_fd);

        (void)setenv("ATUIN_PTY_PROXY", "1", 1);
        (void)setenv("BATUIN_PTY_PROXY", "1", 1);
        execvp(argv[0], argv);
        _exit(127);
    }

    free(argv);
    free(backing);
    sess->child = child;

    if (sess->have_termios) {
        struct termios raw = sess->saved_termios;
        set_termios_raw(&raw);
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &raw);
    }

    struct sigaction sa_winch;
    memset(&sa_winch, 0, sizeof(sa_winch));
    sa_winch.sa_handler = pty_sig_winch;
    sigemptyset(&sa_winch.sa_mask);
    g_pty_winch_flag = 0;
    (void)sigaction(SIGWINCH, &sa_winch, &sess->old_winch);

    return (void *)sess;
}

/*
 * Advances the streaming PTY proxy by one poll step.
 * Forwards stdin -> child PTY and child PTY -> stdout in real time, copying read
 * bytes into `out_buf` so the Blood caller can parse OSC 18188735 markers and
 * index completed commands into output.db while the shell is still running.
 *
 * Returns:
 *   1 = chunk read from PTY into out_buf (*out_len > 0)
 *   0 = timeout / stdin forwarded only (shell still running)
 *   2 = child exited / PTY EOF
 *  -1 = invalid handle or error
 */
int32_t batuin_daemon_pty_step(
    void *handle,
    uint8_t *out_buf,
    size_t out_cap,
    int32_t timeout_ms,
    uint64_t *out_len
) {
    if (out_len) *out_len = 0;
    if (!handle) return -1;
    BatuinPtySession *sess = (BatuinPtySession *)handle;
    if (sess->exited) return 2;

    if (g_pty_winch_flag) {
        g_pty_winch_flag = 0;
        struct winsize ws;
        if (sess->stdin_is_tty && ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0) {
            (void)ioctl(sess->master_fd, TIOCSWINSZ, &ws);
        }
    }

    struct pollfd fds[2];
    nfds_t nfds = 0;
    fds[nfds].fd = sess->master_fd;
    fds[nfds].events = POLLIN;
    fds[nfds].revents = 0;
    nfds++;

    int stdin_idx = -1;
    if (sess->stdin_open) {
        stdin_idx = (int)nfds;
        fds[nfds].fd = STDIN_FILENO;
        fds[nfds].events = POLLIN;
        fds[nfds].revents = 0;
        nfds++;
    }

    int eff_timeout = timeout_ms > 0 ? timeout_ms : 50;
    int prc = poll(fds, nfds, eff_timeout);
    if (prc < 0) {
        if (errno == EINTR) return 0;
        sess->exited = 1;
        return 2;
    }

    if (prc == 0) {
        if (sess->child > 0) {
            int st = 0;
            if (waitpid(sess->child, &st, WNOHANG) == sess->child) {
                sess->exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
                sess->child = -1;
                /* Drain any immediately readable trailing bytes before reporting exit */
                struct pollfd mp;
                mp.fd = sess->master_fd;
                mp.events = POLLIN;
                mp.revents = 0;
                if (poll(&mp, 1, 0) > 0 && (mp.revents & POLLIN)) {
                    size_t req = out_cap > 0 && out_cap < 4096 ? out_cap : 4096;
                    uint8_t local_buf[4096];
                    uint8_t *dst = (out_buf && out_cap > 0) ? out_buf : local_buf;
                    ssize_t n = read(sess->master_fd, dst, req);
                    if (n > 0) {
                        pty_write_stdout_maybe_debug(dst, (size_t)n, sess->debug_markers);
                        if (out_len) *out_len = (uint64_t)n;
                        return 1;
                    }
                }
                sess->exited = 1;
                return 2;
            }
        }
        return 0;
    }

    if (stdin_idx >= 0 && (fds[stdin_idx].revents & POLLIN)) {
        uint8_t inbuf[4096];
        ssize_t n = read(STDIN_FILENO, inbuf, sizeof(inbuf));
        if (n <= 0) {
            sess->stdin_open = 0;
        } else {
            write_best_effort(sess->master_fd, inbuf, (size_t)n);
        }
    }
    if (stdin_idx >= 0 && (fds[stdin_idx].revents & (POLLHUP | POLLERR | POLLNVAL))) {
        sess->stdin_open = 0;
    }

    if (fds[0].revents & (POLLIN | POLLHUP)) {
        size_t req = out_cap > 0 && out_cap < 4096 ? out_cap : 4096;
        uint8_t local_buf[4096];
        uint8_t *dst = (out_buf && out_cap > 0) ? out_buf : local_buf;
        ssize_t n = read(sess->master_fd, dst, req);
        if (n <= 0) {
            sess->exited = 1;
            return 2;
        }
        pty_write_stdout_maybe_debug(dst, (size_t)n, sess->debug_markers);
        if (out_len) *out_len = (uint64_t)n;
        return 1;
    }
    if (fds[0].revents & (POLLERR | POLLNVAL)) {
        sess->exited = 1;
        return 2;
    }
    return 0;
}

int32_t batuin_daemon_pty_finish(void *handle, int32_t *out_exit_code) {
    if (!handle) {
        if (out_exit_code) *out_exit_code = 1;
        return -EINVAL;
    }
    BatuinPtySession *sess = (BatuinPtySession *)handle;
    (void)sigaction(SIGWINCH, &sess->old_winch, NULL);
    if (sess->have_termios) {
        (void)tcsetattr(STDIN_FILENO, TCSANOW, &sess->saved_termios);
    }
    if (sess->master_fd >= 0) {
        close(sess->master_fd);
        sess->master_fd = -1;
    }
    if (sess->child > 0) {
        int st = 0;
        while (waitpid(sess->child, &st, 0) < 0 && errno == EINTR) {}
        sess->exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
        sess->child = -1;
    }
    if (out_exit_code) *out_exit_code = sess->exit_code;
    free(sess);
    return 0;
}

/*
 * Executes a shell command via `/bin/sh -c <cmd>` with combined stdout/stderr capture.
 * Used by `batuin output capture` and integration tests.
 */
int32_t batuin_daemon_run_capture(
    const uint8_t *cmd,
    size_t cmd_len,
    uint8_t *out_buf,
    size_t out_cap,
    uint64_t *out_len,
    int32_t *out_exit_code
) {
    if (!out_len || !out_exit_code) return -EINVAL;
    *out_len = 0;
    *out_exit_code = 1;

    char *ccmd = dup_cstr(cmd, cmd_len);
    if (!ccmd) return -ENOMEM;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        int e = errno;
        free(ccmd);
        return -e;
    }

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        close(pipefd[0]);
        close(pipefd[1]);
        free(ccmd);
        return -e;
    }

    if (pid == 0) {
        close(pipefd[0]);
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        execl("/bin/sh", "sh", "-c", ccmd, (char *)NULL);
        _exit(127);
    }

    close(pipefd[1]);
    free(ccmd);

    size_t total = 0;
    uint8_t discard[1024];
    while (1) {
        if (out_buf && total < out_cap) {
            ssize_t r = read(pipefd[0], out_buf + total, out_cap - total);
            if (r == 0) break;
            if (r < 0) {
                if (errno == EINTR) continue;
                break;
            }
            total += (size_t)r;
        } else {
            ssize_t r = read(pipefd[0], discard, sizeof(discard));
            if (r <= 0) {
                if (r < 0 && errno == EINTR) continue;
                break;
            }
        }
    }
    close(pipefd[0]);

    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    *out_len = (uint64_t)total;
    *out_exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
    return 0;
}
