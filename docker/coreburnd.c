/*
 * coreburnd -- Fenwick Systems legacy field-logging daemon, veteran
 * tier. Canary and PIE are both on now, on top of the NX this whole
 * ladder has had since the beginner tier. The old ECHO overflow is
 * still physically present (same bug, same offset) -- try the
 * beginner tier's own payload against it and the canary catches it
 * at the epilogue (`*** stack smashing detected ***`). That's not a
 * bug, that's the point: canary alone is a real mitigation against a
 * PLAIN overflow.
 *
 * It does nothing at all against this tier's actual primitive: the
 * same format-string bug the intermediate tier introduced, but now
 * used for BOTH an arbitrary READ (leak a pointer into this PIE
 * binary's own code, to compute its randomized load base) AND an
 * arbitrary WRITE (%hn, targeting a specific global flag at a
 * now-computable address). The write never touches a stack buffer or
 * a return address at all, so the canary -- which only ever gets
 * checked when a buffer-based overflow reaches a function's epilogue
 * -- never even enters the picture. Read defeats PIE; write doesn't
 * care about canary. That combination is this tier's whole lesson.
 *
 * NOTE <len>\n<data>  -- dprintf(data) again, no arguments supplied.
 *   Read: a volatile local holding &vuln_note (a PIE-relative, ASLR'd
 *   address) sits on the stack right before the call, same discovery
 *   method as the intermediate tier's sentinel (scan %N$p for it).
 *   Write: inject an 8-byte target address as the first 8 bytes of
 *   your own payload, then reference that same position with
 *   "%<width>d%<N>$hn" to write a controlled 16-bit value there.
 *
 * PROVE <hex>     -- submit the leaked &vuln_note value for flag 3.
 * ECHO <len>\n<data> -- the original stack overflow. Still here,
 *   still at the same offset, now caught by the canary on return.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#define PORT 7604
#define UNLOCK_MAGIC 0xC0DE

static const char *DEBUG_BUILD_TAG = "DBG_BUILD=HLC{XXXXXXXXXX}";

static char CTF_SECRET[256];
static char BOX_ID[128] = "coreburn-veteran-infoleak";
static char FLAG_PREFIX[16] = "HLC";
static int g_client_fd = -1;

/* The format-string write primitive's target. Flipping this to
 * UNLOCK_MAGIC via %hn is this tier's actual "hijack control flow" --
 * no ROP chain needed once you can write an arbitrary 16-bit value to
 * an arbitrary (leaked-PIE-relative) address. */
static volatile unsigned short g_unlock = 0;

static void hlc_flag(int n, char *out, size_t outsz) {
    unsigned char *digest;
    unsigned int len;
    char msg[160];
    snprintf(msg, sizeof(msg), "%s:%d", BOX_ID, n);
    digest = HMAC(EVP_sha256(), CTF_SECRET, (int)strlen(CTF_SECRET),
                  (unsigned char *)msg, strlen(msg), NULL, &len);
    char hex[65];
    for (unsigned int i = 0; i < len; i++) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[len * 2] = '\0';
    snprintf(out, outsz, "%s{%.10s}", FLAG_PREFIX, hex);
}

static void send_line(int fd, const char *s) { write(fd, s, strlen(s)); }

/* VULN: format-string arbitrary read+write. `data` becomes dprintf's
 * own format string -- no arguments of its own are ever supplied, so
 * every %p/%n pulls from (or writes through) whatever the ABI left
 * in the registers/stack slots real varargs would have occupied,
 * including bytes from this very buffer once the scan walks far
 * enough to reach it (same mechanic as the intermediate tier). */
static void vuln_note(int fd, const char *data, size_t len) {
    char buf[300];
    size_t n = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
    memcpy(buf, data, n);
    buf[n] = '\0';
    volatile void *self_leak = (void *)&vuln_note; /* volatile: forces a real
        stack store -- an unread local is dead-store-eliminated even at -O0 */
    (void)self_leak;
    send_line(fd, "note: ");
    dprintf(fd, buf); /* VULN: attacker-controlled format string */
    send_line(fd, "\n");
}

/* The original fixed-64-byte stack buffer overflow, unchanged since
 * the beginner tier. Canary is on this build now -- a plain overflow
 * here gets caught at the epilogue, same as it would on any real
 * hardened service. Not this tier's intended path. */
static void vuln_echo(const char *data, size_t len) {
    char name[64];
    memcpy(name, data, len); /* VULN: len is attacker-controlled, no bound check */
    send_line(g_client_fd, "echo: ");
    write(g_client_fd, name, len < 64 ? len : 64);
    send_line(g_client_fd, "\n");
}

static int readn(int fd, char *out, size_t want) {
    size_t got = 0;
    while (got < want) {
        ssize_t n = read(fd, out + got, want - got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static ssize_t read_until(int fd, char *out, size_t cap, char stop) {
    size_t i = 0;
    while (i + 1 < cap) {
        ssize_t n = read(fd, out + i, 1);
        if (n <= 0) return -1;
        i++;
        if (out[i - 1] == stop) break;
    }
    out[i] = '\0';
    return (ssize_t)i;
}

static void handle_client(int fd) {
    g_client_fd = fd;

    char f1[64];
    hlc_flag(1, f1, sizeof(f1));

    char banner[896];
    snprintf(banner, sizeof(banner),
        "=== FENWICK SYSTEMS coreburnd (veteran/infoleak build) ===\n"
        "Recon flag: %s\n"
        "NX + canary + PIE on this build. Challenge binary: GET /coreburnd on the file port.\n"
        "Commands: HELP, NOTE <len>\\n<len raw bytes>, PROVE <hex>, ECHO <len>\\n<len raw bytes>\n",
        f1);
    send_line(fd, banner);

    char line[128];
    static char payload[8192];
    for (;;) {
        ssize_t n = read_until(fd, line, sizeof(line), '\n');
        if (n <= 0) break;
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r')) line[--n] = '\0';

        if (strncmp(line, "HELP", 4) == 0) {
            send_line(fd, "NOTE <len> followed by exactly <len> raw bytes -- that data becomes dprintf's\n"
                          "OWN format string, no args of your own ever supplied. %p reads; a correctly\n"
                          "positioned %n writes through whatever pointer you've planted in your own\n"
                          "payload bytes and can reach via %N$.\n"
                          "PROVE <hex> -- submit the leaked &vuln_note value (a PIE-relative address) for flag 3.\n"
                          "ECHO <len> followed by exactly <len> raw bytes (the original overflow -- canary\n"
                          "catches a naive attempt on this build).\n");
        } else if (strncmp(line, "PROVE ", 6) == 0) {
            unsigned long long got = strtoull(line + 6, NULL, 16);
            unsigned long long want = (unsigned long long)(uintptr_t)(void *)&vuln_note;
            if (got == want) {
                char f3[64];
                hlc_flag(3, f3, sizeof(f3));
                char msg[128];
                snprintf(msg, sizeof(msg), "CHECKPOINT: PIE leak confirmed. Flag 3: %s\n", f3);
                send_line(fd, msg);
            } else {
                send_line(fd, "ERR that's not &vuln_note on this run\n");
            }
        } else if (strncmp(line, "NOTE ", 5) == 0) {
            long want = atol(line + 5);
            if (want <= 0 || (size_t)want > sizeof(payload)) { send_line(fd, "ERR bad length\n"); continue; }
            if (readn(fd, payload, (size_t)want) < 0) break;
            vuln_note(fd, payload, (size_t)want);
            if (g_unlock == UNLOCK_MAGIC) {
                char f4[64];
                hlc_flag(4, f4, sizeof(f4));
                char msg[256];
                int ml = snprintf(msg, sizeof(msg),
                    "UNLOCK confirmed (control flow hijacked via format-string write). Flag 4: %s\n"
                    "Spawning a shell on this connection...\n", f4);
                write(fd, msg, ml);
                char cmd[64];
                snprintf(cmd, sizeof(cmd), "/bin/sh -i <&%d >&%d 2>&%d", fd, fd, fd);
                system(cmd);
                close(fd);
                _exit(0);
            }
        } else if (strncmp(line, "ECHO ", 5) == 0) {
            long want = atol(line + 5);
            if (want <= 0 || (size_t)want > sizeof(payload)) { send_line(fd, "ERR bad length\n"); continue; }
            if (readn(fd, payload, (size_t)want) < 0) break;
            vuln_echo(payload, (size_t)want);
        } else {
            send_line(fd, "ERR unknown command\n");
        }
    }
    close(fd);
}

int main(void) {
    const char *secret = getenv("CTF_SECRET");
    if (!secret) { fprintf(stderr, "CTF_SECRET must be set\n"); return 1; }
    snprintf(CTF_SECRET, sizeof(CTF_SECRET), "%s", secret);
    const char *prefix = getenv("FLAG_PREFIX");
    if (prefix) snprintf(FLAG_PREFIX, sizeof(FLAG_PREFIX), "%s", prefix);
    fprintf(stderr, "build tag: %s\n", DEBUG_BUILD_TAG);

    signal(SIGCHLD, SIG_IGN);

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(PORT);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(srv, 16) < 0) { perror("listen"); return 1; }

    fprintf(stderr, "coreburnd listening on :%d\n", PORT);
    for (;;) {
        int fd = accept(srv, NULL, NULL);
        if (fd < 0) continue;
        pid_t pid = fork();
        if (pid == 0) {
            close(srv);
            handle_client(fd);
            _exit(0);
        }
        close(fd);
    }
    return 0;
}
