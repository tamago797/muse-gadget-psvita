#include "muse_platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static muse_rng_fn g_rng_fn = NULL;
static void *g_rng_ctx = NULL;

void muse_rng_set_source(muse_rng_fn fn, void *ctx) {
    g_rng_fn = fn;
    g_rng_ctx = ctx;
}

#ifdef __vita__
#include <psp2/kernel/rng.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/rtc.h>

int muse_rng_bytes(uint8_t *out, size_t len) {
    if (g_rng_fn) return g_rng_fn(g_rng_ctx, out, len);
    return sceKernelGetRandomNumber(out, len) == 0 ? 0 : -1;
}
uint64_t muse_now_ms(void) {
    return (uint64_t)sceKernelGetSystemTimeWide() / 1000;
}
int64_t muse_now_unix(void) {
    SceDateTime dt;
    if (sceRtcGetCurrentClockLocalTime(&dt) < 0) return 0;
    /* Local time fields; treat as UTC for token-age purposes only.
     * TLS cert validation is done by mbedtls against its own clock
     * source (see muse_tls_vita.c). */
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = dt.year - 1900;
    tmv.tm_mon = dt.month - 1;
    tmv.tm_mday = dt.day;
    tmv.tm_hour = dt.hour;
    tmv.tm_min = dt.minute;
    tmv.tm_sec = dt.second;
    return (int64_t)mktime(&tmv);
}
void muse_sleep_ms(int ms) { sceKernelDelayThread((SceUInt)ms * 1000); }

int muse_file_read(const char *path, char **out, size_t *len) {
    SceUID fd = sceIoOpen(path, SCE_O_RDONLY, 0);
    if (fd < 0) return -1;
    SceOff size = sceIoLseek(fd, 0, SCE_SEEK_END);
    sceIoLseek(fd, 0, SCE_SEEK_SET);
    if (size < 0 || size > 16 * 1024 * 1024) { sceIoClose(fd); return -1; }
    char *buf = malloc((size_t)size + 1);
    if (!buf) { sceIoClose(fd); return -1; }
    SceSSize got = sceIoRead(fd, buf, (SceSize)size);
    sceIoClose(fd);
    if (got != size) { free(buf); return -1; }
    buf[size] = 0;
    *out = buf;
    if (len) *len = (size_t)size;
    return 0;
}
int muse_file_exists(const char *path) {
    SceIoStat st;
    return sceIoGetstat(path, &st) >= 0;
}
int muse_file_write_atomic(const char *path, const char *data, size_t len) {
    char tmp[512];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return -1;
    SceUID fd = sceIoOpen(tmp, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0600);
    if (fd < 0) return -1;
    SceSSize put = sceIoWrite(fd, data, len);
    sceIoClose(fd);
    if (put != (SceSSize)len) return -1;
    sceIoRemove(path);
    return sceIoRename(tmp, path) >= 0 ? 0 : -1;
}
int muse_ensure_dir(const char *path) {
    SceIoStat st;
    if (sceIoGetstat(path, &st) >= 0) return 0;
    return sceIoMkdir(path, 0777) >= 0 ? 0 : -1;
}

#else /* host */
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int muse_rng_bytes(uint8_t *out, size_t len) {
    if (g_rng_fn) return g_rng_fn(g_rng_ctx, out, len);
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}
uint64_t muse_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
int64_t muse_now_unix(void) { return (int64_t)time(NULL); }
void muse_sleep_ms(int ms) {
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}
int muse_file_read(const char *path, char **out, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size < 0 || size > 16 * 1024 * 1024) { fclose(f); return -1; }
    char *buf = malloc((size_t)size + 1);
    if (!buf) { fclose(f); return -1; }
    size_t got = fread(buf, 1, (size_t)size, f);
    fclose(f);
    if (got != (size_t)size) { free(buf); return -1; }
    buf[size] = 0;
    *out = buf;
    if (len) *len = (size_t)size;
    return 0;
}
int muse_file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}
int muse_file_write_atomic(const char *path, const char *data, size_t len) {
    char tmp[512];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return -1;
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    size_t put = fwrite(data, 1, len, f);
    fclose(f);
    if (put != len) return -1;
    return rename(tmp, path) == 0 ? 0 : -1;
}
int muse_ensure_dir(const char *path) {
    struct stat st;
    if (stat(path, &st) == 0) return 0;
    return mkdir(path, 0700) == 0 ? 0 : -1;
}
#endif
