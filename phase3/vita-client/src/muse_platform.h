/* Platform services: randomness, clocks, whole-file I/O.
 * Vita impl uses sceKernelGetRandomNumber / sceKernelGetProcessTime /
 * sceIo; host impl uses /dev/urandom / clock_gettime / stdio.
 * Tests can inject a deterministic RNG.
 */
#ifndef MUSE_PLATFORM_H
#define MUSE_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*muse_rng_fn)(void *ctx, uint8_t *out, size_t len);
/* Override the RNG (tests). NULL restores the platform default. */
void muse_rng_set_source(muse_rng_fn fn, void *ctx);
int muse_rng_bytes(uint8_t *out, size_t len);

uint64_t muse_now_ms(void);   /* monotonic */
int64_t muse_now_unix(void);  /* wall clock seconds (TLS/token age) */
void muse_sleep_ms(int ms);

/* Whole-file helpers. muse_file_read mallocs *out (NUL-terminated,
 * *len excludes the NUL). Return 0 on success. */
int muse_file_read(const char *path, char **out, size_t *len);
int muse_file_exists(const char *path);
/* Write via <path>.tmp then rename over path. */
int muse_file_write_atomic(const char *path, const char *data, size_t len);
/* Append to file (creating it). Best-effort diagnostic log sink. */
int muse_file_append(const char *path, const char *data, size_t len);
int muse_ensure_dir(const char *path);

#ifdef __cplusplus
}
#endif
#endif
