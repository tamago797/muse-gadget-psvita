/* Connection state machine:
 *   UNPAIRED / INVALID_PAIRING (terminal until files change)
 *   -> REFRESH (when token older than 3h) -> FETCH_VMS
 *   -> CONNECT_WS (WSS upgrade, per-VM bearer)
 *   -> NOISE (XX handshake) -> REGISTER (link.register)
 *   -> IDLE (control stream; invoke answered, unpaired detected)
 *   failures -> BACKOFF (2s doubling to 60s, auth floor 15s;
 *   WSS 5xx also triggers vm/wake at most every 30s)
 *
 * Policies mirror the official Linux client (service.py).
 * Platform-independent: transport, clocks injected; UI polls
 * muse_link_state() / muse_link_detail(). Token values are never
 * put in detail strings.
 */
#ifndef MUSE_LINK_H
#define MUSE_LINK_H

#include "muse_api.h"
#include "muse_store.h"
#include "muse_transport.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    MUSE_LINK_UNPAIRED = 0,
    MUSE_LINK_INVALID_PAIRING,
    MUSE_LINK_REFRESH,
    MUSE_LINK_FETCH_VMS,
    MUSE_LINK_CONNECT_WS,
    MUSE_LINK_NOISE,
    MUSE_LINK_REGISTER,
    MUSE_LINK_IDLE,
    MUSE_LINK_BACKOFF,
    MUSE_LINK_AUTH_REJECTED, /* 401 on refresh: must re-pair */
    MUSE_LINK_UNPAIRED_REMOTE
} muse_link_state;

const char *muse_link_state_name(muse_link_state s);

typedef struct {
    const char *state_dir; /* ux0:/data/muse on Vita */
    muse_transport_factory factory;
    void *factory_ctx;
    muse_transport_destroy destroy;
    const char *display_name;
    const char *version;
    int timeout_ms; /* per network operation */
    /* Injected clocks for tests; NULL = platform clocks. */
    uint64_t (*now_ms)(void *ctx);
    int64_t (*now_unix)(void *ctx);
    void *clock_ctx;
    void (*on_state)(void *ctx, muse_link_state state, const char *detail);
    void *on_state_ctx;
} muse_link_config;

typedef struct muse_link muse_link;

muse_link *muse_link_create(const muse_link_config *cfg);
void muse_link_destroy(muse_link *l);

/* Advance the machine one step. Returns suggested wait in ms
 * before calling again (0 = call immediately). Blocking network
 * operations use cfg.timeout_ms. */
int muse_link_step(muse_link *l);

muse_link_state muse_link_get_state(const muse_link *l);
const char *muse_link_detail(const muse_link *l);
const char *muse_link_node_id(const muse_link *l); /* "" if none */

#ifdef __cplusplus
}
#endif
#endif
