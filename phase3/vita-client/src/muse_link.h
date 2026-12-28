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
/* Thread-safe snapshot for the UI thread. */
void muse_link_snapshot(muse_link *l, muse_link_state *state,
                        char *detail, size_t detail_cap,
                        char *node_id, size_t node_cap);

/* ------------------------------------------------ chat (Phase 4)
 * send_chat queues one user message (main chat); the worker opens
 * POST /chat/subscribe (NDJSON) before POST /chat/stream, mirroring
 * the official send_and_wait. Reply events are queued for the UI:
 * poll until it returns 0. Event text is malloc'd; caller frees.
 * Chat content is never written to link.log. */
typedef enum {
    MUSE_CHAT_DELTA = 1,  /* streamed reply text fragment */
    MUSE_CHAT_DONE,       /* turn finished; text = final reply or "" */
    MUSE_CHAT_ERROR,      /* text = error detail */
    MUSE_CHAT_STATUS,     /* text = activity text, may be "" */
    MUSE_CHAT_AUDIO,      /* TTS MP3 for a voice turn; data/data_len */
    MUSE_CHAT_APPROVALS,  /* approvals.snapshot; value=pending count,
                           * text = first pending title or "" */
    MUSE_CHAT_PRESENCE    /* agent/task status (00.65); value =
                           * muse_presence, text = activity_text */
} muse_chat_event_type;

/* Server presence from agent.status activity_code (official SDK
 * esp32 face: online/needs_approval/out_of_credits/anything else =
 * busy; is_thread events ignored) plus legacy status/task.status. */
typedef enum {
    MUSE_PRESENCE_IDLE = 0,
    MUSE_PRESENCE_BUSY,
    MUSE_PRESENCE_APPROVAL,
    MUSE_PRESENCE_NO_CREDITS,
    MUSE_PRESENCE_DONE,
    MUSE_PRESENCE_ERROR
} muse_presence;

typedef struct {
    muse_chat_event_type type;
    char *text;           /* malloc'd; caller frees */
    uint8_t *data;        /* AUDIO only; malloc'd; caller frees */
    size_t data_len;
    int value;            /* APPROVALS: pending count */
} muse_chat_event;

/* Returns 0 queued, -1 busy (a turn is already in flight) or bad arg. */
int muse_link_send_chat(muse_link *l, const char *text);
/* Queue a WAV voice note (official send_voice): items=[file
 * audio/wav base64], output_modality="voice" so the reply can be
 * spoken; after DONE the worker fetches TTS MP3
 * (GET /api/voice/tts-stream?message_id=..., legacy
 * /voice/tts-stream on 404) and queues MUSE_CHAT_AUDIO.
 * wav is copied. Returns 0 queued, -1 busy/bad arg (>2 MiB). */
int muse_link_send_voice(muse_link *l, const uint8_t *wav, size_t len);
/* Returns 1 and fills *out, or 0 when the queue is empty. */
int muse_link_chat_poll(muse_link *l, muse_chat_event *out);
/* 1 while a chat turn is queued/in flight. */
int muse_link_chat_busy(muse_link *l);

#ifdef __cplusplus
}
#endif
#endif
