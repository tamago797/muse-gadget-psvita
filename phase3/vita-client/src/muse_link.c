#include "muse_link.h"
#include "muse_platform.h"
#include "muse_proto.h"
#include "muse_ws.h"
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#define TOKEN_REFRESH_AGE_S (3 * 3600)
#define TOKEN_RETRY_MS (300 * 1000)
#define BACKOFF_BASE_MS 2000
#define BACKOFF_MAX_MS 60000
#define AUTH_BACKOFF_MIN_MS 15000
#define WAKE_INTERVAL_MS 30000
#define MAX_VMS 16
#define CTRL_BUF_CAP (256 * 1024)
#define REASM_CAP (1024 * 1024)

struct muse_link {
    muse_link_config cfg;
    char state_dir[256];
    char display_name[128];
    char version[64];
    muse_link_state state;
    char detail[512];

    muse_pairing *pairing;
    char *sdk_token;
    muse_vm vms[MAX_VMS];
    int vm_count, vm_index;
    muse_ws *ws;
    muse_cipher_state send_cipher, recv_cipher;
    int64_t next_stream_id;
    int64_t control_stream_id;
    char register_id[64];
    int registered;

    uint8_t *ctrl_buf;
    size_t ctrl_len;
    uint8_t *reasm;
    size_t reasm_len;
    int64_t reasm_chunk_id;
    uint32_t reasm_total, reasm_got;

    int failures;
    int backoff_floor_ms;
    uint64_t backoff_until_ms;
    uint64_t last_refresh_attempt_ms;
    int refresh_attempted;
    int token_rejected_once;
    uint64_t last_wake_ms;
    int wake_attempted;
    int pairing_crumb_logged;

    /* chat (Phase 4) */
    pthread_mutex_t lock;
    char *chat_outgoing;       /* queued user text (UI -> worker) */
    uint8_t *voice_outgoing;   /* queued WAV voice note, or NULL */
    size_t voice_outgoing_len;
    int chat_voice_turn;       /* active turn wants TTS playback */
    int64_t tts_stream_id;
    int tts_legacy_tried;
    char tts_message_id[160];
    uint8_t *tts_buf;
    size_t tts_len, tts_cap;
    int chat_turn_active;
    int64_t chat_sub_stream_id;
    int chat_sub_open;         /* subscribe response 2xx seen */
    int chat_sub_pending;      /* subscribe request sent, awaiting status */
    int chat_sub_attempted;    /* proactive subscribe tried this session */
    int chat_presence_last;    /* last queued muse_presence, -1 none */
    int64_t chat_post_stream_id;
    int chat_ack_seen;
    char chat_ack_user_id[160];
    char chat_ack_reply_to_id[160];
    char chat_user_event_id[160];
    char chat_reply_id[160];
    char chat_reply_ids[8][160];
    int chat_reply_id_count;
    int chat_terminal_seen;
    int chat_diag_count;
    int chat_reply_done;
    char *chat_ndjson;         /* partial NDJSON line buffer */
    size_t chat_ndjson_len, chat_ndjson_cap;
    char *chat_ack_buf;        /* POST /chat/stream response body */
    size_t chat_ack_len, chat_ack_cap;
    char *chat_pending_events[64]; /* raw NDJSON before ack */
    int chat_pending_count;
    muse_chat_event chat_events[64];
    int chat_ev_head, chat_ev_count;
    uint64_t chat_last_event_ms;
};

const char *muse_link_state_name(muse_link_state s) {
    switch (s) {
    case MUSE_LINK_UNPAIRED: return "unpaired";
    case MUSE_LINK_INVALID_PAIRING: return "invalid pairing";
    case MUSE_LINK_REFRESH: return "refreshing token";
    case MUSE_LINK_FETCH_VMS: return "fetching VMs";
    case MUSE_LINK_CONNECT_WS: return "connecting WSS";
    case MUSE_LINK_NOISE: return "Noise handshake";
    case MUSE_LINK_REGISTER: return "registering";
    case MUSE_LINK_IDLE: return "connected";
    case MUSE_LINK_BACKOFF: return "backoff";
    case MUSE_LINK_AUTH_REJECTED: return "auth rejected";
    case MUSE_LINK_UNPAIRED_REMOTE: return "unpaired by Muse";
    }
    return "?";
}

static uint64_t now_ms(muse_link *l) {
    return l->cfg.now_ms ? l->cfg.now_ms(l->cfg.clock_ctx) : muse_now_ms();
}
static int64_t now_unix(muse_link *l) {
    return l->cfg.now_unix ? l->cfg.now_unix(l->cfg.clock_ctx)
                           : muse_now_unix();
}

/* Diagnostic log: <state_dir>/link.log, append-only, best-effort.
 * Contains timestamps, state names, target hosts and transport
 * error strings only -- never token/authorization material
 * (detail strings are built without credentials; see muse_link.h). */
static void link_log(muse_link *l, muse_link_state s, const char *detail) {
    char path[512], line[1024];
    if (snprintf(path, sizeof(path), "%s/link.log", l->state_dir) >=
        (int)sizeof(path))
        return;
    int n = snprintf(line, sizeof(line), "[%lu] state=%s %s\n",
                     (unsigned long)now_unix(l), muse_link_state_name(s),
                     detail ? detail : "");
    if (n > 0) {
        /* snprintf returns would-be length; clamp to buffer. */
        size_t len = (size_t)n < sizeof(line) ? (size_t)n
                                              : sizeof(line) - 1;
        muse_file_append(path, line, len);
    }
}

/* Breadcrumb: flushed to link.log before each risky step so a crash
 * leaves the last completed step as the final log line. */
static void link_crumb(muse_link *l, const char *msg) {
    link_log(l, l->state, msg);
}

static void set_state(muse_link *l, muse_link_state s, const char *detail) {
    pthread_mutex_lock(&l->lock);
    l->state = s;
    snprintf(l->detail, sizeof(l->detail), "%s", detail ? detail : "");
    pthread_mutex_unlock(&l->lock);
    link_log(l, s, detail ? detail : "");
    if (l->cfg.on_state)
        l->cfg.on_state(l->cfg.on_state_ctx, s, l->detail);
}

muse_link *muse_link_create(const muse_link_config *cfg) {
    muse_link *l = calloc(1, sizeof(*l));
    if (!l) return NULL;
    l->cfg = *cfg;
    snprintf(l->state_dir, sizeof(l->state_dir), "%s", cfg->state_dir);
    snprintf(l->display_name, sizeof(l->display_name), "%s",
             cfg->display_name ? cfg->display_name : "PS Vita");
    snprintf(l->version, sizeof(l->version), "%s",
             cfg->version ? cfg->version : "0.2.0");
    if (l->cfg.timeout_ms <= 0) l->cfg.timeout_ms = 15000;
    l->ctrl_buf = malloc(CTRL_BUF_CAP);
    l->reasm = malloc(REASM_CAP);
    if (!l->ctrl_buf || !l->reasm) { muse_link_destroy(l); return NULL; }
    l->vm_index = -1;
    pthread_mutex_init(&l->lock, NULL);
    set_state(l, MUSE_LINK_UNPAIRED, "not paired");
    return l;
}

static void close_session(muse_link *l) {
    if (l->ws) { muse_ws_close(l->ws); l->ws = NULL; }
    l->registered = 0;
    l->chat_sub_open = 0;
    l->chat_sub_pending = 0;
    l->chat_sub_attempted = 0;
    l->chat_presence_last = -1;
    l->chat_sub_stream_id = 0;
    l->chat_post_stream_id = 0;
    l->tts_stream_id = 0;
    l->tts_len = 0;
    l->chat_ndjson_len = 0;
    l->chat_ack_len = 0;
    for (int i = 0; i < l->chat_pending_count; i++)
        free(l->chat_pending_events[i]);
    l->chat_pending_count = 0;
    if (l->chat_turn_active) {
        l->chat_turn_active = 0;
        /* error event queued by caller paths that know the reason;
         * generic close queues one here via chat_queue_error fwd */
    }
    l->ctrl_len = 0;
    l->reasm_len = 0;
    l->reasm_got = 0;
}

void muse_link_destroy(muse_link *l) {
    if (!l) return;
    close_session(l);
    free(l->chat_outgoing);
    free(l->voice_outgoing);
    free(l->tts_buf);
    free(l->chat_ndjson);
    free(l->chat_ack_buf);
    for (int i = 0; i < l->chat_pending_count; i++)
        free(l->chat_pending_events[i]);
    for (int i = 0; i < l->chat_ev_count; i++) {
        free(l->chat_events[(l->chat_ev_head + i) % 64].text);
        free(l->chat_events[(l->chat_ev_head + i) % 64].data);
    }
    pthread_mutex_destroy(&l->lock);
    muse_pairing_free(l->pairing);
    free(l->sdk_token);
    free(l->ctrl_buf);
    free(l->reasm);
    free(l);
}

muse_link_state muse_link_get_state(const muse_link *l) { return l->state; }
const char *muse_link_detail(const muse_link *l) { return l->detail; }
const char *muse_link_node_id(const muse_link *l) {
    return l->pairing ? muse_pairing_node_id(l->pairing) : "";
}


/* encodeURIComponent-equivalent quoting (official noise_url). */
static void quote_component(const char *in, char *out, size_t cap) {
    static const char hex[] = "0123456789ABCDEF";
    size_t o = 0;
    for (size_t i = 0; in[i] && o + 4 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || strchr("-_.!~*'()", c)) {
            out[o++] = (char)c;
        } else {
            out[o++] = '%'; out[o++] = hex[c >> 4]; out[o++] = hex[c & 15];
        }
    }
    out[o] = 0;
}

static int enter_backoff(muse_link *l, const char *why, int auth) {
    close_session(l);
    int shift = l->failures > 16 ? 16 : l->failures;
    int delay = BACKOFF_BASE_MS << shift;
    if (delay > BACKOFF_MAX_MS || delay < 0) delay = BACKOFF_MAX_MS;
    if (auth && delay < AUTH_BACKOFF_MIN_MS) delay = AUTH_BACKOFF_MIN_MS;
    if (delay < l->backoff_floor_ms) delay = l->backoff_floor_ms;
    l->failures++;
    l->backoff_until_ms = now_ms(l) + (uint64_t)delay;
    char buf[256];
    snprintf(buf, sizeof(buf), "%s; retry in %ds", why, delay / 1000);
    set_state(l, MUSE_LINK_BACKOFF, buf);
    return delay;
}

static muse_api_client api_client(muse_link *l) {
    muse_api_client api;
    memset(&api, 0, sizeof(api));
    api.factory = l->cfg.factory;
    api.factory_ctx = l->cfg.factory_ctx;
    api.destroy = l->cfg.destroy;
    api.timeout_ms = l->cfg.timeout_ms;
    return api;
}

/* Host part of the allow-listed API root, for detail/log lines. */
static void api_host(muse_link *l, char *out, size_t cap) {
    char root[256];
    muse_pairing_api_root(l->pairing, root, sizeof(root));
    const char *h = strstr(root, "://");
    snprintf(out, cap, "%s", h ? h + 3 : root);
}

/* Load pairing once. Returns 1 when usable pairing is loaded. */
static int ensure_pairing(muse_link *l) {
    if (l->pairing) return 1;
    if (!l->pairing_crumb_logged) {
        l->pairing_crumb_logged = 1;
        link_crumb(l, "crumb: pairing load start");
    }
    muse_store_status st =
        muse_store_load_pairing(l->state_dir, &l->pairing);
    link_crumb(l, "crumb: pairing load done");
    if (st == MUSE_STORE_MISSING) {
        set_state(l, MUSE_LINK_UNPAIRED, "pairing.json not found");
        return 0;
    }
    if (st != MUSE_STORE_OK || !l->pairing) {
        set_state(l, MUSE_LINK_INVALID_PAIRING,
                  "pairing.json invalid; re-pair required");
        return 0;
    }
    free(l->sdk_token);
    l->sdk_token = muse_store_load_sdk_token(l->state_dir);
    link_crumb(l, "crumb: sdk_token loaded");
    {
        const char *hint = muse_pairing_sdk_token_hint(l->pairing);
        const char *refresh = muse_pairing_refresh_token(l->pairing);
        const char *node = muse_pairing_node_id(l->pairing);
        unsigned long sdk_len = l->sdk_token
            ? (unsigned long)strlen(l->sdk_token) : 0UL;
        unsigned long refresh_len = refresh
            ? (unsigned long)strlen(refresh) : 0UL;
        int hint_match = l->sdk_token && hint && *hint &&
            strncmp(l->sdk_token, hint, strlen(hint)) == 0;
        char diag[512];
        snprintf(diag, sizeof(diag),
                 "diag sdk_token=%s len=%lu hint=%s device_id=%s "
                 "refresh_len=%lu refresh_prefix=%s",
                 l->sdk_token ? "loaded" : "missing", sdk_len,
                 !hint || !*hint ? "none"
                                 : hint_match ? "match" : "mismatch",
                 node ? node : "(null)", refresh_len,
                 refresh && strncmp(refresh, "hatch_refresh:", 14) == 0
                     ? "yes" : "no");
        link_log(l, MUSE_LINK_REFRESH, diag);
    }
    link_crumb(l, "crumb: pairing diag done");
    return 1;
}

static int refresh_due(muse_link *l) {
    int64_t saved = muse_pairing_saved_at(l->pairing);
    if (saved == 0) return 1;
    return now_unix(l) - saved > TOKEN_REFRESH_AGE_S;
}

/* Send one service message: envelope -> chunk frame(s) -> Noise
 * transport encryption -> WS binary. Payload is a ServiceFrame. */
static int session_send(muse_link *l, int service, const uint8_t *frame,
                        size_t frame_len) {
    size_t req_cap = frame_len + 64;
    uint8_t *req = malloc(req_cap);
    if (!req) return -1;
    int rl = muse_encode_service_request(service, frame, frame_len,
                                         req, req_cap);
    if (rl < 0) { free(req); return -1; }
    uint8_t id_bytes[8];
    if (muse_rng_bytes(id_bytes, 8) != 0) { free(req); return -1; }
    int64_t chunk_id;
    memcpy(&chunk_id, id_bytes, 8);
    uint32_t total = (uint32_t)((rl + MUSE_MAX_CHUNK_PAYLOAD - 1) /
                                MUSE_MAX_CHUNK_PAYLOAD);
    if (total == 0) total = 1;
    int rc = 0;
    for (uint32_t i = 0; i < total && rc == 0; i++) {
        size_t off = (size_t)i * MUSE_MAX_CHUNK_PAYLOAD;
        size_t take = (size_t)rl - off;
        if (take > MUSE_MAX_CHUNK_PAYLOAD) take = MUSE_MAX_CHUNK_PAYLOAD;
        size_t fcap = take + 64;
        uint8_t *chunk = malloc(fcap);
        uint8_t *wire = malloc(fcap + 16);
        if (!chunk || !wire) { free(chunk); free(wire); rc = -1; break; }
        int fl = muse_encode_noise_frame(chunk_id, i, total, req + off,
                                         take, chunk, fcap);
        if (fl < 0) rc = -1;
        else {
            size_t wl = muse_cipher_encrypt(&l->send_cipher, NULL, 0,
                                            chunk, (size_t)fl, wire);
            if (muse_ws_send_binary(l->ws, wire, wl,
                                    l->cfg.timeout_ms) != 0)
                rc = -1;
        }
        free(chunk);
        free(wire);
    }
    free(req);
    return rc;
}

static int send_control_json(muse_link *l, const char *json) {
    size_t cap = strlen(json) + 16;
    uint8_t *msg = malloc(cap);
    if (!msg) return -1;
    int ml = muse_encode_control_message(json, msg, cap);
    int rc = -1;
    if (ml > 0) {
        size_t fcap = (size_t)ml + 64;
        uint8_t *frame = malloc(fcap);
        if (frame) {
            int fl = muse_encode_service_frame_body_chunk(
                l->control_stream_id, msg, (size_t)ml, 0, frame, fcap);
            if (fl > 0)
                rc = session_send(l, MUSE_SERVICE_GADGET, frame, (size_t)fl);
            free(frame);
        }
    }
    free(msg);
    return rc;
}

static void make_uuid(char out[64]) {
    uint8_t b[16];
    if (muse_rng_bytes(b, 16) != 0) memset(b, 0x42, 16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    snprintf(out, 64,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
             "%02x%02x%02x%02x%02x%02x",
             b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],
             b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
}

/* Handle one control JSON message. Returns 1 to end session. */
static int handle_control(muse_link *l, const uint8_t *json, size_t len) {
    json_error_t err;
    json_t *msg = json_loadb((const char *)json, len, 0, &err);
    if (!msg || !json_is_object(msg)) { json_decref(msg); return 0; }
    json_t *id_v = json_object_get(msg, "id");
    json_t *method_v = json_object_get(msg, "method");
    json_t *event_v = json_object_get(msg, "event");
    const char *id = json_is_string(id_v) ? json_string_value(id_v) : NULL;
    const char *method =
        json_is_string(method_v) ? json_string_value(method_v) : NULL;
    const char *event =
        json_is_string(event_v) ? json_string_value(event_v) : NULL;

    if (id && strcmp(id, l->register_id) == 0 && !method) {
        int rejected = json_object_get(msg, "error") != NULL ||
                       json_is_false(json_object_get(msg, "ok"));
        json_decref(msg);
        if (rejected) {
            set_state(l, MUSE_LINK_BACKOFF, "link.register rejected");
            return 2; /* forbidden: auth backoff */
        }
        l->registered = 1;
        l->failures = 0;
        l->backoff_floor_ms = 0;
        link_crumb(l, "crumb: idle");
        set_state(l, MUSE_LINK_IDLE, "registered with Muse");
        return 0;
    }
    if (event && (strcmp(event, "link.unpaired") == 0 ||
                  strcmp(event, "node.unpaired") == 0)) {
        json_decref(msg);
        set_state(l, MUSE_LINK_UNPAIRED_REMOTE,
                  "removed by Muse; re-pair required");
        return 3;
    }
    if (method && strcmp(method, "link.invoke") == 0 && id) {
        /* No commands registered yet: answer every invoke with an
         * error so Muse does not wait for a timeout. */
        char reply[512];
        json_t *r = json_object();
        json_object_set_new(r, "method", json_string("link.result"));
        json_object_set_new(r, "id", json_string(id));
        json_object_set_new(r, "ok", json_false());
        json_object_set_new(r, "error",
                            json_string("no commands on this device yet"));
        char *text = json_dumps(r, JSON_COMPACT);
        json_decref(r);
        if (text) {
            snprintf(reply, sizeof(reply), "%s", text);
            free(text);
            send_control_json(l, reply);
        }
    }
    json_decref(msg);
    return 0;
}

static int pump_once(muse_link *l, int timeout_ms);

/* ------------------------------------------------ chat (Phase 4) */
static void chat_queue_event(muse_link *l, muse_chat_event_type type,
                             const char *text) {
    pthread_mutex_lock(&l->lock);
    if (l->chat_ev_count < 64) {
        int idx = (l->chat_ev_head + l->chat_ev_count) % 64;
        l->chat_events[idx].type = type;
        l->chat_events[idx].data = NULL;
        l->chat_events[idx].data_len = 0;
        l->chat_events[idx].value = 0;
        const char *t = text ? text : "";
        size_t tl = strlen(t);
        int truncated = tl > 8192;
        if (truncated) tl = 8192; /* display cap; UI caps further */
        l->chat_events[idx].text = malloc(tl + 1);
        if (l->chat_events[idx].text) {
            memcpy(l->chat_events[idx].text, t, tl);
            l->chat_events[idx].text[tl] = 0;
            /* do not split a UTF-8 sequence at the cap */
            while (truncated && tl > 0 &&
                   (l->chat_events[idx].text[tl - 1] & 0xC0) == 0x80)
                l->chat_events[idx].text[--tl] = 0;
            if (truncated && tl > 0 &&
                (l->chat_events[idx].text[tl - 1] & 0xC0) == 0xC0)
                l->chat_events[idx].text[tl - 1] = 0;
            l->chat_ev_count++;
        }
    }
    pthread_mutex_unlock(&l->lock);
}

static void chat_queue_audio(muse_link *l, uint8_t *data, size_t len) {
    pthread_mutex_lock(&l->lock);
    if (l->chat_ev_count < 64) {
        int idx = (l->chat_ev_head + l->chat_ev_count) % 64;
        l->chat_events[idx].type = MUSE_CHAT_AUDIO;
        l->chat_events[idx].text = strdup("");
        l->chat_events[idx].data = data;
        l->chat_events[idx].data_len = len;
        l->chat_events[idx].value = 0;
        if (l->chat_events[idx].text) { l->chat_ev_count++; data = NULL; }
    }
    pthread_mutex_unlock(&l->lock);
    free(data);
}

static void chat_queue_approvals(muse_link *l, int count,
                                 const char *title) {
    pthread_mutex_lock(&l->lock);
    if (l->chat_ev_count < 64) {
        int idx = (l->chat_ev_head + l->chat_ev_count) % 64;
        l->chat_events[idx].type = MUSE_CHAT_APPROVALS;
        l->chat_events[idx].data = NULL;
        l->chat_events[idx].data_len = 0;
        l->chat_events[idx].value = count;
        l->chat_events[idx].text = strdup(title ? title : "");
        if (l->chat_events[idx].text) l->chat_ev_count++;
    }
    pthread_mutex_unlock(&l->lock);
}


static const char *json_str(json_t *obj, const char *key);
static void chat_queue_presence(muse_link *l, int presence,
                                const char *text) {
    if (presence == l->chat_presence_last &&
        presence != MUSE_PRESENCE_DONE) return; /* dedupe */
    l->chat_presence_last = presence;
    pthread_mutex_lock(&l->lock);
    if (l->chat_ev_count < 64) {
        int idx = (l->chat_ev_head + l->chat_ev_count) % 64;
        l->chat_events[idx].type = MUSE_CHAT_PRESENCE;
        l->chat_events[idx].data = NULL;
        l->chat_events[idx].data_len = 0;
        l->chat_events[idx].value = presence;
        l->chat_events[idx].text = strdup(text ? text : "");
        if (l->chat_events[idx].text) l->chat_ev_count++;
    }
    pthread_mutex_unlock(&l->lock);
}

static int status_word_ok(const char *s) {
    if (!s || !*s || strlen(s) > 31) return 0;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
              (*s >= '0' && *s <= '9') || *s == '_' || *s == '-'))
            return 0;
    return 1;
}

/* agent.status / task.status -> presence (00.65). Runs before the
 * ack buffering so idle subscribe events (phone/scheduled work)
 * reach the UI; the turn logic below still sees the event.
 * Log: event name + status word only, never activity text. */
static void chat_handle_presence(muse_link *l, const char *name,
                                 json_t *payload) {
    json_t *th = json_object_get(payload, "is_thread");
    if (json_is_true(th)) return; /* main chat only (SDK face) */
    const char *code = json_str(payload, "activity_code");
    const char *status = json_str(payload, "status");
    const char *activity = json_str(payload, "activity_text");
    int presence = -1;
    if (strcmp(name, "agent.status") == 0 && code && *code) {
        if (strcmp(code, "online") == 0 || strcmp(code, "idle") == 0)
            presence = MUSE_PRESENCE_IDLE;
        else if (strcmp(code, "needs_approval") == 0)
            presence = MUSE_PRESENCE_APPROVAL;
        else if (strcmp(code, "out_of_credits") == 0)
            presence = MUSE_PRESENCE_NO_CREDITS;
        else presence = MUSE_PRESENCE_BUSY; /* working/responding/... */
    } else if (status && *status) {
        int task = strcmp(name, "task.status") == 0;
        if (strcmp(status, "running") == 0 ||
            strcmp(status, "working") == 0 ||
            strcmp(status, "thinking") == 0 ||
            strcmp(status, "responding") == 0 ||
            strcmp(status, "pending") == 0 ||
            strcmp(status, "queued") == 0)
            presence = MUSE_PRESENCE_BUSY;
        else if (strcmp(status, "completed") == 0 ||
                 strcmp(status, "done") == 0 ||
                 strcmp(status, "succeeded") == 0)
            presence = task ? MUSE_PRESENCE_DONE : MUSE_PRESENCE_IDLE;
        else if (strcmp(status, "failed") == 0 ||
                 strcmp(status, "errored") == 0 ||
                 strcmp(status, "error") == 0)
            presence = MUSE_PRESENCE_ERROR;
        else if (strcmp(status, "cancelled") == 0 ||
                 strcmp(status, "canceled") == 0 ||
                 strcmp(status, "idle") == 0 ||
                 strcmp(status, "online") == 0)
            presence = MUSE_PRESENCE_IDLE;
    }
    if (presence < 0) return;
    {
        char diag[128];
        const char *word = code && *code ? code : status;
        snprintf(diag, sizeof(diag), "chat diag presence event=%s %s=%s -> %d",
                 name, code && *code ? "activity_code" : "status",
                 status_word_ok(word) ? word : "?", presence);
        if (presence != l->chat_presence_last)
            link_log(l, l->state, diag);
    }
    chat_queue_presence(l, presence, activity ? activity : "");
}

int muse_link_send_chat(muse_link *l, const char *text) {
    if (!l || !text || !*text || strlen(text) > 8000) return -1;
    pthread_mutex_lock(&l->lock);
    if (l->chat_outgoing || l->voice_outgoing || l->chat_turn_active) {
        pthread_mutex_unlock(&l->lock);
        return -1;
    }
    l->chat_outgoing = strdup(text);
    int ok = l->chat_outgoing != NULL;
    pthread_mutex_unlock(&l->lock);
    return ok ? 0 : -1;
}

int muse_link_send_voice(muse_link *l, const uint8_t *wav, size_t len) {
    if (!l || !wav || len == 0 || len > 2 * 1024 * 1024) return -1;
    pthread_mutex_lock(&l->lock);
    if (l->chat_outgoing || l->voice_outgoing || l->chat_turn_active) {
        pthread_mutex_unlock(&l->lock);
        return -1;
    }
    l->voice_outgoing = malloc(len);
    if (l->voice_outgoing) {
        memcpy(l->voice_outgoing, wav, len);
        l->voice_outgoing_len = len;
    }
    int ok = l->voice_outgoing != NULL;
    pthread_mutex_unlock(&l->lock);
    return ok ? 0 : -1;
}

int muse_link_chat_poll(muse_link *l, muse_chat_event *out) {
    if (!l || !out) return 0;
    pthread_mutex_lock(&l->lock);
    if (l->chat_ev_count == 0) {
        pthread_mutex_unlock(&l->lock);
        return 0;
    }
    *out = l->chat_events[l->chat_ev_head];
    l->chat_ev_head = (l->chat_ev_head + 1) % 64;
    l->chat_ev_count--;
    pthread_mutex_unlock(&l->lock);
    return 1;
}

int muse_link_chat_busy(muse_link *l) {
    if (!l) return 0;
    pthread_mutex_lock(&l->lock);
    int busy = l->chat_outgoing != NULL || l->voice_outgoing != NULL ||
               l->chat_turn_active;
    pthread_mutex_unlock(&l->lock);
    return busy;
}

void muse_link_snapshot(muse_link *l, muse_link_state *state,
                        char *detail, size_t detail_cap,
                        char *node_id, size_t node_cap) {
    if (!l) return;
    pthread_mutex_lock(&l->lock);
    if (state) *state = l->state;
    if (detail && detail_cap)
        snprintf(detail, detail_cap, "%s", l->detail);
    if (node_id && node_cap)
        snprintf(node_id, node_cap, "%s",
                 l->pairing ? muse_pairing_node_id(l->pairing) : "");
    pthread_mutex_unlock(&l->lock);
}

static void tts_start(muse_link *l);
static void chat_finish_turn(muse_link *l, const char *final_text) {
    if (!l->chat_turn_active) return;
    l->chat_turn_active = 0;
    chat_queue_event(l, MUSE_CHAT_DONE, final_text ? final_text : "");
    /* Voice turn: fetch spoken reply (official stream_tts). The
     * reply message_id was learned from delta/message events. */
    if (l->chat_voice_turn) {
        l->chat_voice_turn = 0;
        if (l->chat_reply_id[0]) {
            snprintf(l->tts_message_id, sizeof(l->tts_message_id),
                     "%s", l->chat_reply_id);
            l->tts_legacy_tried = 0;
            tts_start(l);
        } else {
            chat_queue_event(l, MUSE_CHAT_STATUS,
                             "voice reply has no message id for TTS");
        }
    }
}

static void chat_fail_turn(muse_link *l, const char *why) {
    if (!l->chat_turn_active) return;
    l->chat_turn_active = 0;
    l->chat_voice_turn = 0;
    chat_queue_event(l, MUSE_CHAT_ERROR, why ? why : "chat failed");
}

static const char *json_str(json_t *obj, const char *key) {
    json_t *v = obj ? json_object_get(obj, key) : NULL;
    return json_is_string(v) ? json_string_value(v) : NULL;
}

static void chat_diag(muse_link *l, const char *msg) {
    if (l->chat_diag_count >= 300) return;
    l->chat_diag_count++;
    link_log(l, l->state, msg);
}
static void id_prefix(const char *id, char out[16]) {
    if (!id || !*id) { snprintf(out, 16, "(none)"); return; }
    snprintf(out, 16, "%.8s", id);
}
static int chat_parent_accepted(muse_link *l, const char *parent,
                                const char *mid) {
    if (!parent || !*parent) return 1;
    if (l->chat_ack_user_id[0] &&
        strcmp(parent, l->chat_ack_user_id) == 0) return 1;
    if (l->chat_ack_reply_to_id[0] &&
        strcmp(parent, l->chat_ack_reply_to_id) == 0) return 1;
    if (l->chat_user_event_id[0] &&
        strcmp(parent, l->chat_user_event_id) == 0) return 1;
    if (mid && strcmp(parent, mid) == 0) return 1;
    for (int i = 0; i < l->chat_reply_id_count; i++)
        if (strcmp(parent, l->chat_reply_ids[i]) == 0) return 1;
    /* No ack id known yet (ack body had none): do not filter. */
    if (!l->chat_ack_user_id[0] && !l->chat_ack_reply_to_id[0] &&
        !l->chat_user_event_id[0])
        return 1;
    return 0;
}
static void chat_remember_reply_id(muse_link *l, const char *mid) {
    if (!mid || !*mid) return;
    if (!l->chat_reply_id[0])
        snprintf(l->chat_reply_id, sizeof(l->chat_reply_id), "%s", mid);
    for (int i = 0; i < l->chat_reply_id_count; i++)
        if (strcmp(l->chat_reply_ids[i], mid) == 0) return;
    if (l->chat_reply_id_count < 8)
        snprintf(l->chat_reply_ids[l->chat_reply_id_count++],
                 sizeof(l->chat_reply_ids[0]), "%s", mid);
}


/* approvals.snapshot: the SDK has no approval API (permission
 * cards can only be answered in the phone app), but the chat
 * stream carries this event, so surface it as a notification.
 * The real schema is undocumented; parse defensively across the
 * plausible shapes and never log values, only field names. */
static int approvals_count_from(json_t *obj) {
    static const char *count_keys[] = {
        "pending_count", "pending", "count", "total", "num_pending"
    };
    static const char *array_keys[] = {
        "pending_approvals", "pending", "approvals", "requests", "items"
    };
    if (!obj) return -1;
    if (json_is_array(obj)) return (int)json_array_size(obj);
    if (!json_is_object(obj)) return -1;
    for (size_t i = 0; i < sizeof(array_keys) / sizeof(array_keys[0]); i++) {
        json_t *v = json_object_get(obj, array_keys[i]);
        if (json_is_array(v)) return (int)json_array_size(v);
    }
    for (size_t i = 0; i < sizeof(count_keys) / sizeof(count_keys[0]); i++) {
        json_t *v = json_object_get(obj, count_keys[i]);
        if (json_is_integer(v)) {
            long long n = json_integer_value(v);
            return n < 0 ? 0 : (n > 999 ? 999 : (int)n);
        }
    }
    return -1;
}
static json_t *approvals_first_item(json_t *obj) {
    static const char *array_keys[] = {
        "pending_approvals", "pending", "approvals", "requests", "items"
    };
    if (json_is_array(obj))
        return json_array_size(obj) ? json_array_get(obj, 0) : NULL;
    if (!json_is_object(obj)) return NULL;
    for (size_t i = 0; i < sizeof(array_keys) / sizeof(array_keys[0]); i++) {
        json_t *v = json_object_get(obj, array_keys[i]);
        if (json_is_array(v) && json_array_size(v))
            return json_array_get(v, 0);
    }
    return NULL;
}
static void approvals_title_from(json_t *item, char *out, size_t cap) {
    static const char *title_keys[] = {
        "title", "summary", "purpose", "description", "name",
        "action", "tool", "label", "message", "reason"
    };
    out[0] = 0;
    if (!json_is_object(item)) return;
    /* real items may nest the request one level deep */
    {
        static const char *wrap_keys[] = {
            "approval", "request", "detail", "payload"
        };
        for (size_t i = 0; i < sizeof(wrap_keys)/sizeof(wrap_keys[0]); i++) {
            json_t *inner = json_object_get(item, wrap_keys[i]);
            if (json_is_object(inner)) {
                approvals_title_from(inner, out, cap);
                if (out[0]) return;
            }
        }
    }
    for (size_t i = 0; i < sizeof(title_keys) / sizeof(title_keys[0]); i++) {
        const char *t = json_str(item, title_keys[i]);
        if (t && *t) {
            /* copy truncated, control chars stripped */
            size_t o = 0;
            for (size_t j = 0; t[j] && o + 1 < cap && o < 120; j++)
                if ((unsigned char)t[j] >= 0x20) out[o++] = t[j];
            out[o] = 0;
            return;
        }
    }
}
static void chat_handle_approvals(muse_link *l, json_t *payload) {
    /* payload may wrap the snapshot one level deep */
    json_t *snap = payload;
    if (json_is_object(payload)) {
        json_t *inner = json_object_get(payload, "snapshot");
        if (!inner) inner = json_object_get(payload, "approvals_snapshot");
        if (inner && (json_is_object(inner) || json_is_array(inner)))
            snap = inner;
    }
    int count = approvals_count_from(snap);
    if (count < 0) count = approvals_count_from(payload);
    if (count < 0) count = 0;
    char title[160];
    approvals_title_from(approvals_first_item(snap), title, sizeof(title));
    if (!title[0])
        approvals_title_from(approvals_first_item(payload), title,
                             sizeof(title));
    /* diag: count + payload field names only, never values */
    char diag[320];
    int off = snprintf(diag, sizeof(diag),
                       "chat diag approvals pending=%d keys=", count);
    if (json_is_object(payload)) {
        const char *key;
        json_t *val;
        json_object_foreach(payload, key, val) {
            if (off < 0 || off >= (int)sizeof(diag) - 2) break;
            int n = snprintf(diag + off, sizeof(diag) - (size_t)off,
                             "%s,", key);
            if (n < 0) break;
            off += n;
        }
    } else if (off > 0 && off < (int)sizeof(diag)) {
        snprintf(diag + off, sizeof(diag) - (size_t)off, "(array)");
    }
    chat_diag(l, diag);
    /* first pending item field names (never values) so the real
     * title field can be identified from link.log */
    {
        json_t *item = approvals_first_item(snap);
        if (!item) item = approvals_first_item(payload);
        if (json_is_object(item)) {
            char d2[320];
            int o2 = snprintf(d2, sizeof(d2),
                              "chat diag approvals item_keys=");
            const char *k; json_t *v;
            json_object_foreach(item, k, v) {
                if (o2 < 0 || o2 >= (int)sizeof(d2) - 2) break;
                int n = snprintf(d2 + o2, sizeof(d2) - (size_t)o2,
                                 "%s,", k);
                if (n < 0) break;
                o2 += n;
            }
            chat_diag(l, d2);
        }
    }
    chat_queue_approvals(l, count, title);
}

/* One NDJSON chat event ({"type":"event","event":...,"payload":{...}}).
 * Simplified MuseTurn: accept reply events for the active turn,
 * filtering explicit foreign parents once the ack is known. */
static void chat_handle_event(muse_link *l, const char *line) {
    json_error_t err;
    json_t *ev = json_loads(line, 0, &err);
    if (!ev || !json_is_object(ev)) { json_decref(ev); return; }
    const char *type = json_str(ev, "type");
    const char *name = json_str(ev, "event");
    json_t *payload = json_object_get(ev, "payload");
    if (!type || strcmp(type, "event") != 0 || !name || !payload) {
        json_decref(ev);
        return;
    }
    /* Approvals are not tied to a chat turn: handle before the
     * ack buffering below so they surface even when idle. */
    if (strncmp(name, "approvals.", 10) == 0) {
        l->chat_last_event_ms = now_ms(l);
        chat_handle_approvals(l, payload);
        json_decref(ev);
        return;
    }
    if (!json_is_object(payload)) {
        json_decref(ev);
        return;
    }
    if (strcmp(name, "agent.status") == 0 ||
        strcmp(name, "task.status") == 0)
        chat_handle_presence(l, name, payload);
    l->chat_last_event_ms = now_ms(l);
    {
        char diag[320];
        const char *pmid = json_str(payload, "message_id");
        if (!pmid) pmid = json_str(ev, "message_id");
        if (!pmid) pmid = json_str(payload, "id");
        const char *pparent = json_str(payload, "reply_to_message_id");
        if (!pparent) pparent = json_str(payload, "parent_message_id");
        char mp[16], pp[16];
        id_prefix(pmid, mp); id_prefix(pparent, pp);
        const char *ptext = json_str(payload, "text");
        snprintf(diag, sizeof(diag),
                 "chat diag event=%s ack=%d mid=%s parent=%s match=%s "
                 "delta_len=%lu",
                 name, l->chat_ack_seen, mp, pp,
                 !pparent ? "none"
                          : chat_parent_accepted(l, pparent, pmid)
                                ? "yes" : "no",
                 ptext ? (unsigned long)strlen(ptext) : 0UL);
        chat_diag(l, diag);
    }
    if (!l->chat_ack_seen) {
        if (l->chat_pending_count < 64) {
            char *copy = strdup(line);
            if (copy)
                l->chat_pending_events[l->chat_pending_count++] = copy;
        }
        json_decref(ev);
        return;
    }
    if (strcmp(name, "message.user") == 0) {
        const char *uid = json_str(payload, "message_id");
        if (!uid) uid = json_str(ev, "message_id");
        if (!uid) uid = json_str(payload, "id");
        if (uid && *uid && l->chat_turn_active)
            snprintf(l->chat_user_event_id,
                     sizeof(l->chat_user_event_id), "%s", uid);
        json_decref(ev);
        return;
    }
    if (strcmp(name, "agent.status") == 0 ||
        strcmp(name, "task.status") == 0) {
        const char *activity = json_str(payload, "activity_text");
        const char *status = json_str(payload, "status");
        if (activity && *activity)
            chat_queue_event(l, MUSE_CHAT_STATUS, activity);
        if (status && (strcmp(status, "completed") == 0 ||
                       strcmp(status, "failed") == 0 ||
                       strcmp(status, "errored") == 0 ||
                       strcmp(status, "cancelled") == 0 ||
                       strcmp(status, "canceled") == 0)) {
            /* Terminal task status can precede the reply text;
             * official MuseTurn only completes once replies are
             * done (or quiet). Flag it; IDLE finishes after a
             * quiet grace period instead of ending empty here. */
            if (l->chat_turn_active) l->chat_terminal_seen = 1;
        }
        json_decref(ev);
        return;
    }
    if (strcmp(name, "delta.message_start") != 0 &&
        strcmp(name, "delta.text_append") != 0 &&
        strcmp(name, "delta.message_done") != 0 &&
        strcmp(name, "message.assistant") != 0) {
        json_decref(ev);
        return;
    }
    const char *role = json_str(payload, "role");
    if (role && strcmp(role, "user") == 0) { json_decref(ev); return; }
    const char *mid = json_str(payload, "message_id");
    if (!mid) mid = json_str(ev, "message_id");
    if (!mid) mid = json_str(payload, "id");
    const char *parent = json_str(payload, "reply_to_message_id");
    if (!parent) parent = json_str(payload, "parent_message_id");
    if (!chat_parent_accepted(l, parent, mid)) {
        chat_diag(l, "chat diag dropped foreign-parent event");
        json_decref(ev);
        return; /* another request's reply */
    }
    chat_remember_reply_id(l, mid);
    if (strcmp(name, "delta.text_append") == 0) {
        const char *text = json_str(payload, "text");
        if (text && *text && !l->chat_reply_done)
            chat_queue_event(l, MUSE_CHAT_DELTA, text);
    } else if (strcmp(name, "delta.message_done") == 0 ||
               strcmp(name, "message.assistant") == 0) {
        const char *final = json_str(payload, "display_text");
        if (!final) final = json_str(payload, "content");
        if (!final) {
            const char *tr = json_str(payload, "transcript");
            if (tr) final = tr;
        }
        json_t *ready = json_object_get(payload, "display_text_ready");
        if (strcmp(name, "delta.message_done") == 0 ||
            !json_is_false(ready)) {
            l->chat_reply_done = 1;
            chat_diag(l, "chat diag done");
            chat_finish_turn(l, final ? final : "");
        }
    }
    json_decref(ev);
}

static void chat_feed_ndjson(muse_link *l, const uint8_t *data, size_t len) {
    if (l->chat_ndjson_len + len + 1 > l->chat_ndjson_cap) {
        size_t cap = (l->chat_ndjson_len + len + 1) * 2;
        if (cap > 512 * 1024) { l->chat_ndjson_len = 0; return; }
        char *nb = realloc(l->chat_ndjson, cap);
        if (!nb) return;
        l->chat_ndjson = nb;
        l->chat_ndjson_cap = cap;
    }
    memcpy(l->chat_ndjson + l->chat_ndjson_len, data, len);
    l->chat_ndjson_len += len;
    l->chat_ndjson[l->chat_ndjson_len] = 0;
    size_t start = 0;
    for (size_t i = 0; i < l->chat_ndjson_len; i++) {
        if (l->chat_ndjson[i] == '\n') {
            l->chat_ndjson[i] = 0;
            if (i > start) chat_handle_event(l, l->chat_ndjson + start);
            start = i + 1;
        }
    }
    if (start > 0) {
        memmove(l->chat_ndjson, l->chat_ndjson + start,
                l->chat_ndjson_len - start);
        l->chat_ndjson_len -= start;
        if (l->chat_ndjson) l->chat_ndjson[l->chat_ndjson_len] = 0;
    }
}

static void chat_replay_pending(muse_link *l) {
    char *pending[64];
    int n = l->chat_pending_count;
    memcpy(pending, l->chat_pending_events, sizeof(char *) * (size_t)n);
    l->chat_pending_count = 0;
    for (int i = 0; i < n; i++) {
        chat_handle_event(l, pending[i]);
        free(pending[i]);
    }
}

/* Parse the POST /chat/stream ack body accumulated so far.
 * end_of_body: the response stream ended, so even an empty/odd
 * body acknowledges the turn. A partial JSON body must NOT mark
 * the ack seen (that lost the ack ids and mis-filtered replies).
 * Official _acknowledged_message_ids: BOTH result.message_id and
 * result.reply_to_message_id are user ids a reply may name as
 * its parent; keep both. */
static void chat_parse_ack(muse_link *l, int end_of_body) {
    json_error_t err;
    json_t *root = (l->chat_ack_buf && l->chat_ack_len)
        ? json_loadb(l->chat_ack_buf, l->chat_ack_len, 0, &err) : NULL;
    if (!root || !json_is_object(root)) {
        json_decref(root);
        if (end_of_body && !l->chat_ack_seen) {
            l->chat_ack_seen = 1;
            chat_diag(l, "chat diag ack seen (no ids in body)");
            chat_replay_pending(l);
        }
        return;
    }
    json_t *result = json_object_get(root, "result");
    json_t *obj = json_is_object(result) ? result : root;
    const char *mid = json_str(obj, "message_id");
    const char *reply_to = json_str(obj, "reply_to_message_id");
    if (mid)
        snprintf(l->chat_ack_user_id, sizeof(l->chat_ack_user_id),
                 "%s", mid);
    if (reply_to)
        snprintf(l->chat_ack_reply_to_id,
                 sizeof(l->chat_ack_reply_to_id), "%s", reply_to);
    json_decref(root);
    if (!l->chat_ack_seen) {
        l->chat_ack_seen = 1;
        char diag[192], mp[16], rp[16];
        id_prefix(l->chat_ack_user_id, mp);
        id_prefix(l->chat_ack_reply_to_id, rp);
        snprintf(diag, sizeof(diag),
                 "chat diag ack seen message_id=%s reply_to=%s", mp, rp);
        chat_diag(l, diag);
        chat_replay_pending(l);
    }
}

/* Send one daemon HTTP request on the Noise session. */
static int daemon_send_request(muse_link *l, const char *method,
                               const char *path, const char *accept,
                               const char *body, int64_t *stream_id_out) {
    char req_id[64];
    make_uuid(req_id);
    muse_header hdrs[4] = {
        {"Content-Type", "application/json"},
        {"Accept", accept},
        {"x-request-id", req_id},
        {"x-app-id", "musegadget"},
    };
    size_t body_len = body ? strlen(body) : 0;
    size_t app_cap = body_len + 1024;
    uint8_t *app = malloc(app_cap);
    uint8_t *frame = malloc(app_cap + 64);
    if (!app || !frame) { free(app); free(frame); return -1; }
    int al = muse_encode_app_request(method, path, hdrs, 4,
                                     (const uint8_t *)body, body_len, 1,
                                     app, app_cap);
    int64_t sid = l->next_stream_id++;
    int fl = al > 0 ? muse_encode_service_frame_request(
                          sid, app, (size_t)al, frame, app_cap + 64)
                    : -1;
    int rc = fl > 0 ? session_send(l, MUSE_SERVICE_DAEMON, frame,
                                   (size_t)fl)
                    : -1;
    free(app);
    free(frame);
    if (rc == 0 && stream_id_out) *stream_id_out = sid;
    return rc;
}

static int chat_send_request(muse_link *l, const char *path,
                             const char *body, int64_t *stream_id_out) {
    return daemon_send_request(l, "POST", path,
                               "application/x-ndjson", body,
                               stream_id_out);
}

/* GET TTS MP3 for the voice reply (official stream_tts, with the
 * legacy prefix fallback on 404 handled in the stream handler). */
static void tts_start(muse_link *l) {
    char quoted[512], path[640];
    quote_component(l->tts_message_id, quoted, sizeof(quoted));
    snprintf(path, sizeof(path), "%s?message_id=%s",
             l->tts_legacy_tried ? "/voice/tts-stream"
                                 : "/api/voice/tts-stream",
             quoted);
    l->tts_len = 0;
    if (daemon_send_request(l, "GET", path, "audio/mpeg", NULL,
                            &l->tts_stream_id) != 0) {
        l->tts_stream_id = 0;
        chat_queue_event(l, MUSE_CHAT_STATUS, "TTS request failed");
        return;
    }
    chat_diag(l, l->tts_legacy_tried ? "chat diag tts legacy start"
                                     : "chat diag tts start");
}

static char *base64_encode(const uint8_t *in, size_t len) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t out_len = ((len + 2) / 3) * 4;
    char *out = malloc(out_len + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        size_t rem = len - i;
        uint32_t v = (uint32_t)in[i] << 16;
        if (rem > 1) v |= (uint32_t)in[i + 1] << 8;
        if (rem > 2) v |= in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = rem > 1 ? tbl[(v >> 6) & 63] : '=';
        out[o++] = rem > 2 ? tbl[v & 63] : '=';
    }
    out[o] = 0;
    return out;
}

/* Worker-side: start a queued turn. Subscribe first, then POST. */
static int chat_start_turn(muse_link *l, char *text,
                           uint8_t *wav, size_t wav_len) {
    l->chat_turn_active = 1;
    l->chat_ack_seen = 0;
    l->chat_ack_user_id[0] = 0;
    l->chat_ack_reply_to_id[0] = 0;
    l->chat_user_event_id[0] = 0;
    l->chat_reply_id[0] = 0;
    l->chat_reply_id_count = 0;
    l->chat_terminal_seen = 0;
    l->chat_diag_count = 0;
    l->chat_reply_done = 0;
    l->chat_ack_len = 0;
    l->chat_last_event_ms = now_ms(l);
    if (!l->chat_sub_open && !l->chat_sub_pending) {
        if (chat_send_request(l, "/chat/subscribe", "{}",
                              &l->chat_sub_stream_id) != 0) {
            chat_fail_turn(l, "chat subscribe send failed");
            free(text); free(wav);
            return -1;
        }
        l->chat_sub_pending = 1;
        l->chat_sub_attempted = 1;
    }
    if (!l->chat_sub_open) {
        /* wait briefly for subscribe status, pumping other streams;
         * also covers a proactive subscribe still in flight */
        uint64_t deadline = now_ms(l) + (uint64_t)l->cfg.timeout_ms;
        while (l->chat_sub_pending && now_ms(l) < deadline) {
            int rc = pump_once(l, 1000);
            if (rc != 0) {
                chat_fail_turn(l, "connection lost during subscribe");
                free(text); free(wav);
                return rc;
            }
        }
        if (!l->chat_sub_open) {
            chat_fail_turn(l, "chat subscribe not accepted");
            free(text); free(wav);
            return -1;
        }
    }
    /* Text body: {"message":...,"output_modality":"text",...}.
     * Voice body mirrors official send_voice: message "", items
     * with the WAV as a base64 file item, output_modality
     * "voice" so stream_tts can speak the reply. */
    json_t *obj = json_object();
    if (wav) {
        char diag[128];
        snprintf(diag, sizeof(diag),
                 "chat diag voice post start wav_len=%lu",
                 (unsigned long)wav_len);
        chat_diag(l, diag);
        char *b64 = base64_encode(wav, wav_len);
        free(wav);
        if (!b64) {
            json_decref(obj);
            chat_fail_turn(l, "voice encode failed");
            return -1;
        }
        json_t *item = json_object();
        json_object_set_new(item, "type", json_string("file"));
        json_object_set_new(item, "mime_type",
                            json_string("audio/wav"));
        json_object_set_new(item, "filename",
                            json_string("voice_note.wav"));
        json_object_set_new(item, "data_base64", json_string(b64));
        free(b64);
        json_t *items = json_array();
        json_array_append_new(items, item);
        json_object_set_new(obj, "message", json_string(""));
        json_object_set_new(obj, "items", items);
        json_object_set_new(obj, "output_modality",
                            json_string("voice"));
        l->chat_voice_turn = 1;
    } else {
        json_object_set_new(obj, "message", json_string(text));
        json_object_set_new(obj, "output_modality",
                            json_string("text"));
        l->chat_voice_turn = 0;
    }
    json_object_set_new(obj, "device_id",
                        json_string(muse_pairing_node_id(l->pairing)));
    char *body = json_dumps(obj, JSON_COMPACT);
    json_decref(obj);
    free(text);
    if (!body) { chat_fail_turn(l, "chat encode failed"); return -1; }
    {
        char diag[128];
        snprintf(diag, sizeof(diag),
                 "chat diag voice body_len=%lu",
                 (unsigned long)strlen(body));
        if (l->chat_voice_turn) chat_diag(l, diag);
    }
    int rc = chat_send_request(l, "/chat/stream", body,
                               &l->chat_post_stream_id);
    free(body);
    if (rc != 0) {
        chat_fail_turn(l, "chat send failed");
        return -1;
    }
    chat_diag(l, "chat diag sent");
    link_crumb(l, "crumb: chat sent");
    return 0;
}

/* Feed decrypted service-response bytes; returns handle_control code
 * or 0. Reassembly of chunked messages happens before this. */
static int handle_service_payload(muse_link *l, const uint8_t *data,
                                  size_t len) {
    const uint8_t *frame;
    size_t frame_len;
    if (muse_decode_service_response(data, len, &frame, &frame_len) != 0)
        return 0;
    int64_t stream_id;
    muse_frame_kind kind;
    const uint8_t *inner;
    size_t inner_len;
    if (muse_decode_service_frame(frame, frame_len, &stream_id, &kind,
                                  &inner, &inner_len) != 0)
        return 0;
    if (stream_id == l->chat_sub_stream_id && l->chat_sub_stream_id) {
        if (kind == MUSE_FRAME_RESPONSE) {
            uint64_t status = 0;
            muse_proto_get_varint(inner, inner_len, 1, &status);
            l->chat_sub_pending = 0;
            l->chat_sub_open = status >= 200 && status < 300;
            {
                char diag[160];
                uint64_t end_body = 0;
                muse_proto_get_varint(inner, inner_len, 4, &end_body);
                snprintf(diag, sizeof(diag),
                         "chat diag subscribe status=%lu end_body=%lu",
                         (unsigned long)status,
                         (unsigned long)end_body);
                chat_diag(l, diag);
            }
            const uint8_t *b = NULL; size_t bl = 0;
            if (l->chat_sub_open &&
                muse_proto_get_bytes(inner, inner_len, 3, &b, &bl) == 1 &&
                b && bl)
                chat_feed_ndjson(l, b, bl);
            return 0;
        }
        if (kind == MUSE_FRAME_BODY_CHUNK) {
            const uint8_t *b = NULL; size_t bl = 0;
            if (muse_proto_get_bytes(inner, inner_len, 1, &b, &bl) == 1 &&
                b && bl)
                chat_feed_ndjson(l, b, bl);
            return 0;
        }
        if (kind == MUSE_FRAME_RESET) {
            l->chat_sub_open = 0;
            l->chat_sub_pending = 0;
            l->chat_sub_stream_id = 0;
            /* allow idle to reopen subscribe (presence/approvals
             * must not go stale); clear presence meanwhile */
            l->chat_sub_attempted = 0;
            chat_queue_presence(l, MUSE_PRESENCE_IDLE, "");
            return 0;
        }
        return 0;
    }
    if (stream_id == l->chat_post_stream_id && l->chat_post_stream_id) {
        if (kind == MUSE_FRAME_RESPONSE) {
            uint64_t status = 0;
            muse_proto_get_varint(inner, inner_len, 1, &status);
            const uint8_t *b = NULL; size_t bl = 0;
            muse_proto_get_bytes(inner, inner_len, 3, &b, &bl);
            if (status < 200 || status >= 300) {
                char why[128];
                snprintf(why, sizeof(why),
                         "chat request failed (HTTP %lu)",
                         (unsigned long)status);
                chat_fail_turn(l, why);
                return 0;
            }
            if (b && bl) {
                if (l->chat_ack_len + bl + 1 > l->chat_ack_cap) {
                    size_t cap = (l->chat_ack_len + bl + 1) * 2;
                    char *nb = realloc(l->chat_ack_buf, cap);
                    if (nb) { l->chat_ack_buf = nb; l->chat_ack_cap = cap; }
                }
                if (l->chat_ack_buf) {
                    memcpy(l->chat_ack_buf + l->chat_ack_len, b, bl);
                    l->chat_ack_len += bl;
                    l->chat_ack_buf[l->chat_ack_len] = 0;
                }
            }
            {
                uint64_t end_body = 0;
                muse_proto_get_varint(inner, inner_len, 4, &end_body);
                chat_parse_ack(l, end_body != 0);
            }
            return 0;
        }
        if (kind == MUSE_FRAME_BODY_CHUNK) {
            const uint8_t *b = NULL; size_t bl = 0;
            uint64_t end_body = 0;
            muse_proto_get_varint(inner, inner_len, 2, &end_body);
            if (muse_proto_get_bytes(inner, inner_len, 1, &b, &bl) == 1 &&
                b && bl) {
                if (l->chat_ack_len + bl + 1 > l->chat_ack_cap) {
                    size_t cap = (l->chat_ack_len + bl + 1) * 2;
                    char *nb = realloc(l->chat_ack_buf, cap);
                    if (nb) { l->chat_ack_buf = nb; l->chat_ack_cap = cap; }
                }
                if (l->chat_ack_buf) {
                    memcpy(l->chat_ack_buf + l->chat_ack_len, b, bl);
                    l->chat_ack_len += bl;
                    l->chat_ack_buf[l->chat_ack_len] = 0;
                    chat_parse_ack(l, end_body != 0);
                }
            } else if (end_body) {
                chat_parse_ack(l, 1);
            }
            return 0;
        }
        return 0;
    }
    if (stream_id == l->tts_stream_id && l->tts_stream_id) {
        const uint8_t *b = NULL;
        size_t bl = 0;
        uint64_t end_body = 0;
        if (kind == MUSE_FRAME_RESPONSE) {
            uint64_t status = 0;
            muse_proto_get_varint(inner, inner_len, 1, &status);
            muse_proto_get_bytes(inner, inner_len, 3, &b, &bl);
            muse_proto_get_varint(inner, inner_len, 4, &end_body);
            if (status == 404 && !l->tts_legacy_tried) {
                l->tts_stream_id = 0;
                l->tts_legacy_tried = 1;
                tts_start(l);
                return 0;
            }
            if (status < 200 || status >= 300) {
                char why[96];
                snprintf(why, sizeof(why), "TTS failed (HTTP %lu)",
                         (unsigned long)status);
                l->tts_stream_id = 0;
                l->tts_len = 0;
                chat_queue_event(l, MUSE_CHAT_STATUS, why);
                return 0;
            }
        } else if (kind == MUSE_FRAME_BODY_CHUNK) {
            muse_proto_get_bytes(inner, inner_len, 1, &b, &bl);
            muse_proto_get_varint(inner, inner_len, 2, &end_body);
        } else if (kind == MUSE_FRAME_RESET) {
            l->tts_stream_id = 0;
            l->tts_len = 0;
            chat_queue_event(l, MUSE_CHAT_STATUS, "TTS stream reset");
            return 0;
        } else {
            return 0;
        }
        if (b && bl) {
            if (l->tts_len + bl > 2 * 1024 * 1024) {
                l->tts_stream_id = 0;
                l->tts_len = 0;
                chat_queue_event(l, MUSE_CHAT_STATUS, "TTS too large");
                return 0;
            }
            if (l->tts_len + bl > l->tts_cap) {
                size_t cap = (l->tts_len + bl) * 2;
                uint8_t *nb = realloc(l->tts_buf, cap);
                if (!nb) return 0;
                l->tts_buf = nb;
                l->tts_cap = cap;
            }
            memcpy(l->tts_buf + l->tts_len, b, bl);
            l->tts_len += bl;
        }
        if (end_body) {
            l->tts_stream_id = 0;
            if (l->tts_len > 0) {
                uint8_t *mp3 = malloc(l->tts_len);
                if (mp3) {
                    memcpy(mp3, l->tts_buf, l->tts_len);
                    {
                        char d[96];
                        snprintf(d, sizeof(d),
                                 "chat diag tts done len=%lu",
                                 (unsigned long)l->tts_len);
                        chat_diag(l, d);
                    }
                    chat_queue_audio(l, mp3, l->tts_len);
                }
            } else {
                chat_queue_event(l, MUSE_CHAT_STATUS, "TTS empty");
            }
            l->tts_len = 0;
        }
        return 0;
    }
    if (stream_id != l->control_stream_id) return 0;
    const uint8_t *body = NULL;
    size_t body_len = 0;
    if (kind == MUSE_FRAME_RESPONSE) {
        uint64_t status = 0;
        muse_proto_get_varint(inner, inner_len, 1, &status);
        if (status < 200 || status >= 300) return 2;
        muse_proto_get_bytes(inner, inner_len, 3, &body, &body_len);
    } else if (kind == MUSE_FRAME_BODY_CHUNK) {
        muse_proto_get_bytes(inner, inner_len, 1, &body, &body_len);
    } else if (kind == MUSE_FRAME_RESET) {
        return 1;
    } else {
        return 0;
    }
    if (!body || body_len == 0) return 0;
    if (l->ctrl_len + body_len > CTRL_BUF_CAP) return 1;
    memcpy(l->ctrl_buf + l->ctrl_len, body, body_len);
    l->ctrl_len += body_len;
    for (;;) {
        const uint8_t *json;
        size_t json_len;
        int consumed = muse_decode_control_message(
            l->ctrl_buf, l->ctrl_len, &json, &json_len);
        if (consumed == 0) break;      /* incomplete */
        if (consumed < 0) return 1;    /* malformed */
        int rc = 0;
        if (json_len > 0) rc = handle_control(l, json, json_len);
        memmove(l->ctrl_buf, l->ctrl_buf + consumed,
                l->ctrl_len - (size_t)consumed);
        l->ctrl_len -= (size_t)consumed;
        if (rc != 0) return rc;
    }
    return 0;
}

/* One recv+decrypt+dispatch cycle. timeout_ms bounds the WS read.
 * Returns 0 ok/timeout, else session-ending code. */
static int pump_once(muse_link *l, int timeout_ms) {
    static uint8_t wire[MUSE_WS_MAX_MESSAGE];
    static uint8_t plain[MUSE_WS_MAX_MESSAGE];
    int is_text = 0;
    int n = muse_ws_recv(l->ws, wire, sizeof(wire), &is_text, timeout_ms);
    if (n == MUSE_TPORT_TIMEOUT) return 0;
    if (n < 0) return 1;
    if (is_text) return 1;
    int plen = muse_cipher_decrypt(&l->recv_cipher, NULL, 0, wire,
                                   (size_t)n, plain);
    if (plen < 0) return 1;
    int64_t chunk_id;
    uint32_t idx, total;
    const uint8_t *payload;
    size_t payload_len;
    if (muse_decode_noise_frame(plain, (size_t)plen, &chunk_id, &idx,
                                &total, &payload, &payload_len) != 0)
        return 1;
    if (total == 1) return handle_service_payload(l, payload, payload_len);
    /* multi-chunk reassembly (in-order assumption; SDK sends in order) */
    if (idx == 0) {
        l->reasm_chunk_id = chunk_id;
        l->reasm_total = total;
        l->reasm_got = 0;
        l->reasm_len = 0;
    }
    if (chunk_id != l->reasm_chunk_id || idx != l->reasm_got ||
        l->reasm_len + payload_len > REASM_CAP)
        return 1;
    memcpy(l->reasm + l->reasm_len, payload, payload_len);
    l->reasm_len += payload_len;
    l->reasm_got++;
    if (l->reasm_got == l->reasm_total)
        return handle_service_payload(l, l->reasm, l->reasm_len);
    return 0;
}

int muse_link_step(muse_link *l) {
    switch (l->state) {
    case MUSE_LINK_UNPAIRED:
    case MUSE_LINK_INVALID_PAIRING:
    case MUSE_LINK_AUTH_REJECTED:
    case MUSE_LINK_UNPAIRED_REMOTE:
        /* Re-check files periodically so a transferred pairing is
         * picked up without restarting the app. Auth/unpaired
         * states also re-check: a fresh pairing file fixes them. */
        if (l->state == MUSE_LINK_AUTH_REJECTED ||
            l->state == MUSE_LINK_UNPAIRED_REMOTE) {
            /* Do not hammer the server with a rejected pairing:
             * re-check the file at most once a minute (a fresh
             * pairing transfer is still picked up). */
            uint64_t now = now_ms(l);
            if (now < l->backoff_until_ms)
                return (int)(l->backoff_until_ms - now);
            l->backoff_until_ms = now + 60000;
            muse_pairing_free(l->pairing);
            l->pairing = NULL;
        }
        if (!ensure_pairing(l)) return 2000;
        set_state(l, MUSE_LINK_REFRESH, "pairing loaded");
        return 0;

    case MUSE_LINK_BACKOFF: {
        uint64_t now = now_ms(l);
        if (now < l->backoff_until_ms)
            return (int)(l->backoff_until_ms - now);
        set_state(l, MUSE_LINK_REFRESH, "retrying");
        return 0;
    }

    case MUSE_LINK_REFRESH: {
        if (!ensure_pairing(l)) return 2000;
        int due = refresh_due(l);
        uint64_t now = now_ms(l);
        if (due && (!l->refresh_attempted ||
                    now - l->last_refresh_attempt_ms >= TOKEN_RETRY_MS)) {
            l->refresh_attempted = 1;
            l->last_refresh_attempt_ms = now;
            char host[256], det[512];
            api_host(l, host, sizeof(host));
            snprintf(det, sizeof(det), "refreshing token (%s)", host);
            set_state(l, MUSE_LINK_REFRESH, det);
            muse_api_client api = api_client(l);
            int status = muse_api_refresh(&api, l->pairing, l->state_dir,
                                          l->sdk_token, now_unix(l));
            if (status == 401) {
                set_state(l, MUSE_LINK_AUTH_REJECTED,
                          "token refresh rejected; re-pair required");
                return 5000;
            }
            if (status != 200) {
                /* continue with the old token, but leave the reason
                 * in link.log (fetch_vms will surface it in UI). */
                snprintf(det, sizeof(det), "token refresh: %s",
                         status == 0 && api.last_error[0]
                             ? api.last_error
                             : "failed");
                if (status != 0 && api.last_error[0])
                    snprintf(det, sizeof(det), "token refresh %s",
                             api.last_error);
                else if (status != 0)
                    snprintf(det, sizeof(det),
                             "token refresh failed (HTTP %d)", status);
                link_log(l, MUSE_LINK_REFRESH, det);
            }
        }
        {
            char host[256], det[512];
            api_host(l, host, sizeof(host));
            snprintf(det, sizeof(det), "fetching VMs (%s)", host);
            set_state(l, MUSE_LINK_FETCH_VMS, det);
        }
        return 0;
    }

    case MUSE_LINK_FETCH_VMS: {
        link_crumb(l, "crumb: fetch_vms start");
        muse_api_client api = api_client(l);
        int status = 0;
        int count = muse_api_fetch_vms(&api, l->pairing, l->vms, MAX_VMS,
                                       &status);
        if (count < 0 && status == 401 && !l->token_rejected_once) {
            l->token_rejected_once = 1;
            l->refresh_attempted = 1;
            l->last_refresh_attempt_ms = now_ms(l);
            int rs = muse_api_refresh(&api, l->pairing, l->state_dir,
                                      l->sdk_token, now_unix(l));
            if (rs == 401) {
                set_state(l, MUSE_LINK_AUTH_REJECTED,
                          "device token rejected; re-pair required");
                return 5000;
            }
            if (rs == 200) return 0; /* retry fetch immediately once */
            {
                char why[256];
                if (rs == 0 && api.last_error[0])
                    snprintf(why, sizeof(why), "token refresh: %s",
                             api.last_error);
                else if (api.last_error[0])
                    snprintf(why, sizeof(why), "token refresh %s",
                             api.last_error);
                else
                    snprintf(why, sizeof(why),
                             "token refresh failed (HTTP %d)", rs);
                return enter_backoff(l, why, 1);
            }
        }
        if (count < 0) {
            char why[256];
            if (status == 0 && api.last_error[0])
                snprintf(why, sizeof(why), "fetch_vms: %s",
                         api.last_error);
            else
                snprintf(why, sizeof(why), "fetch_vms failed (HTTP %d)",
                         status);
            return enter_backoff(l, why, status == 401);
        }
        link_crumb(l, "crumb: fetch_vms done");
        l->token_rejected_once = 0;
        l->vm_count = count;
        l->vm_index = muse_api_choose_vm(
            l->vms, count, muse_pairing_preferred_vm_id(l->pairing));
        if (l->vm_index < 0)
            return enter_backoff(l, "no VM available", 0);
        set_state(l, MUSE_LINK_CONNECT_WS, "connecting WSS");
        return 0;
    }

    case MUSE_LINK_CONNECT_WS: {
        char noise_host[256], url[1024], vm_q[384];
        muse_pairing_noise_host(l->pairing, noise_host, sizeof(noise_host));
        quote_component(l->vms[l->vm_index].vm_id, vm_q, sizeof(vm_q));
        snprintf(url, sizeof(url), "wss://%s/v1/noise?vm_id=%s",
                 noise_host, vm_q);
        {
            char det[512];
            snprintf(det, sizeof(det),
                     "WSS diag vm_count=%d vm_id=%s vm_name=%s "
                     "token_len=%lu noise_host=%s",
                     l->vm_count, l->vms[l->vm_index].vm_id,
                     l->vms[l->vm_index].vm_name,
                     (unsigned long)strlen(l->vms[l->vm_index].vm_auth_token),
                     noise_host);
            link_log(l, MUSE_LINK_CONNECT_WS, det);
        }
        {
            char det[256];
            snprintf(det, sizeof(det), "connecting WSS (%s)", noise_host);
            set_state(l, MUSE_LINK_CONNECT_WS, det);
        }
        link_crumb(l, "crumb: WSS connect start");
        int status = 0;
        char ws_err[768] = "";
        l->ws = muse_ws_connect(l->cfg.factory, l->cfg.factory_ctx,
                                l->cfg.destroy, url,
                                l->vms[l->vm_index].vm_auth_token,
                                l->cfg.timeout_ms, &status,
                                ws_err, sizeof(ws_err));
        {
            char det[128];
            snprintf(det, sizeof(det), "crumb: WSS upgrade status=%d",
                     status);
            link_crumb(l, det);
        }
        if (!l->ws) {
            if (status >= 500) {
                uint64_t now = now_ms(l);
                if (!l->wake_attempted ||
                    now - l->last_wake_ms >= WAKE_INTERVAL_MS) {
                    l->wake_attempted = 1;
                    l->last_wake_ms = now;
                    muse_api_client api = api_client(l);
                    int ws_status = muse_api_wake(
                        &api, l->pairing, l->vms[l->vm_index].vm_id);
                    if (ws_status == 0 && api.last_error[0]) {
                        char det[256];
                        snprintf(det, sizeof(det), "wake: %s",
                                 api.last_error);
                        link_log(l, MUSE_LINK_CONNECT_WS, det);
                    }
                }
                return enter_backoff(l, "VM unreachable; wake sent", 0);
            }
            char why[512];
            if (ws_err[0])
                snprintf(why, sizeof(why), "WSS upgrade failed (HTTP %d) %s",
                         status, ws_err);
            else
                snprintf(why, sizeof(why), "WSS upgrade failed (HTTP %d)",
                         status);
            return enter_backoff(l, why, status == 401 || status == 403);
        }
        set_state(l, MUSE_LINK_NOISE, "Noise handshake");
        return 0;
    }

    case MUSE_LINK_NOISE: {
        link_crumb(l, "crumb: noise start");
        char diag[512];
        uint8_t s_priv[32], e_priv[32];
        if (muse_rng_bytes(s_priv, 32) != 0 ||
            muse_rng_bytes(e_priv, 32) != 0)
            return enter_backoff(l, "Noise: RNG failed", 0);
        muse_noise_xx noise;
        uint8_t msg[256];
        static uint8_t in[MUSE_WS_MAX_MESSAGE];
        int init_rc = muse_noise_initiator_init(&noise, s_priv, e_priv);
        int n1 = init_rc == 0
                     ? muse_noise_write_msg1(&noise, NULL, 0, msg) : -1;
        int send1_rc = (n1 == 32)
            ? muse_ws_send_binary(l->ws, msg, (size_t)n1,
                                  l->cfg.timeout_ms)
            : -99;
        snprintf(diag, sizeof(diag),
                 "Noise diag init_rc=%d msg1_len=%d send1_rc=%d",
                 init_rc, n1, send1_rc);
        link_crumb(l, diag);
        if (send1_rc != 0) {
            snprintf(diag, sizeof(diag),
                     "Noise: msg1 send failed (len=%d rc=%d)", n1, send1_rc);
            return enter_backoff(l, diag, 0);
        }
        int is_text = 0;
        int rn = muse_ws_recv(l->ws, in, sizeof(in), &is_text,
                              l->cfg.timeout_ms);
        char hex[49] = "";
        if (rn > 0) {
            static const char hd[] = "0123456789abcdef";
            int hn = rn < 16 ? rn : 16;
            for (int i = 0; i < hn; i++) {
                hex[i * 2] = hd[in[i] >> 4];
                hex[i * 2 + 1] = hd[in[i] & 15];
            }
            hex[hn * 2] = 0;
        }
        snprintf(diag, sizeof(diag),
                 "Noise diag recv rn=%d text=%d opcode=%d close=%d head=%s",
                 rn, is_text, muse_ws_last_opcode(l->ws),
                 muse_ws_last_close_code(l->ws), hex);
        link_crumb(l, diag);
        if (rn < 0 || is_text) {
            snprintf(diag, sizeof(diag),
                     "Noise: recv rn=%d text=%d opcode=%d close=%d head=%s",
                     rn, is_text, muse_ws_last_opcode(l->ws),
                     muse_ws_last_close_code(l->ws), hex);
            return enter_backoff(l, diag, 0);
        }
        /* msg2 is 96 bytes with an empty payload; the official
         * client accepts a longer msg2 carrying a payload
         * (read_message2), so do not require exactly 96. */
        if (rn < 96) {
            snprintf(diag, sizeof(diag),
                     "Noise: msg2 too short rn=%d head=%s", rn, hex);
            return enter_backoff(l, diag, 0);
        }
        int read2_rc = muse_noise_read_msg2(&noise, in, (size_t)rn, NULL);
        snprintf(diag, sizeof(diag),
                 "Noise diag read_msg2 rc=%d payload_len=%d",
                 read2_rc, rn - 96);
        link_crumb(l, diag);
        if (read2_rc < 0) {
            snprintf(diag, sizeof(diag),
                     "Noise: read_msg2 failed rc=%d rn=%d head=%s",
                     read2_rc, rn, hex);
            return enter_backoff(l, diag, 0);
        }
        int n3 = muse_noise_write_msg3(&noise, NULL, 0, msg);
        int send3_rc = (n3 == 64)
            ? muse_ws_send_binary(l->ws, msg, (size_t)n3,
                                  l->cfg.timeout_ms)
            : -99;
        snprintf(diag, sizeof(diag),
                 "Noise diag msg3_len=%d send3_rc=%d", n3, send3_rc);
        link_crumb(l, diag);
        if (send3_rc != 0) {
            snprintf(diag, sizeof(diag),
                     "Noise: msg3 send failed (len=%d rc=%d)", n3, send3_rc);
            return enter_backoff(l, diag, 0);
        }
        muse_noise_split(&noise, &l->send_cipher, &l->recv_cipher);
        l->next_stream_id = 1;
        set_state(l, MUSE_LINK_REGISTER, "opening control stream");
        return 0;
    }

    case MUSE_LINK_REGISTER: {
        link_crumb(l, "crumb: register start");
        /* open control stream (end_body=false), then link.register */
        muse_header hdr = {"Content-Type", "application/json"};
        uint8_t app[512], frame[1024];
        int al = muse_encode_app_request("POST", "/api/gadget/control",
                                         &hdr, 1, NULL, 0, 0,
                                         app, sizeof(app));
        l->control_stream_id = l->next_stream_id++;
        int fl = al > 0 ? muse_encode_service_frame_request(
                              l->control_stream_id, app, (size_t)al,
                              frame, sizeof(frame)) : -1;
        if (fl < 0 ||
            session_send(l, MUSE_SERVICE_GADGET, frame, (size_t)fl) != 0)
            return enter_backoff(l, "control stream open failed", 0);
        make_uuid(l->register_id);
        char json[2048];
        int jl = muse_link_register_json(
            json, sizeof(json), l->register_id,
            muse_pairing_node_id(l->pairing), l->display_name,
            l->version, "{}");
        if (jl < 0 || send_control_json(l, json) != 0)
            return enter_backoff(l, "link.register send failed", 0);
        /* wait for the register reply (bounded pumps) */
        uint64_t deadline = now_ms(l) + (uint64_t)l->cfg.timeout_ms;
        while (!l->registered && now_ms(l) < deadline) {
            int rc = pump_once(l, 1000);
            if (rc == 2)
                return enter_backoff(l, "link.register rejected", 1);
            if (rc == 3) { close_session(l); return 5000; }
            if (rc != 0)
                return enter_backoff(l, "control stream failed", 0);
        }
        if (!l->registered)
            return enter_backoff(l, "link.register timeout", 0);
        return 0; /* state already IDLE via handle_control */
    }

    case MUSE_LINK_IDLE: {
        /* Open the chat subscribe stream proactively (once per
         * session) so approvals.snapshot notifications arrive
         * even when no chat turn is in flight. Failure is not
         * fatal: chat_start_turn retries when sending. */
        if (l->registered && !l->chat_sub_open &&
            !l->chat_sub_pending && !l->chat_sub_attempted) {
            l->chat_sub_attempted = 1;
            if (chat_send_request(l, "/chat/subscribe", "{}",
                                  &l->chat_sub_stream_id) == 0)
                l->chat_sub_pending = 1;
            else
                l->chat_sub_stream_id = 0;
        }
        char *outgoing = NULL;
        uint8_t *voice = NULL;
        size_t voice_len = 0;
        pthread_mutex_lock(&l->lock);
        if (!l->chat_turn_active && l->voice_outgoing) {
            voice = l->voice_outgoing;
            voice_len = l->voice_outgoing_len;
            l->voice_outgoing = NULL;
            l->voice_outgoing_len = 0;
        } else if (l->chat_outgoing && !l->chat_turn_active) {
            outgoing = l->chat_outgoing;
            l->chat_outgoing = NULL;
        }
        pthread_mutex_unlock(&l->lock);
        if (outgoing || voice) {
            int crc = chat_start_turn(l, outgoing, voice, voice_len);
            if (crc > 0) return enter_backoff(l, "connection lost", 0);
        }
        int rc = pump_once(l, 250);
        if (rc == 0 && l->chat_turn_active && l->chat_terminal_seen &&
            now_ms(l) - l->chat_last_event_ms > 3000) {
            chat_diag(l, "chat diag done (terminal + quiet)");
            chat_finish_turn(l, "");
        }
        if (rc == 0 && l->chat_turn_active &&
            now_ms(l) - l->chat_last_event_ms > 120000) {
            chat_fail_turn(l, "chat reply timed out");
        }
        if (rc == 3) { close_session(l); return 5000; }
        if (rc != 0)
            return enter_backoff(l, "connection lost", rc == 2);
        return 0;
    }
    }
    return 1000;
}
