#include "muse_link.h"
#include "muse_platform.h"
#include "muse_proto.h"
#include "muse_ws.h"
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    char detail[256];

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
    char path[512], line[512];
    if (snprintf(path, sizeof(path), "%s/link.log", l->state_dir) >=
        (int)sizeof(path))
        return;
    int n = snprintf(line, sizeof(line), "[%lld] state=%s %s\n",
                     (long long)now_unix(l), muse_link_state_name(s),
                     detail ? detail : "");
    if (n > 0) muse_file_append(path, line, (size_t)n);
}

static void set_state(muse_link *l, muse_link_state s, const char *detail) {
    l->state = s;
    snprintf(l->detail, sizeof(l->detail), "%s", detail ? detail : "");
    link_log(l, s, l->detail);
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
    set_state(l, MUSE_LINK_UNPAIRED, "not paired");
    return l;
}

static void close_session(muse_link *l) {
    if (l->ws) { muse_ws_close(l->ws); l->ws = NULL; }
    l->registered = 0;
    l->ctrl_len = 0;
    l->reasm_len = 0;
    l->reasm_got = 0;
}

void muse_link_destroy(muse_link *l) {
    if (!l) return;
    close_session(l);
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
    muse_store_status st =
        muse_store_load_pairing(l->state_dir, &l->pairing);
    if (st == MUSE_STORE_MISSING) {
        set_state(l, MUSE_LINK_UNPAIRED, "pairing.json not found");
        return 0;
    }
    if (st != MUSE_STORE_OK) {
        set_state(l, MUSE_LINK_INVALID_PAIRING,
                  "pairing.json invalid; re-pair required");
        return 0;
    }
    free(l->sdk_token);
    l->sdk_token = muse_store_load_sdk_token(l->state_dir);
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
    if (stream_id != l->control_stream_id) return 0; /* chat etc: later */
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
            char host[256], det[256];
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
                if (status != 0)
                    snprintf(det, sizeof(det),
                             "token refresh failed (HTTP %d)", status);
                link_log(l, MUSE_LINK_REFRESH, det);
            }
        }
        {
            char host[256], det[256];
            api_host(l, host, sizeof(host));
            snprintf(det, sizeof(det), "fetching VMs (%s)", host);
            set_state(l, MUSE_LINK_FETCH_VMS, det);
        }
        return 0;
    }

    case MUSE_LINK_FETCH_VMS: {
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
        char noise_host[256], url[640];
        muse_pairing_noise_host(l->pairing, noise_host, sizeof(noise_host));
        /* vm_id is [A-Za-z0-9-] by construction; no escaping needed */
        snprintf(url, sizeof(url), "wss://%s/v1/noise?vm_id=%s",
                 noise_host, l->vms[l->vm_index].vm_id);
        {
            char det[256];
            snprintf(det, sizeof(det), "connecting WSS (%s)", noise_host);
            set_state(l, MUSE_LINK_CONNECT_WS, det);
        }
        int status = 0;
        char ws_err[192] = "";
        l->ws = muse_ws_connect(l->cfg.factory, l->cfg.factory_ctx,
                                l->cfg.destroy, url,
                                l->vms[l->vm_index].vm_auth_token,
                                l->cfg.timeout_ms, &status,
                                ws_err, sizeof(ws_err));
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
            char why[256];
            if (status == 0 && ws_err[0])
                snprintf(why, sizeof(why), "WSS: %s", ws_err);
            else
                snprintf(why, sizeof(why), "WSS upgrade failed (HTTP %d)",
                         status);
            return enter_backoff(l, why, status == 401 || status == 403);
        }
        set_state(l, MUSE_LINK_NOISE, "Noise handshake");
        return 0;
    }

    case MUSE_LINK_NOISE: {
        uint8_t s_priv[32], e_priv[32];
        if (muse_rng_bytes(s_priv, 32) != 0 ||
            muse_rng_bytes(e_priv, 32) != 0)
            return enter_backoff(l, "RNG failed", 0);
        muse_noise_xx noise;
        uint8_t msg[256];
        static uint8_t in[MUSE_WS_MAX_MESSAGE];
        int ok = muse_noise_initiator_init(&noise, s_priv, e_priv) == 0;
        int n = ok ? muse_noise_write_msg1(&noise, NULL, 0, msg) : -1;
        ok = ok && n == 32 &&
             muse_ws_send_binary(l->ws, msg, (size_t)n,
                                 l->cfg.timeout_ms) == 0;
        int is_text = 0;
        int rn = ok ? muse_ws_recv(l->ws, in, sizeof(in), &is_text,
                                   l->cfg.timeout_ms) : -1;
        ok = ok && rn == 96 && !is_text &&
             muse_noise_read_msg2(&noise, in, (size_t)rn, NULL) == 0;
        n = ok ? muse_noise_write_msg3(&noise, NULL, 0, msg) : -1;
        ok = ok && n == 64 &&
             muse_ws_send_binary(l->ws, msg, (size_t)n,
                                 l->cfg.timeout_ms) == 0;
        if (!ok) return enter_backoff(l, "Noise handshake failed", 0);
        muse_noise_split(&noise, &l->send_cipher, &l->recv_cipher);
        l->next_stream_id = 1;
        set_state(l, MUSE_LINK_REGISTER, "opening control stream");
        return 0;
    }

    case MUSE_LINK_REGISTER: {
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
        int rc = pump_once(l, 250);
        if (rc == 3) { close_session(l); return 5000; }
        if (rc != 0)
            return enter_backoff(l, "connection lost", rc == 2);
        return 0;
    }
    }
    return 1000;
}
