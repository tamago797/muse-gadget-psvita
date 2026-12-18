#include "muse_store.h"
#include "muse_platform.h"
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct muse_pairing {
    json_t *root;
};

static const char *get_str(json_t *obj, const char *key) {
    if (!obj || !key) return NULL;
    json_t *v = json_object_get(obj, key);
    return json_is_string(v) ? json_string_value(v) : NULL;
}

static int node_id_valid(const char *s) {
    /* [a-z]+-[0-9a-f]{6} */
    if (!s) return 0;
    const char *dash = strchr(s, '-');
    if (!dash || dash == s) return 0;
    for (const char *p = s; p < dash; p++)
        if (*p < 'a' || *p > 'z') return 0;
    if (strlen(dash + 1) != 6) return 0;
    for (const char *p = dash + 1; *p; p++)
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')))
            return 0;
    return 1;
}

static int non_empty(const char *s) {
    if (!s) return 0;
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') s++;
    return *s != 0;
}

muse_store_status muse_pairing_parse(const char *json_text,
                                     muse_pairing **out) {
    if (!out) return MUSE_STORE_INVALID;
    *out = NULL;
    if (!json_text) return MUSE_STORE_INVALID;
    json_error_t err;
    json_t *root = json_loads(json_text, 0, &err);
    if (!root || !json_is_object(root)) {
        json_decref(root);
        return MUSE_STORE_INVALID;
    }
    const char *access = get_str(root, "access_token");
    const char *refresh = get_str(root, "refresh_token");
    const char *node_id = get_str(root, "node_id");
    json_t *stamp = json_object_get(root, "access_token_saved_at");
    int stamp_ok = !stamp || json_is_number(stamp);
    if (!non_empty(access) || !non_empty(refresh) ||
        !node_id_valid(node_id) || !stamp_ok) {
        json_decref(root);
        return MUSE_STORE_INVALID;
    }
    muse_pairing *p = calloc(1, sizeof(*p));
    if (!p) { json_decref(root); return MUSE_STORE_IOERR; }
    p->root = root;
    *out = p;
    return MUSE_STORE_OK;
}

muse_store_status muse_identity_parse(const char *json_text,
                                      muse_identity *out) {
    if (!out) return MUSE_STORE_INVALID;
    memset(out, 0, sizeof(*out));
    if (!json_text) return MUSE_STORE_INVALID;
    json_error_t err;
    json_t *root = json_loads(json_text, 0, &err);
    if (!root || !json_is_object(root)) {
        json_decref(root);
        return MUSE_STORE_INVALID;
    }
    const char *mac = get_str(root, "mac");
    muse_store_status st = MUSE_STORE_INVALID;
    if (mac && strlen(mac) < sizeof(out->mac)) {
        /* collect hex digits; node_id = gadget-<last 6 hex lowercase> */
        char hex[64];
        size_t hn = 0;
        for (const char *p = mac; *p && hn < sizeof(hex) - 1; p++) {
            char c = *p;
            if (c >= 'A' && c <= 'F') c += 'a' - 'A';
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))
                hex[hn++] = c;
        }
        hex[hn] = 0;
        if (hn >= 6) {
            snprintf(out->mac, sizeof(out->mac), "%s", mac);
            snprintf(out->node_id, sizeof(out->node_id), "gadget-%s",
                     hex + hn - 6);
            out->present = 1;
            st = MUSE_STORE_OK;
        }
    }
    json_decref(root);
    return st;
}

static muse_store_status load_file(const char *dir, const char *name,
                                   char **text) {
    char path[512];
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path))
        return MUSE_STORE_IOERR;
    if (!muse_file_exists(path)) return MUSE_STORE_MISSING;
    if (muse_file_read(path, text, NULL) != 0) return MUSE_STORE_IOERR;
    return MUSE_STORE_OK;
}

muse_store_status muse_store_load_identity(const char *dir,
                                           muse_identity *out) {
    char *text = NULL;
    muse_store_status st = load_file(dir, "identity.json", &text);
    if (st != MUSE_STORE_OK) { memset(out, 0, sizeof(*out)); return st; }
    st = muse_identity_parse(text, out);
    free(text);
    return st;
}

muse_store_status muse_store_load_pairing(const char *dir,
                                          muse_pairing **out) {
    char *text = NULL;
    muse_store_status st = load_file(dir, "pairing.json", &text);
    if (st != MUSE_STORE_OK) { *out = NULL; return st; }
    st = muse_pairing_parse(text, out);
    free(text);
    return st;
}

void muse_pairing_free(muse_pairing *p) {
    if (!p) return;
    json_decref(p->root);
    free(p);
}

const char *muse_pairing_access_token(const muse_pairing *p) {
    return p ? get_str(p->root, "access_token") : NULL;
}
const char *muse_pairing_refresh_token(const muse_pairing *p) {
    return p ? get_str(p->root, "refresh_token") : NULL;
}
const char *muse_pairing_node_id(const muse_pairing *p) {
    return p ? get_str(p->root, "node_id") : NULL;
}
const char *muse_pairing_username(const muse_pairing *p) {
    const char *s = p ? get_str(p->root, "username") : NULL;
    return s ? s : "";
}
const char *muse_pairing_preferred_vm_id(const muse_pairing *p) {
    const char *s = p ? get_str(p->root, "preferred_vm_id") : NULL;
    return s ? s : "";
}
const char *muse_pairing_sdk_token_hint(const muse_pairing *p) {
    const char *s = p ? get_str(p->root, "sdk_token_hint") : NULL;
    return s ? s : "";
}
int64_t muse_pairing_saved_at(const muse_pairing *p) {
    if (!p) return 0;
    json_t *v = json_object_get(p->root, "access_token_saved_at");
    return json_is_number(v) ? (int64_t)json_number_value(v) : 0;
}

void muse_pairing_api_root(const muse_pairing *p, char *out, size_t cap) {
    const char *v = p ? get_str(p->root, "api_url_v2") : NULL;
    if (!v || !*v ||
        (strcmp(v, "https://api.muse.ai") != 0 &&
         strcmp(v, "https://hatch-api.meta.ai") != 0))
        v = MUSE_DEFAULT_API_ROOT;
    snprintf(out, cap, "%s", v);
}

void muse_pairing_noise_host(const muse_pairing *p, char *out, size_t cap) {
    const char *v = p ? get_str(p->root, "noise_host") : NULL;
    if (!v || strcmp(v, MUSE_DEFAULT_NOISE_HOST) != 0)
        v = MUSE_DEFAULT_NOISE_HOST;
    snprintf(out, cap, "%s", v);
}

int muse_pairing_update_tokens(muse_pairing *p, const char *dir,
                               const char *access_token,
                               const char *refresh_token, int64_t saved_at) {
    if (json_object_set_new(p->root, "access_token",
                            json_string(access_token)) != 0 ||
        json_object_set_new(p->root, "refresh_token",
                            json_string(refresh_token)) != 0 ||
        json_object_set_new(p->root, "access_token_saved_at",
                            json_integer((json_int_t)saved_at)) != 0)
        return -1;
    char *text = json_dumps(p->root, JSON_COMPACT);
    if (!text) return -1;
    char path[512];
    int rc = -1;
    if (snprintf(path, sizeof(path), "%s/pairing.json", dir) <
        (int)sizeof(path))
        rc = muse_file_write_atomic(path, text, strlen(text));
    free(text);
    return rc;
}

char *muse_store_load_sdk_token(const char *dir) {
    char *text = NULL;
    if (load_file(dir, "sdk_token", &text) != MUSE_STORE_OK || !text)
        return NULL;
    /* trim whitespace */
    char *start = text;
    while (*start == ' ' || *start == '\t' || *start == '\n' ||
           *start == '\r')
        start++;
    size_t n = strlen(start);
    while (n && (start[n-1] == ' ' || start[n-1] == '\t' ||
                 start[n-1] == '\n' || start[n-1] == '\r'))
        start[--n] = 0;
    if (!n) { free(text); return NULL; }
    char *copy = strdup(start);
    free(text);
    return copy;
}
