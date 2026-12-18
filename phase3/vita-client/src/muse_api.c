#include "muse_api.h"
#include "muse_http.h"
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define USER_AGENT "musegadget/0.1.0 (PS Vita; 3.65)"

static void copy_str(char *out, size_t cap, const char *s) {
    snprintf(out, cap, "%s", s ? s : "");
}

void muse_api_vm_session_id(const char *vm_id, const char *vm_url,
                            char *out, size_t cap) {
    out[0] = 0;
    if (vm_id && *vm_id) {
        if (strlen(vm_id) >= cap) return; /* never truncate an id */
        copy_str(out, cap, vm_id);
        return;
    }
    if (!vm_url) return;
    const char *host = strstr(vm_url, "://");
    if (!host) return;
    host += 3;
    const char *dot = strchr(host, '.');
    if (!dot || dot == host) return;
    size_t n = (size_t)(dot - host);
    if (n >= cap) return;
    for (size_t i = 0; i < n; i++) {
        char c = host[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-'))
            return;
    }
    memcpy(out, host, n);
    out[n] = 0;
}


/* Sanitized response-body snippet for diagnostics: printable ASCII,
 * max 300 chars, any secret occurrence redacted wholesale. */
static void set_http_error(muse_api_client *api, int status,
                           const char *body,
                           const char *secret1, const char *secret2) {
    char clean[301]; size_t n = 0;
    if (body) for (const char *c = body; *c && n < 300; c++)
        clean[n++] = (*c >= 32 && *c < 127) ? *c : '.';
    clean[n] = 0;
    const char *secrets[2] = {secret1, secret2};
    for (int i = 0; i < 2; i++)
        if (secrets[i] && strlen(secrets[i]) >= 8 &&
            strstr(clean, secrets[i])) { strcpy(clean, "[redacted]"); break; }
    snprintf(api->last_error, sizeof(api->last_error),
             "HTTP %d body: %s", status, clean[0] ? clean : "(empty)");
}

int muse_api_refresh(muse_api_client *api, muse_pairing *pairing,
                     const char *state_dir, const char *sdk_token,
                     int64_t now_unix) {
    char root[256], url[512];
    muse_pairing_api_root(pairing, root, sizeof(root));
    snprintf(url, sizeof(url), "%s/device_token/refresh", root);

    /* refresh token may already carry the hatch_refresh: prefix;
     * take the last segment so it is never doubled. */
    const char *refresh = muse_pairing_refresh_token(pairing);
    const char *raw = strrchr(refresh, ':');
    raw = raw ? raw + 1 : refresh;
    char auth[1200];
    snprintf(auth, sizeof(auth), "Bearer hatch_refresh:%s", raw);

    json_t *body_obj = json_object();
    json_object_set_new(body_obj, "device_id",
                        json_string(muse_pairing_node_id(pairing)));
    if (sdk_token && *sdk_token)
        json_object_set_new(body_obj, "sdk_token", json_string(sdk_token));
    char *body = json_dumps(body_obj, JSON_COMPACT);
    json_decref(body_obj);
    if (!body) return -1;

    muse_http_header headers[] = {
        {"Authorization", auth},
        {"Content-Type", "application/json"},
        {"User-Agent", USER_AGENT},
    };
    muse_http_response resp;
    int rc = muse_http_request(api->factory, api->factory_ctx, api->destroy,
                               "POST", url, headers, 3, body,
                               api->timeout_ms, &resp);
    free(body);
    if (rc != 0) {
        snprintf(api->last_error, sizeof(api->last_error), "%s",
                 resp.error[0] ? resp.error : "transport failed");
        return 0;
    }
    int status = resp.status;
    if (status == 200 && resp.body) {
        json_error_t err;
        json_t *data = json_loads(resp.body, 0, &err);
        json_t *payload = data ? json_object_get(data, "payload") : NULL;
        json_t *obj = json_is_object(payload) ? payload : data;
        const char *access = NULL, *new_refresh = NULL;
        if (json_is_object(obj)) {
            json_t *a = json_object_get(obj, "access_token");
            json_t *r = json_object_get(obj, "refresh_token");
            if (json_is_string(a)) access = json_string_value(a);
            if (json_is_string(r)) new_refresh = json_string_value(r);
        }
        if (access && *access && new_refresh && *new_refresh) {
            /* copy before decref: update copies into pairing root */
            char *a_copy = strdup(access);
            char *r_copy = strdup(new_refresh);
            int urc = muse_pairing_update_tokens(pairing, state_dir,
                                                 a_copy, r_copy, now_unix);
            free(a_copy);
            free(r_copy);
            json_decref(data);
            muse_http_response_free(&resp);
            return urc == 0 ? 200 : -1;
        }
        json_decref(data);
        muse_http_response_free(&resp);
        return -1; /* 200 but no tokens: do not overwrite credentials */
    }
    if (status != 200)
        set_http_error(api, status, resp.body, sdk_token, raw);
    muse_http_response_free(&resp);
    return status;
}

int muse_api_fetch_vms(muse_api_client *api, muse_pairing *pairing,
                       muse_vm *vms, int max_vms, int *http_status_out) {
    if (http_status_out) *http_status_out = 0;
    char root[256], url[512], auth[4096];
    muse_pairing_api_root(pairing, root, sizeof(root));
    snprintf(url, sizeof(url), "%s/fetch_vms", root);
    snprintf(auth, sizeof(auth), "Bearer %s",
             muse_pairing_access_token(pairing));
    muse_http_header headers[] = {
        {"Authorization", auth},
        {"X-API-Version", "1.0.0"},
        {"User-Agent", USER_AGENT},
    };
    muse_http_response resp;
    int rc = muse_http_request(api->factory, api->factory_ctx, api->destroy,
                               "GET", url, headers, 3, NULL,
                               api->timeout_ms, &resp);
    if (rc != 0) {
        snprintf(api->last_error, sizeof(api->last_error), "%s",
                 resp.error[0] ? resp.error : "transport failed");
        return -1;
    }
    if (http_status_out) *http_status_out = resp.status;
    if (resp.status != 200 || !resp.body) {
        if (resp.status != 200)
            set_http_error(api, resp.status, resp.body,
                           muse_pairing_access_token(pairing), NULL);
        muse_http_response_free(&resp);
        return -1;
    }
    json_error_t err;
    json_t *data = json_loads(resp.body, 0, &err);
    muse_http_response_free(&resp);
    if (!data || !json_is_object(data)) { json_decref(data); return -1; }
    if (json_object_get(data, "error_title") ||
        json_object_get(data, "backend_error_code")) {
        json_decref(data);
        return -1;
    }
    json_t *list = json_object_get(data, "vm_list");
    if (!json_is_array(list)) { json_decref(data); return -1; }
    int count = 0;
    size_t i;
    json_t *entry;
    json_array_foreach(list, i, entry) {
        if (count >= max_vms) break;
        if (!json_is_object(entry)) continue;
        json_t *url_v = json_object_get(entry, "vm_ws_url");
        if (!json_is_string(url_v))
            url_v = json_object_get(entry, "vm_url");
        json_t *tok_v = json_object_get(entry, "vm_auth_token");
        if (!json_is_string(url_v) || !json_is_string(tok_v)) continue;
        if (!*json_string_value(url_v) || !*json_string_value(tok_v))
            continue; /* official: keep only entries with url+token */
        if (strlen(json_string_value(tok_v)) >=
            sizeof(((muse_vm *)0)->vm_auth_token))
            continue; /* never send a truncated bearer */
        muse_vm *vm = &vms[count];
        memset(vm, 0, sizeof(*vm));
        json_t *id_v = json_object_get(entry, "vm_id");
        json_t *name_v = json_object_get(entry, "vm_name");
        muse_api_vm_session_id(json_is_string(id_v) ?
                                   json_string_value(id_v) : "",
                               json_string_value(url_v),
                               vm->vm_id, sizeof(vm->vm_id));
        copy_str(vm->vm_name, sizeof(vm->vm_name),
                 json_is_string(name_v) ? json_string_value(name_v) : "");
        copy_str(vm->vm_auth_token, sizeof(vm->vm_auth_token),
                 json_string_value(tok_v));
        vm->is_default = json_is_true(json_object_get(entry, "default"));
        count++;
    }
    json_decref(data);
    return count;
}

int muse_api_choose_vm(const muse_vm *vms, int count,
                       const char *preferred_vm_id) {
    if (count <= 0) return -1;
    if (preferred_vm_id && *preferred_vm_id)
        for (int i = 0; i < count; i++)
            if (strcmp(vms[i].vm_id, preferred_vm_id) == 0) return i;
    for (int i = 0; i < count; i++)
        if (vms[i].is_default) return i;
    return 0;
}

int muse_api_wake(muse_api_client *api, muse_pairing *pairing,
                  const char *vm_id) {
    char root[256], url[512], auth[4096];
    muse_pairing_api_root(pairing, root, sizeof(root));
    snprintf(url, sizeof(url), "%s/vm/wake", root);
    snprintf(auth, sizeof(auth), "Bearer %s",
             muse_pairing_access_token(pairing));
    json_t *body_obj = json_object();
    json_object_set_new(body_obj, "vm_id", json_string(vm_id));
    char *body = json_dumps(body_obj, JSON_COMPACT);
    json_decref(body_obj);
    if (!body) return 0;
    muse_http_header headers[] = {
        {"Authorization", auth},
        {"X-API-Version", "1.0.0"},
        {"Content-Type", "application/json"},
        {"User-Agent", USER_AGENT},
    };
    muse_http_response resp;
    int rc = muse_http_request(api->factory, api->factory_ctx, api->destroy,
                               "POST", url, headers, 4, body,
                               api->timeout_ms, &resp);
    free(body);
    if (rc != 0) {
        snprintf(api->last_error, sizeof(api->last_error), "%s",
                 resp.error[0] ? resp.error : "transport failed");
        return 0;
    }
    int status = resp.status;
    if (status != 200)
        set_http_error(api, status, resp.body,
                       muse_pairing_access_token(pairing), NULL);
    muse_http_response_free(&resp);
    return status;
}
