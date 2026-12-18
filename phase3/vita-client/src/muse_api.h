/* Muse device API: token refresh, fetch_vms, vm wake.
 * Endpoints/fields mirror the official Linux client (muse_api.py).
 * Platform-independent; transport injected.
 */
#ifndef MUSE_API_H
#define MUSE_API_H

#include "muse_store.h"
#include "muse_transport.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    muse_transport_factory factory;
    void *factory_ctx;
    muse_transport_destroy destroy;
    int timeout_ms;
    /* Last transport failure detail (status 0), for UI/log.
     * Never contains token material. */
    char last_error[192];
} muse_api_client;

typedef struct {
    char vm_id[128];
    char vm_name[128];
    char vm_auth_token[1024]; /* per-VM bearer; never log */
    int is_default;
} muse_vm;

/* Refresh the token pair. On success updates pairing in memory and
 * on disk. Returns HTTP status (200 ok), 0 transport failure,
 * -1 local error. 401 = pairing revoked, must re-pair. */
int muse_api_refresh(muse_api_client *api, muse_pairing *pairing,
                     const char *state_dir, const char *sdk_token,
                     int64_t now_unix);

/* Fetch VM list. Returns count >= 0, or -status / 0 on failure:
 * return value is count on success; on failure *http_status_out
 * holds status (0 = transport) and return is -1. */
int muse_api_fetch_vms(muse_api_client *api, muse_pairing *pairing,
                       muse_vm *vms, int max_vms, int *http_status_out);

/* Choose VM: preferred_vm_id if present in list, else default,
 * else first. Returns index or -1. */
int muse_api_choose_vm(const muse_vm *vms, int count,
                       const char *preferred_vm_id);

/* Wake a suspended VM. Returns HTTP status or 0. */
int muse_api_wake(muse_api_client *api, muse_pairing *pairing,
                  const char *vm_id);

/* Derive vm_id from an entry: vm_id field, else first host label of
 * vm_url (letters/digits/dashes). Exposed for tests. */
void muse_api_vm_session_id(const char *vm_id, const char *vm_url,
                            char *out, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
