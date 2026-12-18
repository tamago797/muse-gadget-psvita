/* identity.json / pairing.json / sdk_token storage (jansson).
 *
 * Files live in a state directory (Vita: ux0:/data/muse/). They are
 * created by pairing on a BLE-capable Linux/Pi and transferred here;
 * this client never pairs by itself. Token values must never be
 * shown on screen or logged.
 *
 * Validation mirrors the official Linux client (config.pairing_problem):
 * pairing must carry non-empty access_token + refresh_token and a
 * node_id matching [a-z]+-[0-9a-f]{6}; a pairing without node_id is
 * unusable and must be re-paired. Server hosts are allow-listed the
 * same way (server_hosts.py): api_url_v2 only https://api.muse.ai
 * (or the legacy hatch-api origin), noise_host only the Muse Noise
 * ingress; anything else falls back to the default. This stops a
 * tampered pairing file from sending credentials elsewhere.
 */
#ifndef MUSE_STORE_H
#define MUSE_STORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MUSE_DEFAULT_API_ROOT "https://api.muse.ai"
#define MUSE_DEFAULT_NOISE_HOST "hatch.metaaivm.com"

typedef enum {
    MUSE_STORE_OK = 0,
    MUSE_STORE_MISSING,   /* file not present: not paired */
    MUSE_STORE_INVALID,   /* present but unusable: re-pair required */
    MUSE_STORE_IOERR
} muse_store_status;

typedef struct {
    char mac[32];
    char node_id[64]; /* derived: gadget-<last 6 hex of mac> */
    int present;
} muse_identity;

typedef struct muse_pairing muse_pairing; /* opaque, holds jansson root */

muse_store_status muse_store_load_identity(const char *dir,
                                           muse_identity *out);
muse_store_status muse_store_load_pairing(const char *dir,
                                          muse_pairing **out);
void muse_pairing_free(muse_pairing *p);

/* Field accessors: never log the token ones. */
const char *muse_pairing_access_token(const muse_pairing *p);
const char *muse_pairing_refresh_token(const muse_pairing *p);
const char *muse_pairing_node_id(const muse_pairing *p);
const char *muse_pairing_username(const muse_pairing *p);
const char *muse_pairing_preferred_vm_id(const muse_pairing *p);
const char *muse_pairing_sdk_token_hint(const muse_pairing *p);
int64_t muse_pairing_saved_at(const muse_pairing *p);
/* Allow-listed values (fall back to defaults when not allowed). */
void muse_pairing_api_root(const muse_pairing *p, char *out, size_t cap);
void muse_pairing_noise_host(const muse_pairing *p, char *out, size_t cap);

/* Replace the token pair atomically in memory and on disk, preserving
 * every other field. saved_at is unix seconds. */
int muse_pairing_update_tokens(muse_pairing *p, const char *dir,
                               const char *access_token,
                               const char *refresh_token, int64_t saved_at);

/* SDK token from <dir>/sdk_token (trimmed), or NULL. Caller frees.
 * Never log it. */
char *muse_store_load_sdk_token(const char *dir);

/* Parse helpers exposed for tests: parse pairing JSON text.
 * Returns MUSE_STORE_OK and a pairing, or MUSE_STORE_INVALID. */
muse_store_status muse_pairing_parse(const char *json_text,
                                     muse_pairing **out);
muse_store_status muse_identity_parse(const char *json_text,
                                      muse_identity *out);

#ifdef __cplusplus
}
#endif
#endif
