/* Minimal WebSocket client (RFC 6455) over muse_transport.
 *
 * Chosen over wslay: the client needs only binary messages,
 * ping/pong and close; a small self-written client keeps host and
 * Vita on identical, fully host-testable code (wslay has no host
 * headers here and its callback I/O model adds glue either way).
 * Client frames are masked as required; server frames must be
 * unmasked. Fragmented messages are reassembled up to
 * MUSE_WS_MAX_MESSAGE. The upgrade response's Sec-WebSocket-Accept
 * is verified.
 */
#ifndef MUSE_WS_H
#define MUSE_WS_H

#include "muse_transport.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MUSE_WS_MAX_MESSAGE (128 * 1024)

typedef struct muse_ws muse_ws;

/* Connect + upgrade. url is wss://host/path?query (ws:// for tests).
 * bearer may be NULL. On upgrade HTTP failure returns NULL and
 * *http_status_out (if given) holds the status (401/403/5xx matter
 * to the link state machine); 0 means transport failure. */
muse_ws *muse_ws_connect(muse_transport_factory factory, void *factory_ctx,
                         muse_transport_destroy destroy,
                         const char *url, const char *bearer,
                         int timeout_ms, int *http_status_out,
                         char *err_out, size_t err_cap);

/* Send one binary message. 0 ok, MUSE_TPORT_ERR failure. */
int muse_ws_send_binary(muse_ws *ws, const uint8_t *data, size_t len,
                        int timeout_ms);
/* Receive one complete message. Returns length >= 0 (binary or
 * text; *is_text set), MUSE_TPORT_TIMEOUT, MUSE_TPORT_ERR, or
 * MUSE_WS_CLOSED when the peer sent close / EOF. Ping is answered
 * with pong internally. */
#define MUSE_WS_CLOSED (-3)
int muse_ws_recv(muse_ws *ws, uint8_t *buf, size_t cap, int *is_text,
                 int timeout_ms);
void muse_ws_close(muse_ws *ws); /* sends close frame, frees */
/* Diagnostics from the last received frame (0 / -1 if none). */
int muse_ws_last_opcode(const muse_ws *ws);
int muse_ws_last_close_code(const muse_ws *ws);

#ifdef __cplusplus
}
#endif
#endif
