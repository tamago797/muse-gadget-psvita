#include "muse_transport.h"

int muse_transport_write_all(muse_transport *t, const uint8_t *buf,
                             size_t len, int timeout_ms) {
    size_t sent = 0;
    while (sent < len) {
        int n = t->write(t, buf + sent, len - sent, timeout_ms);
        if (n <= 0) return MUSE_TPORT_ERR;
        sent += (size_t)n;
    }
    return 0;
}
