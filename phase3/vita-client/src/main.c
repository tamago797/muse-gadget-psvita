/*
 * Muse Gadget for PS Vita - Phase 3 milestone 2.
 *
 * Boot: protocol self-tests (8 checks, as milestone 1), then the
 * link state machine runs on a worker thread: refresh -> fetch_vms
 * -> WSS -> Noise -> link.register -> idle. Without
 * ux0:/data/muse/pairing.json it stays in "unpaired" and never
 * touches the network. Token values are never displayed.
 * START exits.
 */
#include <stdio.h>
#include <string.h>
#include <psp2/ctrl.h>
#include <psp2/io/fcntl.h>
#include <psp2/kernel/processmgr.h>
#include <vita2d.h>
#include "muse_crypto.h"
#include "muse_proto.h"
#include "muse_link.h"
#include "muse_platform.h"
#include "muse_transport.h"
#include <psp2/kernel/threadmgr.h>
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/sysmodule.h>

#define MAX_RESULTS 16
static char results[MAX_RESULTS][64];
static int nresults = 0, nfail = 0;

static void report(const char *name, int ok) {
    if (nresults < MAX_RESULTS)
        snprintf(results[nresults++], 64, "%s  %s", ok ? "PASS" : "FAIL", name);
    if (!ok) nfail++;
}

static int hexeq(const uint8_t *data, size_t len, const char *hex) {
    if (strlen(hex) != len * 2) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned int b;
        sscanf(hex + 2*i, "%2x", &b);
        if (data[i] != b) return 0;
    }
    return 1;
}

static void run_self_tests(void) {
    uint8_t a[32], b[32], out[64];
    /* X25519 RFC 7748 */
    static const uint8_t scalar[32] = {
        0xa5,0x46,0xe3,0x6b,0xf0,0x52,0x7c,0x9d,0x3b,0x16,0x15,0x4b,0x82,0x46,0x5e,0xdd,
        0x62,0x14,0x4c,0x0a,0xc1,0xfc,0x5a,0x18,0x50,0x6a,0x22,0x44,0xba,0x44,0x9a,0xc4};
    static const uint8_t u[32] = {
        0xe6,0xdb,0x68,0x67,0x58,0x30,0x30,0xdb,0x35,0x94,0xc1,0xa4,0x24,0xb1,0x5f,0x7c,
        0x72,0x66,0x24,0xec,0x26,0xb3,0x35,0x3b,0x10,0xa9,0x03,0xa6,0xd0,0xab,0x1c,0x4c};
    report("x25519 rfc7748", muse_x25519(out, scalar, u) == 0 && hexeq(out, 32,
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
    memset(a, 0, 32);
    muse_aes256_gcm_encrypt(a, (uint8_t[12]){0}, NULL, 0, (uint8_t[16]){0}, 16, out);
    report("aes256-gcm nist", hexeq(out, 32,
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"));

    /* Noise XX fixed-key vectors from the Python spike */
    muse_noise_xx ini, res;
    uint8_t s1[32], e1[32], s2[32], e2[32], msg[256], payload[64];
    memset(s1, 1, 32); memset(e1, 2, 32); memset(s2, 3, 32); memset(e2, 4, 32);
    int ok = muse_noise_initiator_init(&ini, s1, e1) == 0 &&
             muse_noise_responder_init(&res, s2, e2) == 0;
    int n = muse_noise_write_msg1(&ini, NULL, 0, msg);
    ok = ok && n == 32 && hexeq(msg, 32,
        "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59");
    ok = ok && muse_noise_read_msg1(&res, msg, n, payload) == 0;
    n = muse_noise_write_msg2(&res, NULL, 0, msg);
    ok = ok && n == 96;
    ok = ok && muse_noise_read_msg2(&ini, msg, n, payload) == 0;
    n = muse_noise_write_msg3(&ini, NULL, 0, msg);
    ok = ok && n == 64 && hexeq(msg, 64,
        "599b61d8987775d21570135cae3d36e5cdf4629e9dd0f9506de827d8ee9e17e"
        "da845bfcf692848f4d993ecab3fbf0d841856f8f76f84068dd846fb34590c860f");
    ok = ok && muse_noise_read_msg3(&res, msg, n, payload) == 0;
    report("noise xx handshake == spike", ok);

    muse_cipher_state isend, irecv, rsend, rrecv;
    muse_noise_split(&ini, &isend, &irecv);
    muse_noise_split(&res, &rsend, &rrecv);
    uint8_t wire[64], plain[64];
    size_t w = muse_cipher_encrypt(&isend, NULL, 0, (uint8_t*)"ping", 4, wire);
    ok = w == 20 && hexeq(wire, 20, "069394e4197122f67dfc3ee93a06238bb8f834be") &&
         muse_cipher_decrypt(&rrecv, NULL, 0, wire, w, plain) == 4 &&
         memcmp(plain, "ping", 4) == 0;
    report("noise transport == spike", ok);

    /* framing + envelope */
    muse_header hdr = {"Content-Type", "application/json"};
    uint8_t app[256], sframe[512], req[1024], frame[1024];
    int al = muse_encode_app_request("POST", "/api/gadget/control", &hdr, 1,
                                     NULL, 0, 0, app, sizeof(app));
    int fl = muse_encode_service_frame_request(1, app, al, sframe, sizeof(sframe));
    int rl = muse_encode_service_request(MUSE_SERVICE_GADGET, sframe, fl,
                                         req, sizeof(req));
    report("envelope == spike/sdk", rl > 0 && hexeq(req, rl,
        "080612410801123d0a04504f535412132f6170692f6761646765742f636f6e74726f6c"
        "1a200a0c436f6e74656e742d5479706512106170706c69636174696f6e2f6a736f6e"));
    int frl = muse_encode_noise_frame(1, 0, 1, req, rl, frame, sizeof(frame));
    int64_t cid; uint32_t idx, total; const uint8_t *pl; size_t pll;
    report("chunk framing roundtrip", frl > 0 &&
        muse_decode_noise_frame(frame, frl, &cid, &idx, &total, &pl, &pll) == 0 &&
        cid == 1 && pll == (size_t)rl && memcmp(pl, req, rl) == 0);

    /* control codec + link.register */
    char json[1024];
    int jl = muse_link_register_json(json, sizeof(json), "req-1",
                                     "gadget-1a2b3c", "Vita", "0.1.0",
                                     "{\"device.status\":{}}");
    uint8_t cwire[1200];
    int wl = jl > 0 ? muse_encode_control_message(json, cwire, sizeof(cwire)) : -1;
    const uint8_t *jo; size_t jol;
    report("control + link.register", wl > 0 &&
        muse_decode_control_message(cwire, wl, &jo, &jol) == wl &&
        jol == (size_t)jl && memcmp(jo, json, jl) == 0);

    /* token proof official vector */
    uint8_t cn[16], dn[16], k[32], dmac[32], cmac[32];
    for (int i = 0; i < 16; i++) { cn[i] = i; dn[i] = 0xf0 + i; }
    muse_token_proof("mga_test_access_0123456789abcdef", "gadget-1a2b3c",
                     cn, dn, k, dmac, cmac);
    report("token-proof official vector",
        hexeq(k, 32, "08067ca327e8c7b08b27ffa63de13045a306475754fe2ca9c49599d1443bcc81") &&
        hexeq(dmac, 32, "9a1f45cb5f89c9f645510e642e0c4b7f2cb94c2c5bb784ec4517c16075c82833"));
    (void)b;
}


static muse_transport *tls_factory(void *ctx) {
    (void)ctx;
    return muse_tls_transport_create(NULL);
}
static void tls_destroy(void *ctx, muse_transport *t) {
    (void)ctx;
    muse_tls_transport_destroy(t);
}

static volatile int link_stop = 0;
static muse_link *g_link = NULL;

static int link_thread(SceSize args, void *argp) {
    (void)args; (void)argp;
    while (!link_stop) {
        int wait = muse_link_step(g_link);
        if (wait > 0) muse_sleep_ms(wait > 500 ? 500 : wait);
        else muse_sleep_ms(10);
    }
    return 0;
}

static char net_mem[1024 * 1024] __attribute__((aligned(16)));

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    run_self_tests();

    sceSysmoduleLoadModule(SCE_SYSMODULE_NET);
    SceNetInitParam net_param = {net_mem, sizeof(net_mem), 0};
    int net_rc = sceNetInit(&net_param);
    int netctl_rc = sceNetCtlInit();
    (void)net_rc; (void)netctl_rc; /* failures surface via detail/log:
                                      Wi-Fi not connected (netctl ...) */
    muse_ensure_dir("ux0:/data");
    muse_ensure_dir("ux0:/data/muse");

    muse_link_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.state_dir = "ux0:/data/muse";
    cfg.factory = tls_factory;
    cfg.destroy = tls_destroy;
    cfg.display_name = "PS Vita";
    cfg.version = "0.2.1";
    cfg.timeout_ms = 15000;
    g_link = muse_link_create(&cfg);
    SceUID thid = sceKernelCreateThread("muse_link", link_thread,
                                        0x10000100, 0x100000, 0, 0, NULL);
    if (thid >= 0) sceKernelStartThread(thid, 0, NULL);

    vita2d_init();
    vita2d_set_clear_color(RGBA8(0x10, 0x10, 0x18, 0xFF));
    vita2d_pgf *font = vita2d_load_default_pgf();
    sceCtrlSetSamplingMode(SCE_CTRL_MODE_ANALOG);

    while (1) {
        SceCtrlData pad;
        sceCtrlPeekBufferPositive(0, &pad, 1);
        if (pad.buttons & SCE_CTRL_START) break;

        vita2d_start_drawing();
        vita2d_clear_screen();
        vita2d_draw_rectangle(0, 0, 960, 8, RGBA8(0x8B, 0x5C, 0xF6, 0xFF));
        vita2d_pgf_draw_text(font, 60, 70, RGBA8(0xFF,0xFF,0xFF,0xFF), 1.4f,
                             "Muse Gadget");
        char line[192];
        snprintf(line, sizeof(line), "self-test: %d/%d passed",
                 nresults - nfail, nresults);
        vita2d_pgf_draw_text(font, 60, 115,
                             nfail ? RGBA8(0xF8,0x71,0x71,0xFF)
                                   : RGBA8(0x4A,0xDE,0x80,0xFF),
                             1.0f, line);
        muse_link_state st = g_link ? muse_link_get_state(g_link)
                                    : MUSE_LINK_UNPAIRED;
        snprintf(line, sizeof(line), "state: %s",
                 muse_link_state_name(st));
        vita2d_pgf_draw_text(font, 60, 175, RGBA8(0xFF,0xFF,0xFF,0xFF),
                             1.2f, line);
        if (g_link && muse_link_detail(g_link)[0])
            vita2d_pgf_draw_text(font, 60, 220,
                                 RGBA8(0xC4,0xB5,0xFD,0xFF), 0.8f,
                                 muse_link_detail(g_link));
        if (g_link && muse_link_node_id(g_link)[0]) {
            snprintf(line, sizeof(line), "node: %s",
                     muse_link_node_id(g_link));
            vita2d_pgf_draw_text(font, 60, 265,
                                 RGBA8(0x9C,0xA3,0xAF,0xFF), 0.95f, line);
        }
        if (st == MUSE_LINK_UNPAIRED)
            vita2d_pgf_draw_text(font, 60, 330,
                                 RGBA8(0xD1,0xD5,0xDB,0xFF), 0.95f,
                                 "not paired: put pairing.json in "
                                 "ux0:/data/muse/");
        vita2d_pgf_draw_text(font, 60, 505, RGBA8(0x9C,0xA3,0xAF,0xFF),
                             0.9f, "START to exit");
        vita2d_end_drawing();
        vita2d_swap_buffers();
    }
    link_stop = 1;
    vita2d_free_pgf(font);
    vita2d_fini();
    sceKernelExitProcess(0);
    return 0;
}
