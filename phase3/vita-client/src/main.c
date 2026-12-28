/*
 * Muse Gadget for PS Vita - Phase 4 chat UI.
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
#include <psp2/ime_dialog.h>
#include <psp2/apputil.h>
#include <psp2/touch.h>
#include <psp2/audioin.h>
#include <psp2/audioout.h>
#include <psp2/rtc.h>
#include "../third_party/minimp3/minimp3.h"
#include <stdlib.h>
#include <math.h>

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

static char net_mem[256 * 1024] __attribute__((aligned(16)));


/* ------------------------------------------------ chat UI */
#define MAX_MSGS 32
#define MSG_TEXT_CAP 4096
typedef struct { int from_user; char text[MSG_TEXT_CAP]; } chat_msg;
static chat_msg *msgs; /* heap: keep BSS small for vita-elf-create */
static int nmsgs = 0;
static int scroll_px = 0;      /* 0 = pinned to bottom */
static int waiting_reply = 0;
static char status_line[256] = "";


/* PGF/font safety (00.56 GPU-crash hardening): replies can carry
 * emoji, symbols and markdown that the system PGF has no glyphs
 * for, and snprintf truncation can split a UTF-8 sequence. Both
 * feed invalid/unsupported codepoints to vita2d_pgf_draw_text
 * every frame. Sanitize once on ingest: keep printable ASCII,
 * Latin/CJK/punctuation ranges, drop controls, emoji and symbols
 * outside the font's coverage, and never split a sequence. */
static int utf8_decode(const unsigned char *p, unsigned int *cp) {
    if (p[0] < 0x80) { *cp = p[0]; return 1; }
    if ((p[0] & 0xE0) == 0xC0 && (p[1] & 0xC0) == 0x80) {
        *cp = ((p[0] & 0x1F) << 6) | (p[1] & 0x3F);
        return *cp >= 0x80 ? 2 : 0;
    }
    if ((p[0] & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 &&
        (p[2] & 0xC0) == 0x80) {
        *cp = ((p[0] & 0x0F) << 12) | ((p[1] & 0x3F) << 6) |
              (p[2] & 0x3F);
        return *cp >= 0x800 ? 3 : 0;
    }
    if ((p[0] & 0xF8) == 0xF0 && (p[1] & 0xC0) == 0x80 &&
        (p[2] & 0xC0) == 0x80 && (p[3] & 0xC0) == 0x80) {
        *cp = ((p[0] & 0x07) << 18) | ((p[1] & 0x3F) << 12) |
              ((p[2] & 0x3F) << 6) | (p[3] & 0x3F);
        return (*cp >= 0x10000 && *cp <= 0x10FFFF) ? 4 : 0;
    }
    return 0;
}
static int cp_renderable(unsigned int cp) {
    if (cp == '\n' || cp == '\t') return 1;
    if (cp < 0x20 || cp == 0x7F) return 0;
    if (cp < 0x2500) return 1;              /* ASCII..general punct */
    if (cp >= 0x3000 && cp <= 0x30FF) return 1; /* CJK punct/kana */
    if (cp >= 0x3400 && cp <= 0x9FFF) return 1; /* CJK ideographs */
    if (cp >= 0xF900 && cp <= 0xFAFF) return 1;
    if (cp >= 0xFF00 && cp <= 0xFFEF) return 1; /* fullwidth */
    return 0; /* emoji, symbols (incl. warning sign), dingbats */
}
/* Copy src into dst[cap], sanitized + UTF-8-safe. Returns length. */
static size_t copy_sanitized(char *dst, size_t cap, const char *src) {
    size_t o = 0;
    const unsigned char *p = (const unsigned char *)(src ? src : "");
    while (*p && o + 1 < cap) {
        unsigned int cp = 0;
        int n = utf8_decode(p, &cp);
        if (n == 0) { p++; continue; }      /* invalid byte: skip */
        if (cp_renderable(cp)) {
            if (o + (size_t)n >= cap) break;
            memcpy(dst + o, p, (size_t)n);
            o += (size_t)n;
        }
        p += n;
    }
    dst[o] = 0;
    return o;
}
static void voice_log(const char *msg); /* fwd: breadcrumbs */

static void add_msg(int from_user, const char *text) {
    if (nmsgs == MAX_MSGS) {
        memmove(&msgs[0], &msgs[1], sizeof(chat_msg) * (MAX_MSGS - 1));
        nmsgs--;
    }
    msgs[nmsgs].from_user = from_user;
    copy_sanitized(msgs[nmsgs].text, MSG_TEXT_CAP, text);
    nmsgs++;
    scroll_px = 0;
}
static void append_reply(const char *delta) {
    if (!delta) return;
    if (nmsgs == 0 || msgs[nmsgs - 1].from_user)
        add_msg(0, "");
    size_t cur = strlen(msgs[nmsgs - 1].text);
    if (cur + 1 < MSG_TEXT_CAP)
        copy_sanitized(msgs[nmsgs - 1].text + cur,
                       MSG_TEXT_CAP - cur, delta);
    scroll_px = 0;
}
static void set_reply_final(const char *text) {
    if (!text || !*text) return;
    if (nmsgs == 0 || msgs[nmsgs - 1].from_user)
        add_msg(0, text);
    else
        copy_sanitized(msgs[nmsgs - 1].text, MSG_TEXT_CAP, text);
    {
        char msg[96];
        snprintf(msg, sizeof(msg), "render reply final len=%lu",
                 (unsigned long)strlen(msgs[nmsgs - 1].text));
        voice_log(msg);
    }
    scroll_px = 0;
}

static int in_cjk_group(unsigned int c) {
    return c >= 0x2E80;
}
static int in_latin_group(unsigned int c) {
    return c < 0x2E80;
}

/* Per-codepoint width cache (00.58): the old wrap measured the
 * whole growing line for every character (O(n^2) glyph lookups,
 * re-run on every delta), churning the PGF glyph cache during
 * streaming -- the likely GPU-crash trigger at reply len ~161.
 * Measure each codepoint once, cache it, accumulate widths. */
#define CHAR_W_CACHE 512
static struct { unsigned int cp; int w; } char_w_cache[CHAR_W_CACHE];
static int char_width(vita2d_pgf *font, float scale,
                      const char *q, int clen) {
    unsigned int cp = 0;
    utf8_decode((const unsigned char *)q, &cp);
    unsigned int slot = (cp * 2654435761u) % CHAR_W_CACHE;
    if (char_w_cache[slot].cp == cp && cp != 0)
        return char_w_cache[slot].w;
    char one[8];
    memcpy(one, q, (size_t)clen);
    one[clen] = 0;
    int w = vita2d_pgf_text_width(font, scale, one);
    if (w < 0) w = 0;
    if (cp != 0) {
        char_w_cache[slot].cp = cp;
        char_w_cache[slot].w = w;
    }
    return w;
}

/* Wrap UTF-8 text to max_width px; returns line count, fills lines. */
#define MAX_LINES 128
static char wrap_lines[MAX_LINES][384];
static int wrap_text(vita2d_pgf *font, float scale, const char *text,
                     int max_width) {
    int nlines = 0;
    const char *p = text;
    while (*p && nlines < MAX_LINES) {
        if (*p == '\n') {
            wrap_lines[nlines][0] = 0;
            nlines++;
            p++;
            continue;
        }
        /* take chars until width exceeded or newline */
        char line[512];
        int len = 0;
        int cur_w = 0;
        const char *q = p;
        const char *last_break = NULL;
        int last_break_len = 0;
        while (*q && *q != '\n' && len < 500) {
            int clen = 1;
            unsigned char c = (unsigned char)*q;
            if (c >= 0xF0) clen = 4;
            else if (c >= 0xE0) clen = 3;
            else if (c >= 0xC0) clen = 2;
            if (len + clen >= 511) break;
            memcpy(line + len, q, (size_t)clen);
            len += clen;
            line[len] = 0;
            cur_w += char_width(font, scale, q, clen);
            if (cur_w > max_width) {
                len -= clen;
                line[len] = 0;
                if (last_break && last_break > p &&
                    cur_w > max_width / 2) {
                    /* break at last space if reasonable */
                    len = last_break_len;
                    line[len] = 0;
                    q = last_break + 1;
                }
                break;
            }
            if (*q == ' ') { last_break = q; last_break_len = len - 1; }
            q += clen;
        }
        if (len == 0 && *q && *q != '\n') { /* single char too wide */
            line[0] = *q; line[1] = 0; len = 1; q++;
        }
        snprintf(wrap_lines[nlines], sizeof(wrap_lines[nlines]),
                 "%s", line);
        nlines++;
        p = q;
        while (*p == ' ' && p > text && p[-1] != '\n') p++;
        if (*p == '\n') p++;
    }
    if (nlines == 0) { wrap_lines[0][0] = 0; nlines = 1; }
    return nlines;
}

/* IME input (UTF-16 buffer, converted to UTF-8 on enter) */
static uint16_t ime_title[64];
static uint16_t ime_initial[512];
static uint16_t ime_buffer[512];
static int ime_open = 0;
static int ime_last_status = -1;
static unsigned long ime_frame = 0;

/* IME breadcrumbs share link.log. They deliberately contain only
 * lifecycle/status codes, never the typed text, so a frozen dialog
 * can be localized from the last line after a forced reboot. */
static void ime_log(const char *msg) {
    char line[256];
    int n = snprintf(line, sizeof(line), "[%lu] ime diag %s\n",
                     (unsigned long)muse_now_unix(), msg);
    if (n < 0) return;
    if (n >= (int)sizeof(line)) n = (int)sizeof(line) - 1;
    muse_file_append("ux0:/data/muse/link.log", line, (size_t)n);
}

static void utf8_to_utf16(const char *in, uint16_t *out, int cap) {
    int o = 0;
    const unsigned char *p = (const unsigned char *)in;
    while (*p && o < cap - 1) {
        unsigned int cp;
        if (*p < 0x80) { cp = *p++; }
        else if ((*p & 0xE0) == 0xC0) {
            cp = (*p++ & 0x1F) << 6; cp |= (*p++ & 0x3F);
        } else if ((*p & 0xF0) == 0xE0) {
            cp = (*p++ & 0x0F) << 12; cp |= (*p++ & 0x3F) << 6;
            cp |= (*p++ & 0x3F);
        } else {
            cp = (*p++ & 0x07) << 18; cp |= (*p++ & 0x3F) << 12;
            cp |= (*p++ & 0x3F) << 6; cp |= (*p++ & 0x3F);
        }
        if (cp >= 0x10000) {
            cp -= 0x10000;
            if (o < cap - 2) {
                out[o++] = (uint16_t)(0xD800 + (cp >> 10));
                out[o++] = (uint16_t)(0xDC00 + (cp & 0x3FF));
            }
        } else {
            out[o++] = (uint16_t)cp;
        }
    }
    out[o] = 0;
}
static void utf16_to_utf8(const uint16_t *in, char *out, int cap) {
    int o = 0;
    for (int i = 0; in[i] && o < cap - 4; i++) {
        unsigned int cp = in[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && in[i + 1] >= 0xDC00 &&
            in[i + 1] <= 0xDFFF) {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (in[i + 1] - 0xDC00);
            i++;
        }
        if (cp < 0x80) out[o++] = (char)cp;
        else if (cp < 0x800) {
            out[o++] = (char)(0xC0 | (cp >> 6));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out[o++] = (char)(0xE0 | (cp >> 12));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        } else {
            out[o++] = (char)(0xF0 | (cp >> 18));
            out[o++] = (char)(0x80 | ((cp >> 12) & 0x3F));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        }
    }
    out[o] = 0;
}

static void ime_start(void) {
    SceImeDialogParam param;
    sceImeDialogParamInit(&param);
    utf8_to_utf16("傳訊息給 Muse", ime_title, 64);
    ime_initial[0] = 0;
    ime_buffer[0] = 0;
    param.supportedLanguages =
        SCE_IME_LANGUAGE_TRADITIONAL_CHINESE |
        SCE_IME_LANGUAGE_SIMPLIFIED_CHINESE |
        SCE_IME_LANGUAGE_ENGLISH |
        SCE_IME_LANGUAGE_JAPANESE;
    /* Aligned field-by-field with the official VitaSDK ime sample
     * (~/vitasdk/share/gcc-arm-vita-eabi/samples/ime/src/main.c);
     * only title and supportedLanguages differ. Firmware 3.65
     * rejected our earlier deviations one by one despite valid
     * header enums: textBoxMode WITH_CLEAR ->
     * SCE_IME_DIALOG_ERROR_INVALID_TEXT_BOX_MODE (0x80102004),
     * enterLabel SEND (+ MULTILINE) ->
     * SCE_IME_ERROR_INVALID_ENTER_LABEL (0x8010071C). So: option 0
     * (no MULTILINE), dialogMode/enterLabel left at ParamInit
     * defaults (sample does not set them), languagesForced TRUE. */
    param.languagesForced = SCE_TRUE;
    param.type = SCE_IME_TYPE_DEFAULT;
    param.option = 0;
    param.textBoxMode = SCE_IME_DIALOG_TEXTBOX_MODE_DEFAULT;
    param.title = ime_title;
    param.maxTextLength = 500;
    param.initialText = ime_initial;
    param.inputTextBuffer = ime_buffer;
    /* Common dialog config is set once at startup (see main):
     * sceCommonDialogConfigParamInit alone leaves language =
     * SCE_SYSTEM_PARAM_LANG_MAX_VALUE, which the firmware rejects
     * with SCE_COMMON_DIALOG_ERROR_INVALID_LANGUAGE (0x80020431);
     * real system language/enter-button values must be filled in. */
    ime_log("init start (outside drawing scene)");
    int rc = sceImeDialogInit(&param);
    {
        char msg[96];
        snprintf(msg, sizeof(msg), "init rc=0x%08X", (unsigned int)rc);
        ime_log(msg);
    }
    if (rc >= 0) {
        ime_open = 1;
        ime_last_status = -1;
        ime_frame = 0;
    } else {
        snprintf(status_line, sizeof(status_line),
                 "IME failed to open (0x%08X)", (unsigned int)rc);
    }
}

/* ------------------------------------------------ voice (00.40)
 * Push-to-talk: hold R, built-in mic 16 kHz S16 mono
 * (official microphone sample parameters), release to send as a
 * WAV voice note via muse_link_send_voice (output_modality
 * "voice"); the spoken reply arrives as MUSE_CHAT_AUDIO (TTS
 * MP3) and is decoded with minimp3 to sceAudioOut. Recording is
 * only sent to Muse, never to a third party; a copy is kept at
 * ux0:/data/muse/voice.wav for verification. */
#define VOICE_RATE 16000
#define VOICE_GRAIN 256
#define VOICE_MAX_SAMPLES (VOICE_RATE * 30)
static int16_t *voice_pcm = NULL;
static int voice_samples = 0;
static int voice_port = -1;
static int voice_recording = 0;
static float voice_level = 0.0f; /* 0..1, for waveform bars */

static void voice_log(const char *msg) {
    char line[256];
    int n = snprintf(line, sizeof(line), "[%lu] voice diag %s\n",
                     (unsigned long)muse_now_unix(), msg);
    if (n < 0) return;
    if (n >= (int)sizeof(line)) n = (int)sizeof(line) - 1;
    muse_file_append("ux0:/data/muse/link.log", line, (size_t)n);
}

static void voice_record_start(void) {
    if (voice_recording || waiting_reply) return;
    if (!voice_pcm)
        voice_pcm = malloc(sizeof(int16_t) * VOICE_MAX_SAMPLES);
    if (!voice_pcm) return;
    voice_port = sceAudioInOpenPort(SCE_AUDIO_IN_PORT_TYPE_VOICE,
                                    VOICE_GRAIN, VOICE_RATE,
                                    SCE_AUDIO_IN_PARAM_FORMAT_S16_MONO);
    if (voice_port < 0) {
        char msg[96];
        snprintf(msg, sizeof(msg), "mic open failed 0x%08X",
                 (unsigned int)voice_port);
        voice_log(msg);
        snprintf(status_line, sizeof(status_line),
                 "mic failed (0x%08X)", (unsigned int)voice_port);
        voice_port = -1;
        return;
    }
    voice_samples = 0;
    voice_recording = 1;
    voice_log("record start");
    snprintf(status_line, sizeof(status_line),
             "錄音中…放開 R 送出");
}
static void voice_record_pump(void) {
    if (!voice_recording) return;
    /* one grain blocks ~16 ms; two per frame keeps up */
    for (int i = 0; i < 2; i++) {
        if (voice_samples + VOICE_GRAIN > VOICE_MAX_SAMPLES) return;
        if (sceAudioInInput(voice_port,
                            voice_pcm + voice_samples) != 0)
            return;
        {
            double acc = 0;
            for (int k = 0; k < VOICE_GRAIN; k++) {
                double v = voice_pcm[voice_samples + k] / 32768.0;
                acc += v * v;
            }
            float rms = (float)sqrt(acc / VOICE_GRAIN);
            float lvl = rms * 4.0f;
            if (lvl > 1.0f) lvl = 1.0f;
            voice_level = voice_level * 0.6f + lvl * 0.4f;
        }
        voice_samples += VOICE_GRAIN;
    }
}
static void put_u32le(uint8_t *p, uint32_t v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
    p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
static void put_u16le(uint8_t *p, uint16_t v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
}
static void voice_record_stop_send(void) {
    if (!voice_recording) return;
    voice_recording = 0;
    sceAudioInReleasePort(voice_port);
    voice_port = -1;
    char msg[128];
    snprintf(msg, sizeof(msg), "record stop samples=%d", voice_samples);
    voice_log(msg);
    if (voice_samples < VOICE_RATE / 3) {
        snprintf(status_line, sizeof(status_line),
                 "錄音太短，已取消");
        return;
    }
    size_t data_len = (size_t)voice_samples * 2;
    uint8_t *wav = malloc(44 + data_len);
    if (!wav) return;
    memcpy(wav, "RIFF", 4);
    put_u32le(wav + 4, (uint32_t)(36 + data_len));
    memcpy(wav + 8, "WAVEfmt ", 8);
    put_u32le(wav + 16, 16);
    put_u16le(wav + 20, 1);                 /* PCM */
    put_u16le(wav + 22, 1);                 /* mono */
    put_u32le(wav + 24, VOICE_RATE);
    put_u32le(wav + 28, VOICE_RATE * 2);
    put_u16le(wav + 32, 2);
    put_u16le(wav + 34, 16);
    memcpy(wav + 36, "data", 4);
    put_u32le(wav + 40, (uint32_t)data_len);
    memcpy(wav + 44, voice_pcm, data_len);
    /* local verification copy (user's own device only) */
    {
        SceUID fd = sceIoOpen("ux0:/data/muse/voice.wav",
                              SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC,
                              0777);
        if (fd >= 0) {
            sceIoWrite(fd, wav, 44 + data_len);
            sceIoClose(fd);
        }
    }
    if (muse_link_send_voice(g_link, wav, 44 + data_len) != 0) {
        snprintf(status_line, sizeof(status_line),
                 "busy: wait for the current reply");
        free(wav);
        return;
    }
    free(wav);
    add_msg(1, "[語音訊息]");
    waiting_reply = 1;
    status_line[0] = 0;
    voice_log("voice note queued");
}

/* TTS playback on its own thread so UI/link keep running. */
static uint8_t *play_mp3 = NULL;
static size_t play_mp3_len = 0;
static volatile int play_busy = 0;
static volatile int beep_busy; /* fwd: serialize audio ports */
static int play_thread(SceSize args, void *argp) {
    (void)args; (void)argp;
    /* Never open a second BGM port while the approvals beep is
     * playing (approvals event can precede the AUDIO event in the
     * same poll loop, so the beep may already be running). */
    for (int i = 0; beep_busy && i < 300; i++) muse_sleep_ms(10);
    {
        char msg[96];
        snprintf(msg, sizeof(msg), "tts decode start len=%lu",
                 (unsigned long)play_mp3_len);
        voice_log(msg);
    }
    mp3dec_t dec;
    mp3dec_init(&dec);
    static int16_t pcm[MINIMP3_MAX_SAMPLES_PER_FRAME];
    static int16_t out_buf[1024 * 2];
    int out_fill = 0;      /* samples per channel buffered */
    int port = -1, channels = 1, hz = 24000;
    size_t off = 0;
    while (off < play_mp3_len) {
        mp3dec_frame_info_t info;
        int samples = mp3dec_decode_frame(
            &dec, play_mp3 + off, (int)(play_mp3_len - off), pcm,
            &info);
        if (info.frame_bytes <= 0 ||
            (size_t)info.frame_bytes > play_mp3_len - off) break;
        off += (size_t)info.frame_bytes;
        if (samples <= 0 || samples > 1152) continue;
        if (port >= 0 && (info.channels != channels ||
                          info.hz != hz))
            break; /* stream format changed mid-file: stop safely */
        if (port < 0) {
            channels = info.channels == 2 ? 2 : 1;
            hz = info.hz;
            if (hz != 8000 && hz != 11025 && hz != 12000 &&
                hz != 16000 && hz != 22050 && hz != 24000 &&
                hz != 32000 && hz != 44100 && hz != 48000) {
                char msg[96];
                snprintf(msg, sizeof(msg),
                         "tts unsupported hz=%d, skipping", hz);
                voice_log(msg);
                break;
            }
            port = sceAudioOutOpenPort(
                SCE_AUDIO_OUT_PORT_TYPE_BGM, 1024, hz,
                channels == 2 ? SCE_AUDIO_OUT_MODE_STEREO
                              : SCE_AUDIO_OUT_MODE_MONO);
            if (port < 0) {
                char msg[128];
                snprintf(msg, sizeof(msg),
                         "audio out open failed 0x%08X hz=%d ch=%d",
                         (unsigned int)port, hz, channels);
                voice_log(msg);
                break;
            }
            int vol[2] = {SCE_AUDIO_OUT_MAX_VOL,
                          SCE_AUDIO_OUT_MAX_VOL};
            sceAudioOutSetVolume(
                port,
                SCE_AUDIO_VOLUME_FLAG_L_CH |
                    SCE_AUDIO_VOLUME_FLAG_R_CH,
                vol);
            char msg[96];
            snprintf(msg, sizeof(msg), "tts play hz=%d ch=%d", hz,
                     channels);
            voice_log(msg);
        }
        int done = 0;
        while (done < samples) {
            int take = 1024 - out_fill;
            if (take > samples - done) take = samples - done;
            memcpy(out_buf + out_fill * channels,
                   pcm + done * channels,
                   (size_t)take * channels * sizeof(int16_t));
            out_fill += take;
            done += take;
            if (out_fill == 1024) {
                sceAudioOutOutput(port, out_buf);
                out_fill = 0;
            }
        }
    }
    if (port >= 0) {
        if (out_fill > 0) {
            memset(out_buf + out_fill * channels, 0,
                   (size_t)(1024 - out_fill) * channels *
                       sizeof(int16_t));
            sceAudioOutOutput(port, out_buf);
        }
        sceAudioOutReleasePort(port);
    }
    {
        char msg[96];
        snprintf(msg, sizeof(msg), "tts play done off=%lu port=%d",
                 (unsigned long)off, port);
        voice_log(msg);
    }
    free(play_mp3);
    play_mp3 = NULL;
    play_mp3_len = 0;
    play_busy = 0;
    return 0;
}
#define TTS_MAX_MP3 (2 * 1024 * 1024)
static void voice_play_mp3(uint8_t *data, size_t len) {
    if (!data || len == 0 || len > TTS_MAX_MP3) {
        voice_log("tts dropped: empty or oversized mp3");
        free(data);
        return;
    }
    if (play_busy) { free(data); return; }
    play_mp3 = data;
    play_mp3_len = len;
    play_busy = 1;
    SceUID thid = sceKernelCreateThread("muse_tts", play_thread,
                                        0x10000100, 0x80000, 0, 0,
                                        NULL);
    if (thid < 0 || sceKernelStartThread(thid, 0, NULL) < 0) {
        free(play_mp3);
        play_mp3 = NULL;
        play_busy = 0;
        snprintf(status_line, sizeof(status_line),
                 "TTS playback failed to start");
    } else {
        snprintf(status_line, sizeof(status_line), "播放語音回覆…");
    }
}

static void send_user_text(const char *text) {
    if (!text || !*text) return;
    if (muse_link_send_chat(g_link, text) != 0) {
        snprintf(status_line, sizeof(status_line),
                 "busy: wait for the current reply");
        return;
    }
    add_msg(1, text);
    waiting_reply = 1;
    status_line[0] = 0;
}



/* ------------------------------------------------ settings (00.54)
 * In-app settings menu (long-press SELECT or tap the gear at the
 * top-right): avatar style / pixel filter / character size / TTS /
 * theme. Persisted to ux0:/data/muse/settings.json and reloaded at
 * startup. Avatar style: 0 official pixel clips, 1 plush portrait
 * (app0:/avatar.png), 2 custom image the user drops at
 * ux0:/data/muse/avatar.png, 3 none (text only), 4 procedural
 * black-and-white dot-matrix Christmas tree (00.59, generic
 * graphics, also in the clean release), 5 plush rabbit secretary
 * (00.59, app0:/rabbit.png, personal build only - derived from
 * the official style, excluded from the clean release). Multiple
 * styles
 * ship side by side in one VPK and switch live (personal use).
 * If the chosen style's
 * textures are missing (e.g. built without the SDK, so no pixel
 * clips were packaged) rendering falls back to whichever style is
 * available instead of crashing. */
enum avatar_style { AV_PIXEL = 0, AV_PLUSH = 1, AV_CUSTOM = 2,
                    AV_NONE = 3, AV_TREE = 4, AV_RABBIT = 5 };
static struct {
    int avatar_style; /* enum avatar_style */
    int smooth;       /* 0 point filter, 1 linear */
    int size;         /* 0 large, 1 medium, 2 small */
    int tts;          /* 1 spoken replies on */
    int dark;         /* 0 light theme, 1 dark */
    int approval_notify; /* 1 banner+beep on pending approvals */
    int rabbit_color; /* 0 black/1 grey/2 orange/3 brown-white */
#ifdef MUSE_CLEAN_RELEASE
/* Clean release ships no official avatar: default to the user's
 * own ux0:/data/muse/avatar.png (generic sparkle if absent). */
} settings = { AV_CUSTOM, 0, 0, 1, 0, 1, 3 };
#else
} settings = { AV_PIXEL, 0, 0, 1, 0, 1, 1 }; /* rabbit default grey-white (00.64) */
#endif
static int settings_open = 0;
static int settings_sel = 0;
#define SETTINGS_PATH "ux0:/data/muse/settings.json"
static int settings_parse_int(const char *json, const char *key,
                              int fallback, int lo, int hi) {
    const char *p = strstr(json, key);
    if (!p) return fallback;
    p = strchr(p, ':');
    if (!p) return fallback;
    int v = atoi(p + 1);
    return v < lo ? lo : (v > hi ? hi : v);
}
static void settings_load(void) {
    char *json = NULL;
    size_t len = 0;
    if (muse_file_read(SETTINGS_PATH, &json, &len) != 0 || !json)
        return;
    settings.avatar_style = settings_parse_int(
        json, "\"avatar_style\"", settings.avatar_style, 0, 5);
    settings.smooth = settings_parse_int(json, "\"smooth\"",
                                         settings.smooth, 0, 1);
    settings.size = settings_parse_int(json, "\"size\"",
                                       settings.size, 0, 2);
    settings.tts = settings_parse_int(json, "\"tts\"",
                                      settings.tts, 0, 1);
    settings.dark = settings_parse_int(json, "\"dark\"",
                                       settings.dark, 0, 1);
#ifdef MUSE_CLEAN_RELEASE
    if (settings.avatar_style != AV_CUSTOM &&
        settings.avatar_style != AV_NONE &&
        settings.avatar_style != AV_TREE)
        settings.avatar_style = AV_CUSTOM;
#endif
    settings.approval_notify = settings_parse_int(
        json, "\"approval_notify\"", settings.approval_notify, 0, 1);
    settings.rabbit_color = settings_parse_int(
        json, "\"rabbit_color\"", settings.rabbit_color, 0, 3);
    free(json);
}
static void settings_save(void) {
    char json[256];
    int n = snprintf(json, sizeof(json),
        "{\n  \"avatar_style\": %d,\n  \"smooth\": %d,\n"
        "  \"size\": %d,\n  \"tts\": %d,\n  \"dark\": %d,\n"
        "  \"approval_notify\": %d,\n  \"rabbit_color\": %d\n}\n",
        settings.avatar_style, settings.smooth, settings.size,
        settings.tts, settings.dark, settings.approval_notify,
        settings.rabbit_color);
    if (n > 0)
        muse_file_write_atomic(SETTINGS_PATH, json,
                               (size_t)(n < (int)sizeof(json)
                                            ? n : (int)sizeof(json) - 1));
}
/* theme palette */
static unsigned int col_bg_top(void) {
    return settings.dark ? RGBA8(0x14,0x18,0x2A,0xFF)
                         : RGBA8(0xFD,0xFE,0xFF,0xFF);
}
static unsigned int col_bg_bottom(void) {
    return settings.dark ? RGBA8(0x1E,0x2A,0x44,0xFF)
                         : RGBA8(0xD6,0xE8,0xFA,0xFF);
}
static unsigned int col_text(void) {
    return settings.dark ? RGBA8(0xEC,0xF1,0xF8,0xFF)
                         : RGBA8(0x33,0x3B,0x47,0xFF);
}
static unsigned int col_muted(void) {
    return settings.dark ? RGBA8(0xA8,0xB6,0xC8,0xFF)
                         : RGBA8(0x5A,0x6B,0x7D,0xFF);
}
static unsigned int col_faint(void) {
    return settings.dark ? RGBA8(0x7E,0x8C,0xA2,0xFF)
                         : RGBA8(0x8A,0x97,0xA8,0xFF);
}

/* ------------------------------------------------ soft UI (00.50)
 * PSP-gadget-inspired layout: near-white to pale-blue gradient,
 * lots of air, small status top-left with a coloured square, the
 * Muse character large centre-right when idle, smaller at the
 * left while listening/answering with text or waveform on the
 * right. Character texture: app0:/avatar.png (tools/gen_assets.py
 * flood-fills the white background of assets/hatch.jpg). */
/* Avatar: official Muse Gadget SDK character clips (boot/idle/
 * listening/thinking/speaking/happy/error/off), rendered from the
 * SDK's procedural renderer by tools/gen_avatar.py into PNG sprite
 * sheets (64x64 frames, 10 per row, 25 fps) packaged as
 * app0:/avatar/<mood>.png. The character is Meta's and not covered
 * by the SDK licence: clips are generated locally, gitignored, and
 * never shipped in the repo/Release. Frame counts must match
 * tools/gen_avatar.py CLIPS. */
enum anim_mode { ANIM_BOOT, ANIM_IDLE, ANIM_LISTEN, ANIM_THINK,
                 ANIM_ANSWER, ANIM_SPEAK, ANIM_HAPPY, ANIM_ERROR,
                 ANIM_OFF };
static const struct { const char *file; int frames; } CLIPS[] = {
    {"boot", 75}, {"idle", 150}, {"listening", 100},
    {"thinking", 100}, {"thinking", 100}, {"speaking", 100},
    {"happy", 75}, {"error", 75}, {"off", 50},
};
static vita2d_texture *clip_tex[9];
static vita2d_texture *plush_tex = NULL;
static vita2d_texture *custom_tex = NULL; /* ux0:/data/muse/avatar.png */
/* Plush rabbit fur variants (personal): bw/gw/ow/brw.
 * 00.60: only the selected fur colour is loaded (3 textures),
 * lazily, instead of all 12 at startup - together with the 9
 * avatar clip sheets that pushed GPU memory over the edge on
 * device (error 0xFFFFFE at launch). Switching colour frees
 * the old set after rendering finishes and loads the new one;
 * a failed load leaves NULLs and the style falls back. */
static vita2d_texture *rabbit_tex = NULL;
static vita2d_texture *rabbit_paw_tex = NULL;
static vita2d_texture *rabbit_paw_r_tex = NULL;
static int rabbit_loaded_color = -1;
static void rabbit_load(void) {
#ifndef MUSE_CLEAN_RELEASE
    static const char *fur[4] = {"bw", "gw", "ow", "brw"};
    int i = settings.rabbit_color;
    if (i < 0 || i > 3) i = 2;
    if (rabbit_tex && rabbit_loaded_color == i) return;
    vita2d_wait_rendering_done();
    if (rabbit_tex) vita2d_free_texture(rabbit_tex);
    if (rabbit_paw_tex) vita2d_free_texture(rabbit_paw_tex);
    if (rabbit_paw_r_tex) vita2d_free_texture(rabbit_paw_r_tex);
    rabbit_tex = rabbit_paw_tex = rabbit_paw_r_tex = NULL;
    rabbit_loaded_color = -1;
    char path[64], msg[128];
    snprintf(path, sizeof(path), "app0:/rabbit_%s.png", fur[i]);
    rabbit_tex = vita2d_load_PNG_file(path);
    snprintf(path, sizeof(path), "app0:/rabbit_paw_%s.png", fur[i]);
    rabbit_paw_tex = vita2d_load_PNG_file(path);
    snprintf(path, sizeof(path), "app0:/rabbit_paw_r_%s.png", fur[i]);
    rabbit_paw_r_tex = vita2d_load_PNG_file(path);
    vita2d_texture *rt[3] = {rabbit_tex, rabbit_paw_tex,
                             rabbit_paw_r_tex};
    for (int j = 0; j < 3; j++)
        if (rt[j])
            vita2d_texture_set_filters(rt[j],
                SCE_GXM_TEXTURE_FILTER_LINEAR,
                SCE_GXM_TEXTURE_FILTER_LINEAR);
    if (rabbit_tex) rabbit_loaded_color = i;
    snprintf(msg, sizeof(msg), "rabbit load color=%d ok=%d paw=%d",
             i, rabbit_tex != NULL, rabbit_paw_tex != NULL);
    voice_log(msg);
#endif
}
static enum anim_mode clip_mode = ANIM_BOOT;
static unsigned long clip_start_frame = 0;
static float avatar_x = 600.0f, avatar_h = 440.0f;
static unsigned long frame_no = 0;
static float wave_hist[28];
static float wave_bar_h[28], wave_bar_v[28];
static float clampf(float v, float lo, float hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}
static unsigned int lerp_color(unsigned int a, unsigned int b, float t) {
    int r = (int)((a & 0xFF) + ((int)(b & 0xFF) - (int)(a & 0xFF)) * t);
    int g = (int)(((a >> 8) & 0xFF) +
                  ((int)((b >> 8) & 0xFF) - (int)((a >> 8) & 0xFF)) * t);
    int bl = (int)(((a >> 16) & 0xFF) +
                   ((int)((b >> 16) & 0xFF) - (int)((a >> 16) & 0xFF)) * t);
    return RGBA8(r, g, bl, 0xFF);
}
static void draw_sparkle(float x, float y, float r, unsigned int c) {
    vita2d_draw_line(x - r, y, x + r, y, c);
    vita2d_draw_line(x, y - r, x, y + r, c);
    vita2d_draw_line(x - r * 0.45f, y - r * 0.45f,
                     x + r * 0.45f, y + r * 0.45f, c);
    vita2d_draw_line(x - r * 0.45f, y + r * 0.45f,
                     x + r * 0.45f, y - r * 0.45f, c);
}
static void draw_background(void) {
    for (int y = 0; y < 544; y += 34)
        vita2d_draw_rectangle(0, (float)y, 960, 34,
            lerp_color(col_bg_top(), col_bg_bottom(), y / 544.0f));
    float t = frame_no / 60.0f;
    /* drifting, twinkling sparkles in blue / pink / gold */
    static const int sp[22][3] = {
        {90,90,10},{210,160,7},{330,80,12},{450,190,7},{120,300,8},
        {260,420,10},{420,470,7},{860,90,11},{910,240,7},{780,150,6},
        {60,470,7},{520,90,6},{700,480,9},{380,300,6},{640,120,8},
        {170,60,6},{880,400,9},{540,430,6},{300,240,5},{740,300,6},
        {40,190,6},{940,120,6}};
    for (int i = 0; i < 12; i++) {
        float tw = 0.5f + 0.5f * sinf(frame_no * 0.045f + i * 1.7f);
        int a = 30 + (int)(130 * tw);
        unsigned int c;
        switch (i % 3) {
        case 0: c = RGBA8(0x9D,0xB8,0xE8,a); break;
        case 1: c = RGBA8(0xF2,0x9D,0xC0,a); break;
        default: c = RGBA8(0xF2,0xD8,0x8A,a); break;
        }
        float x = sp[i][0] + sinf(t * 0.35f + i * 2.3f) * 14.0f;
        float y = sp[i][1] + cosf(t * 0.28f + i * 1.9f) * 10.0f;
        float r = sp[i][2] * (0.65f + 0.45f * tw);
        draw_sparkle(x, y, r, c);
    }
    /* occasional big flash: one sparkle flares up every ~7 s */
    {
        unsigned long cycle = frame_no % 420;
        if (cycle < 55) {
            int i = (int)((frame_no / 420) % 22);
            float p = cycle / 55.0f;
            float flare = sinf(p * 3.14159f);
            float x = sp[i][0] + sinf(t * 0.35f + i * 2.3f) * 14.0f;
            float y = sp[i][1] + cosf(t * 0.28f + i * 1.9f) * 10.0f;
            int a = (int)(200 * flare);
            vita2d_draw_fill_circle(x, y, 6.0f + 26.0f * flare,
                                    RGBA8(0xFF,0xF2,0xC8,a / 4));
            draw_sparkle(x, y, 14.0f + 34.0f * flare,
                         RGBA8(0xFF,0xD8,0x7A,a));
        }
    }
    /* soft bubbles slowly rising */
    for (int i = 0; i < 5; i++) {
        float speed = 9.0f + (i % 4) * 4.0f;
        float y = 560.0f - fmodf(t * speed + i * 137.0f, 600.0f);
        float x = 70.0f + i * 95.0f + sinf(t * 0.6f + i * 2.0f) * 16.0f;
        float r = 4.0f + (i % 3) * 3.0f;
        vita2d_draw_fill_circle(x, y, r, RGBA8(0xB8,0xD8,0xF8,36));
        vita2d_draw_fill_circle(x - r * 0.3f, y - r * 0.3f, r * 0.35f,
                                RGBA8(0xFF,0xFF,0xFF,70));
    }
}
static int effective_avatar_style(void) {
    if (settings.avatar_style == AV_NONE) return AV_NONE;
    if (settings.avatar_style == AV_TREE) return AV_TREE;
    if (settings.avatar_style == AV_RABBIT && rabbit_tex)
        return AV_RABBIT;
    if (settings.avatar_style == AV_PIXEL) {
        for (int i = 0; i < 9; i++)
            if (clip_tex[i]) return AV_PIXEL;
        if (plush_tex) return AV_PLUSH; /* built w/o SDK */
        return custom_tex ? AV_CUSTOM : AV_NONE;
    }
    if (settings.avatar_style == AV_CUSTOM) {
        if (custom_tex) return AV_CUSTOM;
        if (plush_tex) return AV_PLUSH;
        for (int i = 0; i < 9; i++)
            if (clip_tex[i]) return AV_PIXEL;
        return AV_NONE;
    }
    if (plush_tex) return AV_PLUSH;
    if (custom_tex) return AV_CUSTOM;
    for (int i = 0; i < 9; i++)
        if (clip_tex[i]) return AV_PIXEL;
    return AV_NONE;
}
static void apply_pixel_filter(void) {
    unsigned int f = settings.smooth
        ? SCE_GXM_TEXTURE_FILTER_LINEAR
        : SCE_GXM_TEXTURE_FILTER_POINT;
    for (int i = 0; i < 9; i++)
        if (clip_tex[i])
            vita2d_texture_set_filters(clip_tex[i], f, f);
}

/* ------------------------------------------------ dot tree (00.59)
 * Procedural white dot-matrix Christmas tree on a black panel,
 * rotating about the vertical axis (preview v4): cone of white
 * points (size/brightness follow depth), ~10%-height dotted
 * trunk, decorations fixed on the tree surface rotating with it
 * (small white snowflake up top, medium real-time clock with red
 * second hand, large white snowflake below, "Merry Christmas"
 * lettering wrapped left-to-right fading at the back), and a
 * blue Star of Bethlehem on top rotating in sync (squashes
 * edge-on). Generic graphics from code - no image assets, so it
 * ships in the clean release too. Budget: <=700 points total,
 * drawn as small rectangles in back/front depth passes (no
 * sorting, no O(n^2)); decorations are a bounded number of
 * lines/letters. Temp-pool friendly (00.58 lesson). */
#define TREE_POINTS 520
#define TREE_TRUNK_POINTS 70
#define TREE_SNOW 24
static float tree_angle = 0.0f;
static float tree_hash(int i, float salt) {
    float v = sinf(i * 12.9898f + salt * 78.233f) * 43758.5453f;
    return v - floorf(v);
}
static void draw_snowflake(float cx, float cy, float r, int alpha) {
    unsigned int c = RGBA8(0xFF, 0xFF, 0xFF, alpha);
    for (int i = 0; i < 6; i++) {
        float a = i * 3.14159f / 3.0f;
        float ex = cx + cosf(a) * r, ey = cy + sinf(a) * r;
        vita2d_draw_line(cx, cy, ex, ey, c);
        float mx = cx + cosf(a) * r * 0.6f;
        float my = cy + sinf(a) * r * 0.6f;
        vita2d_draw_line(mx, my, cx + cosf(a - 0.6f) * r * 0.85f,
                         cy + sinf(a - 0.6f) * r * 0.85f, c);
        vita2d_draw_line(mx, my, cx + cosf(a + 0.6f) * r * 0.85f,
                         cy + sinf(a + 0.6f) * r * 0.85f, c);
    }
}
static void draw_tree_clock(float cx, float cy, float r, int alpha) {
    unsigned int c = RGBA8(0xFF, 0xFF, 0xFF, alpha);
    for (int i = 0; i < 24; i++) { /* rim as line segments */
        float a0 = i * 6.28318f / 24, a1 = (i + 1) * 6.28318f / 24;
        vita2d_draw_line(cx + cosf(a0) * r, cy + sinf(a0) * r,
                         cx + cosf(a1) * r, cy + sinf(a1) * r, c);
    }
    for (int i = 0; i < 12; i++) {
        float a = i * 3.14159f / 6.0f;
        vita2d_draw_line(cx + cosf(a) * r * 0.82f,
                         cy + sinf(a) * r * 0.82f,
                         cx + cosf(a) * r * 0.94f,
                         cy + sinf(a) * r * 0.94f, c);
    }
    SceDateTime dt;
    memset(&dt, 0, sizeof(dt));
    sceRtcGetCurrentClockLocalTime(&dt);
    float hh = (dt.hour % 12) + dt.minute / 60.0f;
    float mm = dt.minute + dt.second / 60.0f;
    float ha = -1.5708f + hh * 3.14159f / 6.0f;
    float ma = -1.5708f + mm * 3.14159f / 30.0f;
    float sa = -1.5708f + dt.second * 3.14159f / 30.0f;
    vita2d_draw_line(cx, cy, cx + cosf(ha) * r * 0.5f,
                     cy + sinf(ha) * r * 0.5f, c);
    vita2d_draw_line(cx, cy, cx + cosf(ma) * r * 0.75f,
                     cy + sinf(ma) * r * 0.75f, c);
    vita2d_draw_line(cx, cy, cx + cosf(sa) * r * 0.85f,
                     cy + sinf(sa) * r * 0.85f,
                     RGBA8(0xFF, 0x78, 0x78, alpha));
    vita2d_draw_fill_circle(cx, cy, 2.5f, c);
}
/* Blue Star of Bethlehem, rotating with the tree: horizontal
 * squash by |cos(angle)| so it narrows edge-on. Filled with
 * scanline rectangles (bounded, no draw_array stack vertices). */
static void draw_bethlehem(float cx, float cy, float r, float ang) {
    float w = fabsf(cosf(ang));
    if (w < 0.12f) w = 0.12f;
    for (int pass = 0; pass < 2; pass++) {
        float rr = pass ? r * 0.62f : r;
        unsigned int c = pass ? RGBA8(0xE6,0xF4,0xFF,0xFF)
                              : RGBA8(0x9F,0xD4,0xFF,0xFF);
        int steps = 26;
        for (int i = 0; i < steps; i++) {
            float t = -1.0f + 2.0f * i / (steps - 1); /* -1..1 */
            float y = cy + t * rr * (t < 0 ? 1.5f : 1.15f);
            /* 4-point star profile: wide at centre, points top/
             * bottom/left/right */
            float half = rr * (1.0f - fabsf(t)) * 0.9f +
                         rr * 0.10f * (1.0f - fabsf(t));
            if (fabsf(t) < 0.16f) half = rr;
            half *= w;
            float sh = rr * 2.65f / steps + 1.0f;
            vita2d_draw_rectangle(cx - half, y, half * 2, sh, c);
        }
    }
}
static void draw_dot_tree(vita2d_pgf *font, float cx, float bottom,
                          float h, enum anim_mode mode) {
    float speed = 0.011f, bright = 1.0f;
    switch (mode) {
    case ANIM_LISTEN: speed = 0.020f; break;
    case ANIM_THINK: case ANIM_ANSWER: speed = 0.027f; break;
    case ANIM_SPEAK:
        speed = 0.016f;
        bright = 0.9f + 0.25f * sinf(frame_no * 0.35f);
        break;
    case ANIM_HAPPY: speed = 0.022f; bright = 1.15f; break;
    case ANIM_ERROR: speed = 0.004f; bright = 0.55f; break;
    case ANIM_OFF: speed = 0.0f; bright = 0.45f; break;
    default: break;
    }
    tree_angle += speed;
    float pw = h * 0.84f;
    float px = cx - pw / 2, py = bottom - h;
    vita2d_draw_rectangle(px, py, pw, h, RGBA8(0x05,0x05,0x05,0xF5));
    float scale = h / 500.0f;
    float tree_top = py + h * 0.14f;
    float tree_bot = py + h * 0.82f;
    /* falling snow inside the panel */
    for (int i = 0; i < TREE_SNOW; i++) {
        float sx = px + 12 + fmodf(i * 67.3f + frame_no * 0.10f,
                                   pw - 24);
        float sy = py + 10 + fmodf(i * 91.7f + frame_no * 0.40f,
                                   h - 20);
        float r = (1.4f + (i % 3)) * scale * 1.6f;
        vita2d_draw_rectangle(sx, sy, r, r, RGBA8(0xAA,0xAA,0xAA,0x90));
    }
    /* decorations fixed on the cone surface (angle, y frac,
     * radius frac of pw, size frac of h); drawn in the depth
     * pass matching their current facing */
    static const struct { int kind; float yf, rf, a, sf; } deco[3] = {
        {0, 0.30f, 0.13f, 0.6f, 0.034f},  /* small snowflake */
        {1, 0.456f, 0.225f, 2.4f, 0.060f}, /* clock */
        {0, 0.65f, 0.325f, 4.4f, 0.084f},  /* large snowflake */
    };
    for (int pass = 0; pass < 2; pass++) {
        /* cone points */
        for (int i = 0; i < TREE_POINTS; i++) {
            float t = powf(tree_hash(i, 1), 0.85f); /* 0 top 1 bot */
            float ang = tree_hash(i, 2) * 6.28318f + tree_angle;
            float depth = sinf(ang);
            if ((pass == 0) != (depth < 0)) continue;
            float radius = (0.015f + 0.385f * t) * pw;
            float x = cx + cosf(ang) * radius;
            float y = tree_top + t * (tree_bot - tree_top);
            float d01 = (depth + 1.0f) * 0.5f;
            int g = (int)((90 + 165 * d01) * bright);
            if (g > 255) g = 255;
            float r = (1.1f + 2.4f * d01) * scale * 1.7f *
                      (0.7f + 0.6f * tree_hash(i, 3));
            vita2d_draw_rectangle(x - r / 2, y - r / 2, r, r,
                                  RGBA8(g, g, g, 0xFF));
        }
        /* trunk: dotted cylinder, ~10% of panel height */
        for (int i = 0; i < TREE_TRUNK_POINTS; i++) {
            float ang = tree_hash(i, 4) * 6.28318f + tree_angle;
            float depth = sinf(ang);
            if ((pass == 0) != (depth < 0)) continue;
            float x = cx + cosf(ang) * pw * 0.04f;
            float y = tree_bot + tree_hash(i, 5) * h * 0.10f;
            float d01 = (depth + 1.0f) * 0.5f;
            int rr2 = (int)((70 + 60 * d01) * bright);
            int gg = (int)((45 + 38 * d01) * bright);
            int bb = (int)((25 + 20 * d01) * bright);
            float r = 2.6f * scale * 1.7f;
            vita2d_draw_rectangle(x - r / 2, y - r / 2, r, r,
                                  RGBA8(rr2, gg, bb, 0xFF));
        }
        /* snowflakes + clock */
        for (int d = 0; d < 3; d++) {
            float ang = deco[d].a + tree_angle;
            float depth = sinf(ang);
            if ((pass == 0) != (depth < 0)) continue;
            float d01 = (depth + 1.0f) * 0.5f;
            float x = cx + cosf(ang) * deco[d].rf * pw;
            float y = py + deco[d].yf * h;
            float sz = deco[d].sf * h * (0.55f + 0.45f * d01);
            int alpha = (int)((0.25f + 0.75f * d01) * 255 * bright);
            if (alpha > 255) alpha = 255;
            if (deco[d].kind == 1)
                draw_tree_clock(x, y, sz, alpha);
            else
                draw_snowflake(x, y, sz, alpha);
        }
        /* "Merry Christmas" wrapped on the cone, left-to-right
         * on the front face (angle decreases per letter),
         * fading out around the back */
        if (font) {
            static const char word[] = "Merry Christmas";
            for (int i = 0; word[i]; i++) {
                float ang = tree_angle + 2.6f - i * 0.155f;
                float depth = sinf(ang);
                if (depth < -0.35f) continue;
                if ((pass == 0) != (depth < 0)) continue;
                float d01 = (depth + 1.0f) * 0.5f;
                int alpha = (int)((0.2f + 0.8f * d01) * 255 *
                                  bright);
                if (alpha > 255) alpha = 255;
                char ch[2] = {word[i], 0};
                float x = cx + cosf(ang) * pw * 0.265f;
                int w = vita2d_pgf_text_width(font, 0.62f * scale *
                                              1.7f, ch);
                vita2d_pgf_draw_text(font, x - w / 2,
                                     py + h * 0.575f,
                                     RGBA8(0xFF,0xFF,0xFF,alpha),
                                     0.62f * scale * 1.7f, ch);
            }
        }
    }
    draw_bethlehem(cx, py + h * 0.075f, h * 0.064f, tree_angle);
}

/* ------------------------------------ server presence (00.65)
 * agent.status activity_code / task.status from the idle
 * /chat/subscribe stream (phone + scheduled work included)
 * drives every avatar style. Priority: approval > error >
 * listening/speaking > working > done-hearts > idle. */
static int approvals_pending; /* tentative; defined below */
static int server_presence = 0; /* muse_presence */
static char presence_text[128] = "";
static unsigned long hearts_until = 0;
enum ui_mood { UI_IDLE, UI_BUSY, UI_APPROVAL, UI_ERROR,
               UI_LISTEN, UI_SPEAK, UI_HAPPY };
static enum ui_mood ui_mood = UI_IDLE;
static char ui_badge[96] = "";
static unsigned int ui_badge_color = 0;

static void presence_on_event(int presence, const char *text) {
    int was_busy = server_presence == MUSE_PRESENCE_BUSY;
    server_presence = presence;
    copy_sanitized(presence_text, sizeof(presence_text),
                   text ? text : "");
    if ((presence == MUSE_PRESENCE_DONE ||
         (presence == MUSE_PRESENCE_IDLE && was_busy)) &&
        !waiting_reply)
        hearts_until = frame_no + 180; /* ~3 s */
    if (presence == MUSE_PRESENCE_BUSY) hearts_until = 0;
}

/* Compute mood + badge once per frame; returns anim mode. */
static enum anim_mode compute_ui_mood(muse_link_state st) {
    ui_badge[0] = 0;
    if (approvals_pending > 0 ||
        server_presence == MUSE_PRESENCE_APPROVAL) {
        ui_mood = UI_APPROVAL;
        if (approvals_pending > 0)
            snprintf(ui_badge, sizeof(ui_badge), "待授權 %d",
                     approvals_pending);
        else
            snprintf(ui_badge, sizeof(ui_badge), "待授權");
        ui_badge_color = RGBA8(0xB4, 0x53, 0x09, 0xFF);
        return ANIM_THINK;
    }
    if (st == MUSE_LINK_BACKOFF ||
        st == MUSE_LINK_INVALID_PAIRING ||
        st == MUSE_LINK_UNPAIRED_REMOTE ||
        st == MUSE_LINK_UNPAIRED ||
        server_presence == MUSE_PRESENCE_NO_CREDITS ||
        server_presence == MUSE_PRESENCE_ERROR) {
        ui_mood = UI_ERROR;
        snprintf(ui_badge, sizeof(ui_badge), "%s",
                 st == MUSE_LINK_UNPAIRED ? "未配對" :
                 server_presence == MUSE_PRESENCE_NO_CREDITS
                     ? "額度不足" : "連線中/錯誤");
        ui_badge_color = RGBA8(0x6B, 0x72, 0x80, 0xFF);
        return st == MUSE_LINK_UNPAIRED ? ANIM_OFF : ANIM_ERROR;
    }
    if (st != MUSE_LINK_IDLE) { /* connecting states */
        ui_mood = UI_BUSY;
        snprintf(ui_badge, sizeof(ui_badge), "連線中");
        ui_badge_color = RGBA8(0x4A, 0x90, 0xD9, 0xFF);
        return ANIM_THINK;
    }
    if (voice_recording) { ui_mood = UI_LISTEN; return ANIM_LISTEN; }
    if (play_busy) { ui_mood = UI_SPEAK; return ANIM_SPEAK; }
    if (waiting_reply || server_presence == MUSE_PRESENCE_BUSY) {
        ui_mood = UI_BUSY;
        snprintf(ui_badge, sizeof(ui_badge), "工作中");
        ui_badge_color = RGBA8(0x8B, 0x5C, 0xF6, 0xFF);
        return waiting_reply ? ANIM_THINK : ANIM_ANSWER;
    }
    if (frame_no < hearts_until) {
        ui_mood = UI_HAPPY;
        return ANIM_HAPPY;
    }
    ui_mood = UI_IDLE;
    return frame_no < 180 ? ANIM_BOOT : ANIM_IDLE;
}

static void draw_heart(float x, float y, float s, unsigned int c) {
    vita2d_draw_fill_circle(x - s * 0.32f, y, s * 0.36f, c);
    vita2d_draw_fill_circle(x + s * 0.32f, y, s * 0.36f, c);
    for (int i = 0; i < 4; i++) {
        float w = s * (1.25f - i * 0.30f);
        vita2d_draw_rectangle(x - w / 2, y + i * s * 0.26f, w,
                              s * 0.28f, c);
    }
}

/* Badge + thought bubble / hearts above the avatar. Few
 * primitives, badge text width cached (00.58 GPU lesson). */
static void draw_presence_overlay(vita2d_pgf *font) {
    float top = 502.0f - avatar_h;
    if (top < 56.0f) top = 56.0f;
    if (ui_mood == UI_BUSY) {
        float bx = avatar_x + avatar_h * 0.30f, by = top + 6;
        unsigned int c = RGBA8(0xFF, 0xFF, 0xFF, 0xE6);
        vita2d_draw_fill_circle(bx - 34, by + 26, 7, c);
        vita2d_draw_fill_circle(bx - 18, by + 12, 11, c);
        vita2d_draw_fill_circle(bx + 8, by, 24, c);
        int dots = 1 + (int)(frame_no / 18) % 3;
        char d[8] = "";
        for (int i = 0; i < dots; i++) strcat(d, ".");
        vita2d_pgf_draw_text(font, bx - 2, by + 8,
                             RGBA8(0x37, 0x47, 0x4F, 0xFF), 1.0f, d);
    } else if (ui_mood == UI_HAPPY) {
        for (int i = 0; i < 5; i++) {
            float ph = fmodf(frame_no * 0.9f + i * 37.0f, 180.0f);
            float x = avatar_x - 90 + i * 45 +
                      sinf(frame_no * 0.06f + i * 1.9f) * 8;
            float y = top + 70 - ph * 0.45f;
            int a = 255 - (int)(ph * 1.2f);
            if (a < 0) a = 0;
            draw_heart(x, y, 15.0f,
                       RGBA8(0xF4, 0x72, 0xB6, a));
        }
    }
    if (!ui_badge[0]) return;
    static char cached[96] = "";
    static int cached_w = 0;
    if (strcmp(cached, ui_badge) != 0) {
        snprintf(cached, sizeof(cached), "%s", ui_badge);
        cached_w = vita2d_pgf_text_width(font, 0.82f, ui_badge);
    }
    float bw = cached_w + 28, bh = 34;
    float bx = avatar_x - bw / 2, by = 502.0f - bh - 2;
    if (bx < 8) bx = 8;
    if (bx + bw > 952) bx = 952 - bw;
    vita2d_draw_rectangle(bx, by, bw, bh, ui_badge_color);
    vita2d_draw_fill_circle(bx, by + bh / 2, bh / 2, ui_badge_color);
    vita2d_draw_fill_circle(bx + bw, by + bh / 2, bh / 2,
                            ui_badge_color);
    vita2d_pgf_draw_text(font, bx + 14, by + 24,
                         RGBA8(0xFF, 0xFF, 0xFF, 0xFF), 0.82f,
                         ui_badge);
}

static void draw_avatar(vita2d_pgf *font, float target_x,
                        float target_h, enum anim_mode mode) {
    static const float size_factor[3] = {1.0f, 0.78f, 0.58f};
    target_h *= size_factor[settings.size];
    /* smooth glide between hero (centre-right) and side layouts */
    avatar_x += (target_x - avatar_x) * 0.08f;
    avatar_h += (target_h - avatar_h) * 0.08f;
    int style = effective_avatar_style();
    if (style == AV_TREE) {
        draw_dot_tree(font, avatar_x, 502.0f, avatar_h, mode);
        draw_presence_overlay(font);
        return;
    }
    if (style == AV_NONE) {
#ifdef MUSE_CLEAN_RELEASE
        /* No custom image yet: generic glowing sparkle orb
         * (not the official character) so the layout holds. */
        if (settings.avatar_style == AV_CUSTOM) {
            float bob = sinf(frame_no * 0.045f) * 6.0f;
            float cy = 502.0f - avatar_h / 2 + bob;
            float r = avatar_h * 0.30f;
            vita2d_draw_fill_circle(avatar_x, cy, r,
                                    RGBA8(0x8B,0x5C,0xF6,0x33));
            vita2d_draw_fill_circle(avatar_x, cy, r * 0.62f,
                                    RGBA8(0x8B,0x5C,0xF6,0x66));
            draw_sparkle(avatar_x, cy, r * 0.8f,
                         RGBA8(0xC4,0xB5,0xFD,0xFF));
        }
#endif
        draw_presence_overlay(font);
        return;
    }
    if (style == AV_PLUSH || style == AV_CUSTOM ||
        style == AV_RABBIT) {
        vita2d_texture *tex = style == AV_CUSTOM ? custom_tex
                              : style == AV_RABBIT
                                    ? rabbit_tex
                                                   : plush_tex;
        float bob_amp = ui_mood == UI_SPEAK ? 14.0f : 6.0f;
        float bob = sinf(frame_no * 0.045f) * bob_amp;
        float breathe = 1.0f + sinf(frame_no * 0.03f) * 0.012f;
        float h = avatar_h * breathe;
        float tw = (float)vita2d_texture_get_width(tex);
        float th = (float)vita2d_texture_get_height(tex);
        if (tw <= 0 || th <= 0) return;
        float w = h * tw / th;
        if (w > 560.0f) { w = 560.0f; h = w * th / tw; }
        unsigned int tint = ui_mood == UI_ERROR
            ? RGBA8(0x8A, 0x8A, 0x8A, 0xFF)
            : RGBA8(0xFF, 0xFF, 0xFF, 0xFF);
        if (ui_mood == UI_LISTEN) { /* headset glow */
            float gr = h * 0.34f *
                (1.0f + 0.05f * sinf(frame_no * 0.25f));
            vita2d_draw_fill_circle(avatar_x, 502.0f - h * 0.72f + bob,
                                    gr, RGBA8(0x4A, 0x90, 0xD9, 0x33));
        }
        vita2d_draw_texture_tint_scale(tex, avatar_x - w / 2,
                                  502.0f - h + bob, w / tw, h / th,
                                  tint);
        if (style == AV_RABBIT &&
            rabbit_paw_tex &&
            rabbit_paw_r_tex) {
            /* Typing paws: paw sprites (cropped by
             * tools/gen_rabbit.py, base paw erased) alternate
             * up/down and forward/back over the keyboard.
             * Faster while thinking/answering. */
            float rate = ui_mood == UI_BUSY ? 0.85f :
                         ui_mood == UI_APPROVAL ? 0.25f :
                         ui_mood == UI_ERROR ? 0.15f : 0.5f;
            float ph = ui_mood == UI_HAPPY
                ? 0.0f : sinf(frame_no * rate);
            float pw2 = w * 0.32f, ph2 = h * 0.22f;
            float base_x = avatar_x - w / 2;
            float base_y = 502.0f - h + bob;
            float lift_l = ph > 0 ? ph : 0;
            float lift_r = ph < 0 ? -ph : 0;
            float ptw = (float)vita2d_texture_get_width(
                rabbit_paw_tex);
            float pth = (float)vita2d_texture_get_height(
                rabbit_paw_tex);
            if (ptw > 0 && pth > 0) {
                /* left paw aligned over the original paw on
                 * the keyboard (00.61: fur-masked sprite, small
                 * amplitude so the base paw never doubles) */
                vita2d_draw_texture_tint_scale(
                    rabbit_paw_tex,
                    base_x + w * 0.10f + ph * w * 0.008f,
                    base_y + h * 0.66f - lift_l * h * 0.014f,
                    pw2 / ptw, ph2 / pth, tint);
                /* right (mirrored) paw at the keyboard's right
                 * edge, mostly tucked behind the laptop lid -
                 * 00.60 placed it at x=0.42 on the lid itself */
                vita2d_draw_texture_tint_scale(
                    rabbit_paw_r_tex,
                    base_x + w * 0.42f - ph * w * 0.008f,
                    base_y + h * 0.70f - lift_r * h * 0.014f,
                    pw2 * 0.72f / ptw, ph2 * 0.72f / pth, tint);
            }
        }
        draw_presence_overlay(font);
        return;
    }
    if (mode != clip_mode) {
        clip_mode = mode;
        clip_start_frame = frame_no;
    }
    vita2d_texture *tex = clip_tex[mode];
    if (!tex) tex = clip_tex[ANIM_IDLE];
    if (!tex) return;
    unsigned long elapsed = frame_no - clip_start_frame;
    int idx = (int)(elapsed * 25 / 60) % CLIPS[mode].frames;
    if (idx < 0) idx = 0;
    float scale = avatar_h / 64.0f;
    vita2d_draw_texture_tint_part_scale(
        tex, avatar_x - avatar_h / 2, 502.0f - avatar_h,
        (float)(idx % 10) * 64, (float)(idx / 10) * 64,
        64, 64, scale, scale,
        ui_mood == UI_ERROR ? RGBA8(0x8A, 0x8A, 0x8A, 0xFF)
                            : RGBA8(0xFF, 0xFF, 0xFF, 0xFF));
    draw_presence_overlay(font);
}
static void draw_rounded_bar(float x, float y, float w, float h,
                             unsigned int c) {
    float r = w / 2;
    if (h < w) r = h / 2;
    vita2d_draw_rectangle(x, y + r, w, h - 2 * r, c);
    vita2d_draw_fill_circle(x + r, y + r, r, c);
    vita2d_draw_fill_circle(x + r, y + h - r, r, c);
}



/* ------------------------------------------ approvals (00.55)
 * The SDK has no approval API: permission cards can only be
 * answered in the phone app. approvals.snapshot events on the
 * chat stream drive a banner + beep so the user knows to check
 * their phone; it clears itself when pending returns to 0. */
static int approvals_pending = 0;
static char approvals_title[160] = "";
static volatile int beep_busy = 0; /* defined here */
static int beep_thread(SceSize args, void *argp) {
    (void)args; (void)argp;
    int port = sceAudioOutOpenPort(SCE_AUDIO_OUT_PORT_TYPE_BGM, 1024,
                                   48000, SCE_AUDIO_OUT_MODE_MONO);
    if (port >= 0) {
        int vol[2] = {SCE_AUDIO_OUT_MAX_VOL / 2,
                      SCE_AUDIO_OUT_MAX_VOL / 2};
        sceAudioOutSetVolume(port,
                             SCE_AUDIO_VOLUME_FLAG_L_CH |
                                 SCE_AUDIO_VOLUME_FLAG_R_CH,
                             vol);
        static int16_t buf[1024];
        for (int beep = 0; beep < 2; beep++) {
            for (int grain = 0; grain < 6; grain++) {
                for (int i = 0; i < 1024; i++) {
                    float t = (grain * 1024 + i) / 48000.0f;
                    float env = 1.0f - grain / 6.0f;
                    buf[i] = (int16_t)(sinf(6.28318f * 880.0f * t) *
                                       9000.0f * env);
                }
                sceAudioOutOutput(port, buf);
            }
            memset(buf, 0, sizeof(buf));
            for (int grain = 0; grain < 3; grain++)
                sceAudioOutOutput(port, buf);
        }
        sceAudioOutReleasePort(port);
    }
    beep_busy = 0;
    return 0;
}
static void approvals_beep(void) {
    if (beep_busy || play_busy) return; /* never talk over TTS */
    beep_busy = 1;
    SceUID thid = sceKernelCreateThread("muse_beep", beep_thread,
                                        0x10000100, 0x20000, 0, 0,
                                        NULL);
    if (thid < 0 || sceKernelStartThread(thid, 0, NULL) < 0)
        beep_busy = 0;
}
static void draw_approvals_banner(vita2d_pgf *font) {
    if (!settings.approval_notify || approvals_pending <= 0) return;
    float pulse = 0.5f + 0.5f * sinf(frame_no * 0.12f);
    int alpha = 0xC8 + (int)(0x37 * pulse);
    float bw = 620, bh = approvals_title[0] ? 64 : 44;
    float bx = (960 - bw) / 2, by = 14;
    vita2d_draw_rectangle(bx, by, bw, bh,
                          RGBA8(0xB4, 0x53, 0x09, alpha));
    vita2d_draw_rectangle(bx, by, bw, 3,
                          RGBA8(0xF5, 0x9E, 0x0B, 0xFF));
    char line[128];
    snprintf(line, sizeof(line),
             "! 有 %d 個待授權，請在手機 app 確認",
             approvals_pending);
    int w = vita2d_pgf_text_width(font, 0.92f, line);
    vita2d_pgf_draw_text(font, (960 - w) / 2, by + 30,
                         RGBA8(0xFF, 0xFF, 0xFF, 0xFF), 0.92f, line);
    if (approvals_title[0]) {
        int tw = vita2d_pgf_text_width(font, 0.78f, approvals_title);
        vita2d_pgf_draw_text(font, (960 - tw) / 2, by + 54,
                             RGBA8(0xFF, 0xE8, 0xC8, 0xFF), 0.78f,
                             approvals_title);
    }
}

/* ------------------------------------------------ settings menu */
#define SETTINGS_ROWS 7
static const char *settings_label(int row) {
    static const char *labels[SETTINGS_ROWS] = {
        "Avatar 樣式", "兔子毛色", "像素濾鏡", "角色大小",
        "語音回覆", "主題", "待授權通知"};
    return labels[row];
}
static const char *settings_value(int row) {
    switch (row) {
    case 0:
#ifdef MUSE_CLEAN_RELEASE
        return settings.avatar_style == AV_CUSTOM ? "自訂圖片" :
               settings.avatar_style == AV_TREE ? "點陣聖誕樹" :
               "無角色";
#else
        return settings.avatar_style == AV_PIXEL ? "官方像素" :
               settings.avatar_style == AV_PLUSH ? "毛絨大頭照" :
               settings.avatar_style == AV_CUSTOM ? "自訂圖片" :
               settings.avatar_style == AV_TREE ? "點陣聖誕樹" :
               settings.avatar_style == AV_RABBIT ? "絨毛兔子" :
               "無角色";
#endif
    case 1: {
        static const char *fur[4] = {"黑白", "灰白", "橘白",
                                     "棕白"};
        int i = settings.rabbit_color;
        return fur[i < 0 || i > 3 ? 2 : i];
    }
    case 2: return settings.smooth ? "平滑" : "銳利像素";
    case 3:
        return settings.size == 0 ? "大" :
               settings.size == 1 ? "中" : "小";
    case 4: return settings.tts ? "開" : "關";
    case 5: return settings.dark ? "深色" : "淺色";
    default: return settings.approval_notify ? "開" : "關";
    }
}
static void settings_cycle(int row) {
    switch (row) {
    case 0:
#ifdef MUSE_CLEAN_RELEASE
        settings.avatar_style =
            settings.avatar_style == AV_CUSTOM ? AV_TREE :
            settings.avatar_style == AV_TREE ? AV_NONE : AV_CUSTOM;
#else
        /* cycle: pixel -> plush -> rabbit -> custom -> tree
         * -> none */
        {
            static const int order[6] = {AV_PIXEL, AV_PLUSH,
                                         AV_RABBIT, AV_CUSTOM,
                                         AV_TREE, AV_NONE};
            int cur = 0;
            for (int i = 0; i < 6; i++)
                if (order[i] == settings.avatar_style) cur = i;
            settings.avatar_style = order[(cur + 1) % 6];
            if (settings.avatar_style == AV_RABBIT)
                rabbit_load();
        }
#endif
        break;
    case 1:
        settings.rabbit_color = (settings.rabbit_color + 1) % 4;
        if (settings.avatar_style == AV_RABBIT) rabbit_load();
        break;
    case 2:
        settings.smooth = !settings.smooth;
        apply_pixel_filter();
        break;
    case 3: settings.size = (settings.size + 1) % 3; break;
    case 4: settings.tts = !settings.tts; break;
    case 5: settings.dark = !settings.dark; break;
    default: settings.approval_notify = !settings.approval_notify; break;
    }
    settings_save();
}
static void draw_settings_menu(vita2d_pgf *font) {
    vita2d_draw_rectangle(0, 0, 960, 544, RGBA8(0x10,0x14,0x20,0x99));
    float px = 280, py = 52, pw = 400, ph = 440;
    vita2d_draw_rectangle(px, py, pw, ph,
                          settings.dark ? RGBA8(0x22,0x2C,0x42,0xFF)
                                        : RGBA8(0xFF,0xFF,0xFF,0xFF));
    vita2d_pgf_draw_text(font, px + 28, py + 44, col_text(), 1.05f,
                         "設定");
    for (int i = 0; i < SETTINGS_ROWS; i++) {
        float ry = py + 76 + i * 44;
        if (i == settings_sel)
            vita2d_draw_rectangle(px + 14, ry - 28, pw - 28, 42,
                                  settings.dark
                                      ? RGBA8(0x34,0x46,0x66,0xFF)
                                      : RGBA8(0xE3,0xEE,0xFC,0xFF));
        vita2d_pgf_draw_text(font, px + 28, ry, col_text(), 0.92f,
                             settings_label(i));
        const char *v = settings_value(i);
        int w = vita2d_pgf_text_width(font, 0.92f, v);
        vita2d_pgf_draw_text(font, px + pw - 28 - w, ry, col_muted(),
                             0.92f, v);
    }
    vita2d_pgf_draw_text(font, px + 28, py + ph - 18, col_faint(),
                         0.75f, "↑↓ 選擇  ○ 切換  × 關閉");
}
static void draw_gear(vita2d_pgf *font) {
    float cx = 916, cy = 34;
    unsigned int c = col_muted();
    for (int i = 0; i < 8; i++) {
        float a = i * 3.14159f / 4.0f;
        vita2d_draw_line(cx + cosf(a) * 9, cy + sinf(a) * 9,
                         cx + cosf(a) * 14, cy + sinf(a) * 14, c);
    }
    vita2d_draw_fill_circle(cx, cy, 9, c);
    vita2d_draw_fill_circle(cx, cy, 4,
                            settings.dark ? RGBA8(0x1E,0x2A,0x44,0xFF)
                                          : RGBA8(0xE8,0xF1,0xFB,0xFF));
    int w = vita2d_pgf_text_width(font, 0.75f, "設定");
    vita2d_pgf_draw_text(font, cx - 20 - w, cy + 6, col_muted(),
                         0.75f, "設定");
}

int main(int argc, char *argv[]) {
    (void)argc; (void)argv;
    msgs = calloc(MAX_MSGS, sizeof(chat_msg));
    if (!msgs) return 1;
    run_self_tests();

    sceSysmoduleLoadModule(SCE_SYSMODULE_NET);
    sceSysmoduleLoadModule(SCE_SYSMODULE_IME);
    sceSysmoduleLoadModule(SCE_SYSMODULE_APPUTIL);
    {
        SceAppUtilInitParam init_param;
        SceAppUtilBootParam boot_param;
        memset(&init_param, 0, sizeof(init_param));
        memset(&boot_param, 0, sizeof(boot_param));
        sceAppUtilInit(&init_param, &boot_param);
    }
    SceNetInitParam net_param = {net_mem, sizeof(net_mem), 0};
    sceNetInit(&net_param);
    sceNetCtlInit();
    muse_ensure_dir("ux0:/data");
    muse_ensure_dir("ux0:/data/muse");
    settings_load();

    muse_link_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.state_dir = "ux0:/data/muse";
    cfg.factory = tls_factory;
    cfg.destroy = tls_destroy;
    cfg.display_name = "PS Vita";
    cfg.version = "0.6.2";
    cfg.timeout_ms = 15000;
    g_link = muse_link_create(&cfg);
    SceUID thid = sceKernelCreateThread("muse_link", link_thread,
                                        0x10000100, 0x100000, 0, 0, NULL);
    if (thid >= 0) sceKernelStartThread(thid, 0, NULL);

    /* Larger temp pool: background + avatar + text draws each
     * frame allocate vertices from it; the default pool can be
     * exhausted mid-frame during streaming (GPU crash). */
    vita2d_init_advanced(4 * 1024 * 1024);
    for (int i = 0; i < 9; i++) {
        char path[64];
        snprintf(path, sizeof(path), "app0:/avatar/%s.png",
                 CLIPS[i].file);
        clip_tex[i] = vita2d_load_PNG_file(path);
        if (clip_tex[i])
            vita2d_texture_set_filters(clip_tex[i],
                                       SCE_GXM_TEXTURE_FILTER_POINT,
                                       SCE_GXM_TEXTURE_FILTER_POINT);
    }
    plush_tex = vita2d_load_PNG_file("app0:/avatar.png");
    if (plush_tex)
        vita2d_texture_set_filters(plush_tex,
                                   SCE_GXM_TEXTURE_FILTER_LINEAR,
                                   SCE_GXM_TEXTURE_FILTER_LINEAR);
    /* Rabbit textures load lazily (00.60): only when the
     * saved style is the rabbit, otherwise on first switch. */
    if (settings.avatar_style == AV_RABBIT) rabbit_load();
    custom_tex = vita2d_load_PNG_file("ux0:/data/muse/avatar.png");
    if (custom_tex)
        vita2d_texture_set_filters(custom_tex,
                                   SCE_GXM_TEXTURE_FILTER_LINEAR,
                                   SCE_GXM_TEXTURE_FILTER_LINEAR);
    apply_pixel_filter();
    vita2d_set_clear_color(RGBA8(0xE8, 0xF1, 0xFB, 0xFF));
    vita2d_system_pgf_config font_cfgs[2] = {
        {SCE_FONT_LANGUAGE_CHINESE, in_cjk_group},
        {SCE_FONT_LANGUAGE_LATIN, in_latin_group},
    };
    vita2d_pgf *font = vita2d_load_system_pgf(2, font_cfgs);
    if (!font) font = vita2d_load_default_pgf();
    /* Configure common dialog once, after GXM is up (vita2d_init),
     * with the real system language / enter-button assignment.
     * ConfigParamInit's MAX_VALUE sentinels are rejected by the
     * firmware (0x80020431 INVALID_LANGUAGE). */
    {
        SceCommonDialogConfigParam config;
        sceCommonDialogConfigParamInit(&config);
        int lang = -1, enter = -1;
        if (sceAppUtilSystemParamGetInt(SCE_SYSTEM_PARAM_ID_LANG,
                                        &lang) >= 0 &&
            lang >= 0 && lang < (int)SCE_SYSTEM_PARAM_LANG_TURKISH + 1)
            config.language = (SceSystemParamLang)lang;
        else
            config.language = SCE_SYSTEM_PARAM_LANG_CHINESE_T;
        if (sceAppUtilSystemParamGetInt(SCE_SYSTEM_PARAM_ID_ENTER_BUTTON,
                                        &enter) >= 0 &&
            (enter == SCE_SYSTEM_PARAM_ENTER_BUTTON_CIRCLE ||
             enter == SCE_SYSTEM_PARAM_ENTER_BUTTON_CROSS))
            config.enterButtonAssign =
                (SceSystemParamEnterButtonAssign)enter;
        else
            config.enterButtonAssign = SCE_SYSTEM_PARAM_ENTER_BUTTON_CIRCLE;
        int crc = sceCommonDialogSetConfigParam(&config);
        if (crc < 0)
            snprintf(status_line, sizeof(status_line),
                     "dialog config failed (0x%08X)",
                     (unsigned int)crc);
    }
    sceCtrlSetSamplingMode(SCE_CTRL_MODE_ANALOG);
    sceTouchSetSamplingState(SCE_TOUCH_PORT_FRONT,
                             SCE_TOUCH_SAMPLING_STATE_START);

    unsigned int prev_buttons = 0;
    int select_hold = 0;
    int touch_prev_y = -1;
    while (1) {
        SceCtrlData pad;
        sceCtrlPeekBufferPositive(0, &pad, 1);
        unsigned int pressed = pad.buttons & ~prev_buttons;
        prev_buttons = pad.buttons;
        /* While the IME dialog is up it owns the screen/GXM surface;
         * exiting under it crashes the GPU driver. Close IME first. */
        if ((pad.buttons & SCE_CTRL_START) && !ime_open &&
            !settings_open) break;
        if ((pressed & SCE_CTRL_START) && settings_open)
            settings_open = 0;

        /* chat events from worker */
        muse_chat_event ev;
        while (g_link && muse_link_chat_poll(g_link, &ev)) {
            if (ev.type == MUSE_CHAT_DELTA) append_reply(ev.text);
            else if (ev.type == MUSE_CHAT_DONE) {
                set_reply_final(ev.text);
                waiting_reply = 0;
                hearts_until = frame_no + 180;
            } else if (ev.type == MUSE_CHAT_ERROR) {
                snprintf(status_line, sizeof(status_line), "error: %s",
                         ev.text);
                waiting_reply = 0;
            } else if (ev.type == MUSE_CHAT_STATUS && ev.text[0]) {
                snprintf(status_line, sizeof(status_line), "%s", ev.text);
            } else if (ev.type == MUSE_CHAT_APPROVALS) {
                if (settings.approval_notify &&
                    ev.value > approvals_pending && ev.value > 0)
                    approvals_beep();
                approvals_pending = ev.value;
                copy_sanitized(approvals_title,
                               sizeof(approvals_title), ev.text);
            } else if (ev.type == MUSE_CHAT_PRESENCE) {
                presence_on_event(ev.value, ev.text);
            } else if (ev.type == MUSE_CHAT_AUDIO && ev.data) {
                if (settings.tts) {
                    voice_play_mp3(ev.data, ev.data_len);
                    ev.data = NULL;
                } /* else drop: spoken replies disabled */
            }
            free(ev.text);
            free(ev.data);
        }

        if (ime_open) {
            int ime_status = (int)sceImeDialogGetStatus();
            if (ime_status != ime_last_status) {
                char msg[96];
                snprintf(msg, sizeof(msg), "status=%d frame=%lu",
                         ime_status, ime_frame);
                ime_log(msg);
                ime_last_status = ime_status;
            }
            if (ime_status == SCE_COMMON_DIALOG_STATUS_FINISHED) {
                SceImeDialogResult result;
                memset(&result, 0, sizeof(result));
                int grc = sceImeDialogGetResult(&result);
                {
                    char msg[128];
                    snprintf(msg, sizeof(msg),
                             "finished get_result_rc=0x%08X result=%d button=%d",
                             (unsigned int)grc, result.result,
                             result.button);
                    ime_log(msg);
                }
                if (result.button == SCE_IME_DIALOG_BUTTON_ENTER) {
                    char text[2048];
                    utf16_to_utf8(ime_buffer, text, sizeof(text));
                    send_user_text(text);
                }
                int trc = sceImeDialogTerm();
                {
                    char msg[96];
                    snprintf(msg, sizeof(msg), "term rc=0x%08X",
                             (unsigned int)trc);
                    ime_log(msg);
                }
                ime_open = 0;
                ime_last_status = -1;
            }
        } else if (settings_open) {
            if (pressed & SCE_CTRL_UP)
                settings_sel = (settings_sel + SETTINGS_ROWS - 1) %
                               SETTINGS_ROWS;
            if (pressed & SCE_CTRL_DOWN)
                settings_sel = (settings_sel + 1) % SETTINGS_ROWS;
            if (pressed & (SCE_CTRL_CIRCLE | SCE_CTRL_LEFT |
                           SCE_CTRL_RIGHT))
                settings_cycle(settings_sel);
            if (pressed & SCE_CTRL_CROSS) settings_open = 0;
            /* touch: tap a row to cycle it, tap outside to close */
            SceTouchData touch;
            memset(&touch, 0, sizeof(touch));
            sceTouchPeek(SCE_TOUCH_PORT_FRONT, &touch, 1);
            if (touch.reportNum > 0 && touch_prev_y < 0) {
                int tx = touch.report[0].x * 960 / 1920;
                int ty = touch.report[0].y * 544 / 1088;
                if (tx >= 280 && tx < 680 && ty >= 100 &&
                    ty < 100 + SETTINGS_ROWS * 44) {
                    int row = (ty - 100) / 44;
                    if (row >= 0 && row < SETTINGS_ROWS) {
                        settings_sel = row;
                        settings_cycle(row);
                    }
                } else {
                    settings_open = 0;
                }
                touch_prev_y = ty;
            } else if (touch.reportNum == 0) {
                touch_prev_y = -1;
            }
        } else {
            /* SELECT: short press todo, long press (>=0.5 s)
             * settings menu */
            if (pad.buttons & SCE_CTRL_SELECT) {
                select_hold++;
                if (select_hold == 30) {
                    settings_open = 1;
                    settings_sel = 0;
                }
            } else {
                if (select_hold > 0 && select_hold < 30)
                    send_user_text("待辦提醒");
                select_hold = 0;
            }
            if (pressed & SCE_CTRL_CIRCLE) ime_start();
            /* Shortcuts; send_user_text/send_voice reject while a
             * turn is in flight, so holding/mashing cannot queue
             * duplicates. */
            if (pressed & SCE_CTRL_TRIANGLE)
                send_user_text("今日摘要");
            /* SELECT short press = 待辦提醒; long press opens
             * settings (handled below with select_hold). */
            if (pressed & SCE_CTRL_CROSS)
                send_user_text("天氣如何？");
            if (pressed & SCE_CTRL_LTRIGGER)
                send_user_text("股價如何？先顯示 0050 元大台灣50");
            if ((pressed & SCE_CTRL_SQUARE) && !waiting_reply) {
                nmsgs = 0;
                scroll_px = 0;
                snprintf(status_line, sizeof(status_line),
                         "對話已清除");
            }
            /* push-to-talk: hold R to record, release to send
             * (like the PSP client's Hold R to talk) */
            if (pad.buttons & SCE_CTRL_RTRIGGER) {
                if (!voice_recording) voice_record_start();
                voice_record_pump();
            } else if (voice_recording) {
                voice_record_stop_send();
            }
            if (pressed & SCE_CTRL_UP) scroll_px += 60;
            if (pressed & SCE_CTRL_DOWN) scroll_px -= 60;
            if (scroll_px < 0) scroll_px = 0;
            /* touch: tap bottom bar opens IME; drag scrolls */
            SceTouchData touch;
            memset(&touch, 0, sizeof(touch));
            sceTouchPeek(SCE_TOUCH_PORT_FRONT, &touch, 1);
            if (touch.reportNum > 0) {
                int tx = touch.report[0].x * 960 / 1920;
                int ty = touch.report[0].y * 544 / 1088;
                if (touch_prev_y >= 0) {
                    scroll_px += ty - touch_prev_y;
                    if (scroll_px < 0) scroll_px = 0;
                } else if (tx > 850 && ty < 72) {
                    settings_open = 1; /* gear, top-right */
                    settings_sel = 0;
                } else if (ty > 500) {
                    ime_start();
                }
                touch_prev_y = ty;
            } else {
                touch_prev_y = -1;
            }
        }

        muse_link_state st = MUSE_LINK_UNPAIRED;
        char detail[256] = "", node[64] = "";
        if (g_link)
            muse_link_snapshot(g_link, &st, detail, sizeof(detail),
                               node, sizeof(node));

        frame_no++;
        vita2d_start_drawing();
        vita2d_clear_screen();
        draw_background();

        /* status top-left: coloured square + small label */
        const char *status_label;
        unsigned int status_color;
        switch (st) {
        case MUSE_LINK_IDLE:
            status_label = "Connected";
            status_color = RGBA8(0x3D,0xC9,0x6B,0xFF); break;
        case MUSE_LINK_REFRESH:
        case MUSE_LINK_FETCH_VMS:
            status_label = "Joining Wi-Fi";
            status_color = RGBA8(0x4A,0x90,0xD9,0xFF); break;
        case MUSE_LINK_CONNECT_WS:
        case MUSE_LINK_NOISE:
        case MUSE_LINK_REGISTER:
            status_label = "Connecting";
            status_color = RGBA8(0x4A,0x90,0xD9,0xFF); break;
        case MUSE_LINK_UNPAIRED:
        case MUSE_LINK_INVALID_PAIRING:
        case MUSE_LINK_UNPAIRED_REMOTE:
            status_label = "Not paired";
            status_color = RGBA8(0x9A,0xA3,0xAF,0xFF); break;
        default:
            status_label = muse_link_state_name(st);
            status_color = RGBA8(0xE8,0x8A,0x4A,0xFF); break;
        }
        vita2d_draw_rectangle(28, 26, 14, 14, status_color);
        vita2d_pgf_draw_text(font, 52, 40,
                             col_muted(), 0.85f,
                             status_label);
        if (detail[0] && st != MUSE_LINK_IDLE)
            vita2d_pgf_draw_text(font, 28, 66,
                                 col_faint(), 0.7f, detail);
        if (nfail) {
            char line[64];
            snprintf(line, sizeof(line), "self-test %d/%d",
                     nresults - nfail, nresults);
            vita2d_pgf_draw_text(font, 800, 40,
                                 RGBA8(0xD9,0x4A,0x4A,0xFF), 0.8f, line);
        }

        /* mode: listening / answering / idle hero */
        enum anim_mode eff_mode = compute_ui_mood(st);
        int has_reply = nmsgs > 0 && !msgs[nmsgs - 1].from_user;
        int answering = waiting_reply || has_reply;
        if (voice_recording) {
            draw_avatar(font, 210, 340, eff_mode);
            vita2d_pgf_draw_text(font, 420, 210,
                                 col_text(), 1.15f,
                                 "Listening");
            memmove(&wave_hist[0], &wave_hist[1],
                    sizeof(float) * 27);
            wave_hist[27] = voice_level;
            for (int i = 0; i < 28; i++) {
                float lv = wave_hist[i];
                float target = 14 + lv * 140;
                /* spring physics: bars overshoot and bounce */
                wave_bar_v[i] += (target - wave_bar_h[i]) * 0.20f;
                wave_bar_v[i] *= 0.70f;
                wave_bar_h[i] += wave_bar_v[i];
                float bh = wave_bar_h[i];
                if (bh < 10) bh = 10;
                if (bh > 190) bh = 190;
                float mix = clampf((bh - 14) / 140.0f, 0.0f, 1.0f);
                int cr = (int)(0xF2 + (0xC0 - 0xF2) * mix);
                int cg = (int)(0x9D + (0x6F - 0x9D) * mix);
                int cb = (int)(0x8A + (0xF0 - 0x8A) * mix);
                draw_rounded_bar(424 + i * 18, 320 - bh / 2, 11, bh,
                                 RGBA8(cr, cg, cb, 0xFF));
            }
            vita2d_pgf_draw_text(font, 420, 400,
                                 col_faint(), 0.8f,
                                 "放開 R 送出");
        } else if (answering) {
            draw_avatar(font, 185, 330, eff_mode);
            /* latest user question, small and grey */
            for (int i = nmsgs - 1; i >= 0; i--) {
                if (msgs[i].from_user) {
                    /* question on one sanitized line; do not
                     * touch wrap_lines (reply wrap cache) */
                    char qline[160];
                    copy_sanitized(qline, sizeof(qline),
                                   msgs[i].text);
                    for (char *q = qline; *q; q++)
                        if (*q == '\n') *q = ' ';
                    vita2d_pgf_draw_text(font, 372, 96,
                                         col_faint(), 0.8f, qline);
                    break;
                }
            }
            vita2d_pgf_draw_text(font, 372, 156,
                                 col_muted(), 0.9f,
                                 "Muse");
            if (has_reply) {
                /* Rewrapping every frame calls pgf_text_width per
                 * character (thousands of glyph lookups/frame on a
                 * long reply) and churns the font glyph cache.
                 * Cache by content hash; rewrap only on change. */
                static unsigned long wrap_hash = 0;
                static int wrap_nl = 0;
                unsigned long h = 5381;
                for (const unsigned char *q =
                         (const unsigned char *)msgs[nmsgs - 1].text;
                     *q; q++)
                    h = h * 33 + *q;
                static unsigned long wrap_frame = 0;
                int nl;
                /* Throttle rewrap to ~5 Hz while streaming (and
                 * always once the turn is done): deltas arrive
                 * many times a second and each rewrap touches the
                 * font glyph cache. No file I/O per delta either. */
                if (wrap_nl > 0 &&
                    (h == wrap_hash ||
                     (waiting_reply &&
                      frame_no - wrap_frame < 12))) {
                    nl = wrap_nl;
                } else {
                    nl = wrap_text(font, 0.98f,
                                   msgs[nmsgs - 1].text, 540);
                    wrap_hash = h;
                    wrap_nl = nl;
                    wrap_frame = frame_no;
                }
                const int line_h = 33, top = 186, bottom = 496;
                int total = nl * line_h;
                int y = top;
                if (total > bottom - top) y = bottom - total;
                y += scroll_px;
                if (y > top) y = top;
                if (total > bottom - top && y < bottom - total)
                    y = bottom - total;
                for (int j = 0; j < nl; j++) {
                    int ly = y + j * line_h;
                    if (ly >= top && ly <= bottom)
                        vita2d_pgf_draw_text(
                            font, 372, ly,
                            col_text(), 0.98f,
                            wrap_lines[j]);
                }
            }
            if (waiting_reply && !play_busy)
                /* thinking clip carries the mood */
            if (waiting_reply) {
                int dots = (int)(frame_no / 18) % 4;
                char line[32] = "思考中";
                for (int i = 0; i < dots; i++)
                    strcat(line, "・");
                vita2d_pgf_draw_text(font, 372, 470,
                                     col_faint(),
                                     0.85f, line);
            }
        } else {
            draw_avatar(font, 600, 440, eff_mode);
            if (st == MUSE_LINK_IDLE && ui_mood == UI_BUSY &&
                presence_text[0])
                vita2d_pgf_draw_text(font, 64, 250,
                                     col_muted(), 0.9f,
                                     presence_text);
            else if (st == MUSE_LINK_IDLE)
                vita2d_pgf_draw_text(font, 64, 250,
                                     col_muted(), 1.0f,
                                     "嗨，我是 Muse");
            else if (st == MUSE_LINK_UNPAIRED)
                vita2d_pgf_draw_text(font, 64, 250,
                                     col_muted(), 0.9f,
                                     "not paired: put pairing.json in "
                                     "ux0:/data/muse/");
        }

        draw_approvals_banner(font);
        draw_gear(font);
        if (settings_open) draw_settings_menu(font);

        /* bottom hint / status */
        {
            const char *hint = status_line[0] ? status_line
                : "○輸入 △摘要 SELECT待辦(長按設定) ×天氣 L股價 □清除 按住R說話";
            int w = vita2d_pgf_text_width(font, 0.78f, hint);
            vita2d_pgf_draw_text(font, (960 - w) / 2, 532,
                                 col_faint(), 0.78f,
                                 hint);
        }
        vita2d_end_drawing();
        /* Common-dialog update must run after the GXM scene ends and
         * before presenting the back buffer. Calling it between
         * vita2d_start_drawing/end_drawing (00.35) left the IME
         * frozen with no error. The official IME sample likewise
         * calls sceCommonDialogUpdate outside its GXM scene, and
         * working vita2d IME apps use end_drawing -> common-dialog
         * update -> swap_buffers. Call it every frame, as the
         * sample does, not only while our ime_open flag is set. */
        {
            int urc = vita2d_common_dialog_update();
            if (ime_open &&
                (ime_frame == 0 || (ime_frame % 60) == 0 || urc < 0)) {
                char msg[128];
                snprintf(msg, sizeof(msg),
                         "common_dialog_update frame=%lu rc=0x%08X status=%d",
                         ime_frame, (unsigned int)urc, ime_last_status);
                ime_log(msg);
            }
            if (ime_open) ime_frame++;
            if (urc < 0 && ime_open)
                snprintf(status_line, sizeof(status_line),
                         "dialog update failed (0x%08X)",
                         (unsigned int)urc);
        }
        vita2d_swap_buffers();
        if ((frame_no % 60) == 0) {
            char phase[128];
            int pn = snprintf(phase, sizeof(phase),
                "frame=%lu state=%d waiting=%d msgs=%d\n",
                frame_no, (int)st, waiting_reply, nmsgs);
            if (pn > 0)
                muse_file_write_atomic(
                    "ux0:/data/muse/frame_phase.txt", phase,
                    (size_t)(pn < (int)sizeof(phase)
                                 ? pn : (int)sizeof(phase) - 1));
        }
    }
    /* Clean exit. The old path freed the font and tore down GXM
     * (vita2d_fini) while the last swapped frame could still be
     * rendering and the link worker was still running: GPU driver
     * crash + core dump, machine left flashing green. Order:
     * stop+join worker, close any dialog, wait for the GPU to
     * finish, then free/fini. Net/sysmodules are deliberately not
     * unloaded; sceKernelExitProcess reclaims them. */
    link_stop = 1;
    if (thid >= 0) {
        SceUInt timeout_us = 3000000; /* worker step can block in I/O */
        sceKernelWaitThreadEnd(thid, NULL, &timeout_us);
    }
    if (ime_open) {
        sceImeDialogAbort();
        for (int i = 0; i < 100 &&
             sceImeDialogGetStatus() != SCE_COMMON_DIALOG_STATUS_FINISHED;
             i++)
            muse_sleep_ms(10);
        sceImeDialogTerm();
        ime_open = 0;
    }
    for (int i = 0; (play_busy || beep_busy) && i < 300; i++)
        muse_sleep_ms(10);
    vita2d_wait_rendering_done();
    for (int i = 0; i < 9; i++)
        if (clip_tex[i]) vita2d_free_texture(clip_tex[i]);
    if (plush_tex) vita2d_free_texture(plush_tex);
    if (rabbit_tex) vita2d_free_texture(rabbit_tex);
    if (rabbit_paw_tex) vita2d_free_texture(rabbit_paw_tex);
    if (rabbit_paw_r_tex) vita2d_free_texture(rabbit_paw_r_tex);
    if (custom_tex) vita2d_free_texture(custom_tex);
    vita2d_free_pgf(font);
    vita2d_fini();
    sceKernelExitProcess(0);
    return 0;
}
