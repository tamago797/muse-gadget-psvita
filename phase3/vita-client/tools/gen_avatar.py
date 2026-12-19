#!/usr/bin/env python3
"""Generate Muse avatar mood clips for the Vita client.

The avatar character is Meta's and is NOT covered by the Muse Gadget
SDK's Apache licence: the rendered clips must never be committed to
this repo or attached to a Release. Generate them from your own copy
of the SDK (https://github.com/facebookincubator/muse-gadget-sdk)
and use them on your own device only, the same way
wobsoriano/muse-gadget-psp does it.

Usage:
    python3 tools/gen_avatar.py <path-to-muse-gadget-sdk> <out-dir>

Compiles the SDK's default procedural renderer
(esp32/avatar/muse_pixel.c, 64x64 grid) with a small host dumper,
renders one clip per mood at 25 fps, keys the backdrop to alpha and
writes PNG sprite sheets (10 frames per row) into <out-dir>:
boot.png idle.png listening.png thinking.png speaking.png
happy.png error.png off.png

Frame counts must match CLIPS in src/main.c.
"""
import math
import os
import subprocess
import sys
import tempfile

from PIL import Image

# name, muse_mode_t, seconds, start mode_t, talky, pet
CLIPS = [
    ("boot", 0, 3.0, 0.0, 0, 0),
    ("idle", 1, 6.0, 5.0, 0, 0),
    ("listening", 2, 4.0, 0.0, 1, 0),
    ("thinking", 3, 4.0, 0.0, 0, 0),
    ("speaking", 4, 4.0, 0.0, 1, 0),
    ("happy", 1, 3.0, 9.0, 0, 1),
    ("error", 5, 3.0, 0.0, 0, 0),
    ("off", 6, 2.0, 0.0, 0, 0),
]
FPS = 25
COLS = 10
BG = (0xE8, 0xF2, 0xFC)

DUMPER = r"""
#include <math.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include "muse_pixel.h"
static uint16_t buf[64 * 64];
static float speech_level(float t) {
    float syl = fabsf(sinf(t * 6.3f)) * (0.55f + 0.45f * sinf(t * 1.7f + 1.0f));
    float gap = sinf(t * 0.9f) > -0.6f ? 1.0f : 0.15f;
    float v = syl * gap;
    return v < 0 ? 0 : (v > 1 ? 1 : v);
}
int main(int argc, char **argv) {
    /* argv: mode frames start_mode_t talky pet base_t */
    int mode = atoi(argv[1]), frames = atoi(argv[2]);
    float start = atof(argv[3]);
    int talky = atoi(argv[4]), pet = atoi(argv[5]);
    float base = atof(argv[6]);
    muse_pixel_set_size(64);
    muse_pixel_set_background(0xE8F2FC);
    for (int i = -38; i < frames; i++) { /* 1.5 s warm-up */
        float rt = i * 0.04f;
        muse_pose_t p = {.mode = mode, .t = base + rt,
                         .mode_t = start + rt,
                         .level = talky ? speech_level(rt) : 0,
                         .happy = 0, .working = 0};
        if (p.mode_t < 0) p.mode_t = 0;
        if (pet) {
            float left = 1.6f - (rt - 0.5f);
            p.happy = (rt < 0.5f || left <= 0) ? 0
                      : (left > 0.4f ? 1.0f : left / 0.4f);
        }
        muse_pixel_render(&p);
        if (i >= 0) {
            muse_pixel_scale(buf, 64, 0, 63, 0, 63);
            for (int j = 0; j < 4096; j++) {
                uint16_t c = buf[j];
                uint8_t rgb[3] = {(uint8_t)(((c >> 11) & 31) * 255 / 31),
                                  (uint8_t)(((c >> 5) & 63) * 255 / 63),
                                  (uint8_t)((c & 31) * 255 / 31)};
                fwrite(rgb, 1, 3, stdout);
            }
        }
    }
    return 0;
}
"""


def key_alpha(frame):
    """Backdrop colour -> transparent, soft edge by distance."""
    px = frame.load()
    for y in range(64):
        for x in range(64):
            r, g, b, _ = px[x, y]
            d = math.sqrt((r - BG[0]) ** 2 + (g - BG[1]) ** 2 +
                          (b - BG[2]) ** 2)
            if d < 14:
                px[x, y] = (r, g, b, 0)
            elif d < 42:
                px[x, y] = (r, g, b, int(255 * (d - 14) / 28))


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sdk, out = sys.argv[1], sys.argv[2]
    renderer = os.path.join(sdk, "esp32", "avatar", "muse_pixel.c")
    include = os.path.join(sdk, "esp32", "components", "muse")
    if not os.path.exists(renderer):
        sys.exit(f"default avatar renderer not found: {renderer}")
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "dump.c")
        exe = os.path.join(td, "dump")
        with open(src, "w") as f:
            f.write(DUMPER)
        subprocess.run(["cc", "-O2", "-I" + include, src, renderer,
                        "-lm", "-o", exe], check=True)
        for idx, (name, mode, secs, start, talky, pet) in enumerate(CLIPS):
            frames = int(secs * FPS + 0.5)
            raw = subprocess.run(
                [exe, str(mode), str(frames), str(start), str(talky),
                 str(pet), str(10 + idx * 100)],
                check=True, capture_output=True).stdout
            assert len(raw) == frames * 64 * 64 * 3, (name, len(raw))
            rows = (frames + COLS - 1) // COLS
            sheet = Image.new("RGBA", (COLS * 64, rows * 64), (0, 0, 0, 0))
            for i in range(frames):
                fr = Image.frombytes(
                    "RGB", (64, 64),
                    raw[i * 12288:(i + 1) * 12288]).convert("RGBA")
                key_alpha(fr)
                sheet.paste(fr, ((i % COLS) * 64, (i // COLS) * 64))
            path = os.path.join(out, name + ".png")
            sheet.save(path, optimize=True)
            print(f"{name}: {frames} frames -> {path} "
                  f"({os.path.getsize(path)} bytes)")


if __name__ == "__main__":
    main()
