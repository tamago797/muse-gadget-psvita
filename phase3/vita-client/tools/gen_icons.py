#!/usr/bin/env python3
"""Generate LiveArea PNG assets (icon0/bg/startup) with stdlib only.

Icons are build artifacts, not committed binaries: CMake runs this script
into the build directory. Drawing: dark background, purple top bar, and a
four-point star (the Muse sparkle) in light purple.
"""
import math
import os
import struct
import sys
import zlib

BG = (16, 16, 24)
BAR = (139, 92, 246)
STAR = (196, 181, 253)


def star_polygon(cx, cy, r):
    pts = []
    for i in range(8):
        ang = math.pi / 2 + i * math.pi / 4
        rad = r if i % 2 == 0 else r * 0.28
        pts.append((cx + rad * math.cos(ang), cy - rad * math.sin(ang)))
    return pts


def inside(px, py, poly):
    inside_flag = False
    n = len(poly)
    for i in range(n):
        x1, y1 = poly[i]
        x2, y2 = poly[(i + 1) % n]
        if (y1 > py) != (y2 > py):
            x_at = x1 + (py - y1) * (x2 - x1) / (y2 - y1)
            if px < x_at:
                inside_flag = not inside_flag
    return inside_flag


def write_png(path, w, h, star_r):
    # LiveArea PNGs under sce_sys/ MUST be 8-bit indexed (color type 3).
    # 24-bit truecolour (color type 2) makes VitaShell abort the install
    # at ~99% with error 0x8010113D. Palette: 0=BG, 1=BAR, 2=STAR.
    poly = star_polygon(w / 2, h / 2, star_r)
    bar_h = max(4, h // 60)
    rows = []
    for y in range(h):
        row = bytearray()
        for x in range(w):
            if y < bar_h:
                row.append(1)
            elif inside(x + 0.5, y + 0.5, poly):
                row.append(2)
            else:
                row.append(0)
        rows.append(b"\x00" + bytes(row))
    raw = b"".join(rows)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 3, 0, 0, 0))
    png += chunk(b"PLTE", bytes(BG) + bytes(BAR) + bytes(STAR))
    png += chunk(b"IDAT", zlib.compress(raw, 9))
    png += chunk(b"IEND", b"")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(png)
    print("wrote", path)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    write_png(os.path.join(out, "sce_sys/icon0.png"), 128, 128, 44)
    write_png(os.path.join(out, "sce_sys/livearea/contents/bg.png"), 840, 500, 120)
    write_png(os.path.join(out, "sce_sys/livearea/contents/startup.png"), 280, 158, 52)


if __name__ == "__main__":
    main()
