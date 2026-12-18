#!/usr/bin/env python3
"""Generate Muse avatar texture + LiveArea icons from assets/hatch.jpg.

Requires Pillow (pip install Pillow). Outputs into <out_dir>:
  avatar.png                                  RGBA character, white
                                              background flood-filled
                                              transparent, cropped, <=512px
  sce_sys/icon0.png                           128x128
  sce_sys/livearea/contents/bg.png            840x500
  sce_sys/livearea/contents/startup.png       280x158

LiveArea PNGs under sce_sys/ MUST be 8-bit indexed (color type 3);
24-bit truecolour makes VitaShell abort install at ~99% with
0x8010113D. They are quantized to a 256-colour palette here.
avatar.png is a normal RGBA texture loaded with
vita2d_load_PNG_file("app0:/avatar.png") and is not under sce_sys/.
"""
import os
import sys
from collections import deque

from PIL import Image, ImageDraw, ImageFilter

# Soft near-white -> pale blue, matching the in-app gradient.
TOP = (253, 254, 255)
BOTTOM = (214, 232, 250)


def cut_out_character(src):
    """Flood-fill the near-white background from the borders and make
    it transparent; keep only the largest opaque component so stray
    white remnants in the corners disappear."""
    im = Image.open(src).convert("RGB")
    w, h = im.size
    px = im.load()

    def near_white(x, y):
        r, g, b = px[x, y]
        return r > 242 and g > 242 and b > 240

    bg = bytearray(w * h)
    q = deque()
    for x in range(w):
        for y in (0, h - 1):
            if near_white(x, y) and not bg[y * w + x]:
                bg[y * w + x] = 1
                q.append((x, y))
    for y in range(h):
        for x in (0, w - 1):
            if near_white(x, y) and not bg[y * w + x]:
                bg[y * w + x] = 1
                q.append((x, y))
    while q:
        x, y = q.popleft()
        for nx, ny in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
            if 0 <= nx < w and 0 <= ny < h and not bg[ny * w + nx] \
                    and near_white(nx, ny):
                bg[ny * w + nx] = 1
                q.append((nx, ny))

    # Largest connected opaque component (the character).
    seen = bytearray(w * h)
    best = []
    for start in range(w * h):
        if bg[start] or seen[start]:
            continue
        comp = []
        q = deque([start])
        seen[start] = 1
        while q:
            i = q.popleft()
            comp.append(i)
            x, y = i % w, i // w
            for nx, ny in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
                if 0 <= nx < w and 0 <= ny < h:
                    j = ny * w + nx
                    if not bg[j] and not seen[j]:
                        seen[j] = 1
                        q.append(j)
        if len(comp) > len(best):
            best = comp
    keep = bytearray(w * h)
    for i in best:
        keep[i] = 1

    alpha = Image.new("L", (w, h), 0)
    ap = alpha.load()
    for y in range(h):
        row = y * w
        for x in range(w):
            if keep[row + x]:
                ap[x, y] = 255
    alpha = alpha.filter(ImageFilter.GaussianBlur(2))
    out = im.convert("RGBA")
    out.putalpha(alpha)
    bbox = alpha.point(lambda a: 255 if a > 128 else 0).getbbox()
    if bbox:
        pad = 12
        bbox = (max(0, bbox[0] - pad), max(0, bbox[1] - pad),
                min(w, bbox[2] + pad), min(h, bbox[3] + pad))
        out = out.crop(bbox)
    return out


def gradient(w, h):
    img = Image.new("RGB", (w, h))
    d = ImageDraw.Draw(img)
    for y in range(h):
        t = y / max(1, h - 1)
        d.line([(0, y), (w, y)], fill=tuple(
            int(TOP[i] + (BOTTOM[i] - TOP[i]) * t) for i in range(3)))
    return img


def save_indexed(img, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    img.convert("RGB").quantize(colors=256).save(path, optimize=True)
    print("wrote", path)


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "assets/hatch.jpg"
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "."
    char = cut_out_character(src)

    avatar = char.copy()
    avatar.thumbnail((512, 512), Image.LANCZOS)
    os.makedirs(out_dir, exist_ok=True)
    avatar.save(os.path.join(out_dir, "avatar.png"), optimize=True)
    print("wrote", os.path.join(out_dir, "avatar.png"), avatar.size)

    # icon0: head-and-shoulders crop on the soft gradient.
    icon = gradient(128, 128)
    head = char.crop((int(char.width * 0.08), 0,
                      int(char.width * 0.92), int(char.height * 0.48)))
    head = head.resize((124, int(124 * head.height / head.width)),
                       Image.LANCZOS)
    icon.paste(head, ((128 - head.width) // 2, 128 - head.height), head)
    save_indexed(icon, os.path.join(out_dir, "sce_sys/icon0.png"))

    # LiveArea background: character right of centre, lots of air.
    bg = gradient(840, 500)
    c = char.copy()
    c.thumbnail((430, 430), Image.LANCZOS)
    bg.paste(c, (840 - c.width - 70, 500 - c.height - 20), c)
    save_indexed(bg, os.path.join(
        out_dir, "sce_sys/livearea/contents/bg.png"))

    # Startup image: centred character.
    st = gradient(280, 158)
    c = char.copy()
    c.thumbnail((150, 150), Image.LANCZOS)
    st.paste(c, ((280 - c.width) // 2, 158 - c.height), c)
    save_indexed(st, os.path.join(
        out_dir, "sce_sys/livearea/contents/startup.png"))


if __name__ == "__main__":
    main()
