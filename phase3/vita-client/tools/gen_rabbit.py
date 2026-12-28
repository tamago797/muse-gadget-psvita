#!/usr/bin/env python3
"""Generate the plush-rabbit secretary texture (personal build only).

Input: a locally supplied image (assets/rabbit.webp/png/jpg) of a
cream plush rabbit wearing a headset at a laptop on a black
background. The near-black background is flood-filled transparent
from the borders, the character is cropped and downscaled to
<=512px, and written as rabbit.png (RGBA) for packaging as
app0:/rabbit.png.

The source image is derived from the official Muse style, so -
like the official avatar clips and plush portrait - it is for
personal use only: gitignored, never committed, and excluded from
the clean release build (MUSE_CLEAN_RELEASE).
Requires Pillow.
"""
import os
import sys
from collections import deque

from PIL import Image, ImageDraw, ImageFilter


def cut_out(src):
    im = Image.open(src).convert("RGB")
    w, h = im.size
    px = im.load()

    def near_black(x, y):
        r, g, b = px[x, y]
        return r < 28 and g < 28 and b < 32

    bg = bytearray(w * h)
    q = deque()
    for x in range(w):
        for y in (0, h - 1):
            if near_black(x, y) and not bg[y * w + x]:
                bg[y * w + x] = 1
                q.append((x, y))
    for y in range(h):
        for x in (0, w - 1):
            if near_black(x, y) and not bg[y * w + x]:
                bg[y * w + x] = 1
                q.append((x, y))
    while q:
        x, y = q.popleft()
        for nx, ny in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
            if 0 <= nx < w and 0 <= ny < h and not bg[ny * w + nx] \
                    and near_black(nx, ny):
                bg[ny * w + nx] = 1
                q.append((nx, ny))

    alpha = Image.new("L", (w, h), 0)
    ap = alpha.load()
    for y in range(h):
        row = y * w
        for x in range(w):
            if not bg[row + x]:
                ap[x, y] = 255
    alpha = alpha.filter(ImageFilter.GaussianBlur(2))
    out = im.convert("RGBA")
    out.putalpha(alpha)
    bbox = alpha.point(lambda a: 255 if a > 128 else 0).getbbox()
    if bbox:
        pad = 10
        bbox = (max(0, bbox[0] - pad), max(0, bbox[1] - pad),
                min(w, bbox[2] + pad), min(h, bbox[3] + pad))
        out = out.crop(bbox)
    return out


# Visible front paw in the cropped character, as fractions of
# (width, height): x0, y0, x1, y1. The app overlays paw sprites
# at this spot (left) and mirrored beside the laptop (right),
# alternating them up/down + forward/back for a typing motion.
PAW_BOX = (0.17, 0.68, 0.45, 0.85)


def paw_sprite(char):
    """Feathered elliptical crop of the front paw."""
    w, h = char.size
    box = (int(PAW_BOX[0] * w), int(PAW_BOX[1] * h),
           int(PAW_BOX[2] * w), int(PAW_BOX[3] * h))
    paw = char.crop(box)
    mask = Image.new("L", paw.size, 0)
    d = ImageDraw.Draw(mask)
    d.ellipse([2, 2, paw.width - 3, paw.height - 3], fill=255)
    mask = mask.filter(ImageFilter.GaussianBlur(6))
    # multiply existing alpha by the feather mask
    alpha = paw.split()[3]
    paw.putalpha(Image.composite(alpha, Image.new("L", paw.size, 0),
                                 mask))
    return paw


def erase_paw(char):
    """Fill the paw ellipse in the base image with a blurred
    cream patch so the moving paw sprite does not double."""
    w, h = char.size
    box = (int(0.19 * w), int(0.70 * h),
           int(0.43 * w), int(0.845 * h))
    patch = char.crop(box).filter(ImageFilter.GaussianBlur(18))
    # tint toward cream fur / desk white gradient
    grad = Image.new("RGB", patch.size)
    gd = ImageDraw.Draw(grad)
    for y in range(patch.height):
        t = y / max(1, patch.height - 1)
        gd.line([(0, y), (patch.width, y)],
                fill=(int(238 - 10 * t), int(224 - 6 * t),
                      int(205 + 35 * t)))
    patch = Image.blend(patch.convert("RGB"), grad, 0.55)
    mask = Image.new("L", patch.size, 0)
    d = ImageDraw.Draw(mask)
    d.ellipse([0, 0, patch.width - 1, patch.height - 1], fill=255)
    mask = mask.filter(ImageFilter.GaussianBlur(8))
    base = char.copy()
    base.paste(patch, (box[0], box[1]), mask)
    return base


# Dutch-rabbit fur colour variants (00.59): black-white,
# grey-white, orange-white (default, closest to the cream
# source), brown-white. Recoloured programmatically: fur pixels
# (warm, R-B high; laptop/desk/headset are neutral and untouched)
# take the target hue scaled by their luminance so shading is
# preserved, while the white blaze down the face centre and the
# white belly are kept white.
FUR_VARIANTS = {
    "bw": (38, 38, 46),
    "gw": (105, 112, 124),
    "ow": (196, 116, 56),
    "brw": (96, 60, 40),
}


def _ellipse_mask(size, cx, cy, rx, ry, blur=18):
    mask = Image.new("L", size, 0)
    d = ImageDraw.Draw(mask)
    w, h = size
    d.ellipse([(cx - rx) * w, (cy - ry) * h,
               (cx + rx) * w, (cy + ry) * h], fill=255)
    return mask.filter(ImageFilter.GaussianBlur(blur))


def recolor(img, base):
    w, h = img.size
    # white-keep regions, in cropped-character fractions; paw
    # sprites are small crops, so callers pass full-size images
    # only and crop paws from the recoloured result.
    keep = Image.new("L", (w, h), 0)
    for cx, cy, rx, ry in ((0.50, 0.48, 0.085, 0.15),   # face blaze
                           (0.44, 0.73, 0.14, 0.13),    # belly
                           (0.50, 0.30, 0.30, 0.06)):   # muzzle band
        m = _ellipse_mask((w, h), cx, cy, rx, ry)
        keep = Image.composite(Image.new("L", (w, h), 255), keep, m)
    # exclusion zones: laptop (right-lower), desk (bottom),
    # headset cups - neutral props must not take the fur colour
    excl = Image.new("L", (w, h), 0)
    ed = ImageDraw.Draw(excl)
    ed.rectangle([0.40 * w, 0.63 * h, w, 0.90 * h], fill=255)
    ed.rectangle([0, 0.855 * h, w, h], fill=255)
    ed.ellipse([-0.05 * w, 0.24 * h, 0.20 * w, 0.56 * h], fill=255)
    ed.ellipse([0.66 * w, 0.24 * h, 0.82 * w, 0.56 * h], fill=255)
    excl = excl.filter(ImageFilter.GaussianBlur(10))
    src = img.convert("RGBA")
    px = src.load()
    kp = keep.load()
    ep = excl.load()
    out = Image.new("RGBA", (w, h))
    op = out.load()
    for y in range(h):
        for x in range(w):
            r, g, b, a = px[x, y]
            if a == 0:
                op[x, y] = (r, g, b, a)
                continue
            fur = max(0.0, min(1.0, (r - b - 4) / 26.0))
            if r < 90:
                fur = 0.0
            keep_w = kp[x, y] / 255.0
            amt = fur * (1.0 - keep_w * 0.92) * \
                (1.0 - ep[x, y] / 255.0)
            if amt <= 0.01:
                # whiten kept blaze/belly fur slightly
                if fur > 0.1 and keep_w > 0.3:
                    t = keep_w * 0.55
                    r = int(r + (252 - r) * t)
                    g = int(g + (250 - g) * t)
                    b = int(b + (246 - b) * t)
                op[x, y] = (r, g, b, a)
                continue
            lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0
            scale = 0.22 + 0.95 * lum
            tr = min(255, int(base[0] * scale))
            tg = min(255, int(base[1] * scale))
            tb = min(255, int(base[2] * scale))
            op[x, y] = (int(r + (tr - r) * amt),
                        int(g + (tg - g) * amt),
                        int(b + (tb - b) * amt), a)
    return out


def main():
    src = sys.argv[1]
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "."
    char = cut_out(src)
    char.thumbnail((384, 384), Image.LANCZOS)  # 00.60: smaller texture, display height <=440
    os.makedirs(out_dir, exist_ok=True)
    base = erase_paw(char)
    # Paw sprites are cropped from the recoloured full image so
    # they match each fur variant. rabbit.png/paw names are kept
    # as the orange-white default for compatibility.
    for key, base_col in FUR_VARIANTS.items():
        tinted = recolor(char, base_col)
        tinted_base = erase_paw(tinted)
        paw = paw_sprite(tinted)
        files = [(f"rabbit_{key}.png", tinted_base),
                 (f"rabbit_paw_{key}.png", paw),
                 (f"rabbit_paw_r_{key}.png",
                  paw.transpose(Image.FLIP_LEFT_RIGHT))]
        if key == "ow":
            files += [("rabbit.png", tinted_base),
                      ("rabbit_paw.png", paw),
                      ("rabbit_paw_r.png",
                       paw.transpose(Image.FLIP_LEFT_RIGHT))]
        for name, img in files:
            path = os.path.join(out_dir, name)
            img.save(path, optimize=True)
            print("wrote", path, img.size)


if __name__ == "__main__":
    main()
