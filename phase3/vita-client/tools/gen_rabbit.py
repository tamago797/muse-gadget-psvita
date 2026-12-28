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
PAW_BOX = (0.16, 0.66, 0.48, 0.88)


def paw_alpha(char):
    """Alpha mask of the front paw: warm-fur pixels inside an
    ellipse over the paw. Desk/laptop (neutral) are excluded,
    so the sprite has no boxy background ghost (00.61; the
    00.59/00.60 ellipse crop carried desk+laptop rectangles and
    the mirrored paw landed on the laptop lid). Detected on the
    original cream image - black/grey variants are not warm."""
    w, h = char.size
    box = (int(PAW_BOX[0] * w), int(PAW_BOX[1] * h),
           int(PAW_BOX[2] * w), int(PAW_BOX[3] * h))
    crop = char.crop(box)
    pw, ph = crop.size
    ell = Image.new("L", crop.size, 0)
    d = ImageDraw.Draw(ell)
    d.ellipse([pw * 0.10, ph * 0.12, pw * 0.92, ph * 0.95],
              fill=255)
    ell = ell.filter(ImageFilter.GaussianBlur(4))
    px = crop.load()
    ep = ell.load()
    alpha = Image.new("L", crop.size, 0)
    ap = alpha.load()
    for y in range(ph):
        for x in range(pw):
            r, g, b, a = px[x, y]
            fur = max(0.0, min(1.0, (r - b - 2) / 22.0))
            ap[x, y] = int(a * fur * ep[x, y] / 255)
    return alpha, box


def paw_sprite(tinted, alpha, box):
    paw = tinted.crop(box).copy()
    paw.putalpha(alpha)
    return paw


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
    # Dutch mask (00.62): colour covers the ears, crown, around
    # the eyes and the cheeks; only a narrow white blaze down
    # the nose bridge, the muzzle around the mouth and the belly
    # stay white. (00.61 kept a wide band across the face, so
    # the eye/cheek area stayed cream.)
    keep = Image.new("L", (w, h), 0)
    for cx, cy, rx, ry, blur in (
            (0.465, 0.44, 0.034, 0.125, 7),   # narrow nose blaze
            (0.465, 0.545, 0.058, 0.036, 8),  # muzzle / mouth
            (0.44, 0.73, 0.14, 0.13, 18)):    # belly
        m = _ellipse_mask((w, h), cx, cy, rx, ry, blur=blur)
        keep = Image.composite(Image.new("L", (w, h), 255), keep, m)
    # force-colour face mask: cheek/eye fur is pale cream (low
    # R-B) so the warm-fur detector alone leaves it white; inside
    # this ellipse (below the headset band) fur is coloured
    # regardless, minus the keep/exclusion zones above.
    force = _ellipse_mask((w, h), 0.465, 0.47, 0.205, 0.135,
                          blur=14)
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
    fp = force.load()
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
            else:
                fur = max(fur, 0.95 * fp[x, y] / 255.0)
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
    # Paw sprites are cropped from the recoloured full image so
    # they match each fur variant. rabbit.png/paw names are kept
    # as the orange-white default for compatibility.
    for key, base_col in FUR_VARIANTS.items():
        tinted = recolor(char, base_col)
        # 00.61: keep the original paw in the base (no erase
        # patch); the fur-masked sprite overlays it aligned and
        # moves only a few px, so no ghost/double paw shows.
        tinted_base = tinted
        alpha, box = paw_alpha(char)
        paw = paw_sprite(tinted, alpha, box)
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
