#!/usr/bin/env python3
"""Generate the plush-rabbit secretary texture (personal build only).

Input: a locally supplied image (assets/rabbit.webp/png/jpg) of a
grey-white Dutch plush rabbit wearing a headset at a laptop on a
white background (00.66 avatar option 2: white ventral/forepaws,
small grey waist patch; 00.64 grey-white, 00.59-00.63 cream).
which washed out on the dark theme). The near-white background is
flood-filled transparent from the borders (the white blaze/belly
are enclosed by grey fur, so they survive), the character is
cropped and downscaled to <=384px.

Four Dutch fur variants are recoloured from the grey source:
black-white, grey-white (original), orange-white, brown-white.
Grey fur (mid luminance, low saturation) takes the target colour
scaled by luminance; the white nose blaze, muzzle and belly stay
white; pink inner ears/blush, headset and laptop are untouched.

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
    raw = Image.open(src)
    # Avatar-system images carry a real alpha cutout over a green
    # RGB backdrop; use that alpha (and despill the green fringe)
    # instead of flood-filling. Plain photos fall through to the
    # near-white flood fill below.
    if raw.mode in ("RGBA", "LA") and \
            raw.getchannel("A").getextrema()[0] < 250:
        im = raw.convert("RGBA")
        w, h = im.size
        px = im.load()
        for y in range(h):
            for x in range(w):
                r, g, b, a = px[x, y]
                if a < 250 and g > r + 18 and g > b + 18:
                    lum = int(_lum(r, g, b))
                    px[x, y] = (lum, lum, lum, a)
        alpha = im.getchannel("A")
        bbox = alpha.point(lambda a: 255 if a > 128 else 0).getbbox()
        if bbox:
            pad = 10
            bbox = (max(0, bbox[0] - pad), max(0, bbox[1] - pad),
                    min(w, bbox[2] + pad), min(h, bbox[3] + pad))
            im = im.crop(bbox)
        return im
    im = raw.convert("RGB")
    w, h = im.size
    px = im.load()

    def near_white(x, y):
        r, g, b = px[x, y]
        return r > 238 and g > 238 and b > 238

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


# Front (left) paw in the cropped character, fractions of
# (width, height). The app overlays paw sprites at this spot
# (left) and mirrored beside the laptop (right), alternating
# up/down + forward/back for a typing motion. Keep in sync with
# the draw offsets in src/main.c.
PAW_BOX = (0.10, 0.66, 0.42, 0.88)


def _lum(r, g, b):
    return 0.299 * r + 0.587 * g + 0.114 * b


def _fur_amount(r, g, b):
    """1.0 for grey fur, 0 for white belly/blaze, pink ear/blush,
    silver laptop/headset highlights and near-black eyes."""
    lum = _lum(r, g, b)
    if r - b > 34:          # pink inner ear / blush / nose
        return 0.0
    if lum < 42:            # eyes, keyboard
        return 0.0
    # fur is mid-grey; fade out towards white fur/belly (>185)
    return max(0.0, min(1.0, (198.0 - lum) / 46.0))


def paw_alpha(char):
    """Alpha mask of the front paw: grey/white fur pixels inside an
    ellipse over the paw. Desk/laptop excluded by a bottom fade,
    so the sprite has no boxy background ghost."""
    w, h = char.size
    box = (int(PAW_BOX[0] * w), int(PAW_BOX[1] * h),
           int(PAW_BOX[2] * w), int(PAW_BOX[3] * h))
    crop = char.crop(box)
    pw, ph = crop.size
    ell = Image.new("L", crop.size, 0)
    d = ImageDraw.Draw(ell)
    d.ellipse([pw * 0.08, ph * 0.10, pw * 0.94, ph * 0.96],
              fill=255)
    ell = ell.filter(ImageFilter.GaussianBlur(4))
    px = crop.load()
    ep = ell.load()
    alpha = Image.new("L", crop.size, 0)
    ap = alpha.load()
    for y in range(ph):
        for x in range(pw):
            r, g, b, a = px[x, y]
            amt = _fur_amount(r, g, b)
            # 00.66 forepaws are white fur: bright, low saturation.
            lum = _lum(r, g, b)
            if lum > 168 and max(r, g, b) - min(r, g, b) < 26 \
                    and r - b < 20:
                amt = max(amt, min(1.0, (lum - 168) / 30.0))
            # fade out towards the desk surface (global y > 0.82)
            gy = (box[1] + y) / char.size[1]
            amt *= max(0.0, min(1.0, (0.865 - gy) / 0.045))
            ap[x, y] = int(a * amt * ep[x, y] / 255)
    return alpha.filter(ImageFilter.GaussianBlur(1.5)), box


def paw_sprite(tinted, alpha, box):
    paw = tinted.crop(box).copy()
    paw.putalpha(alpha)
    return paw


# Dutch-rabbit fur variants: black-white, grey-white (source
# colour, default since 00.64), orange-white, brown-white.
FUR_VARIANTS = {
    "bw": (40, 40, 48),
    "gw": None,             # keep original grey
    "ow": (198, 118, 58),
    "brw": (100, 64, 42),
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
    # White-keep regions (cropped-character fractions): narrow
    # nose blaze, muzzle, belly. Colour covers ears, crown,
    # around the eyes and the cheeks (Dutch mask).
    keep = Image.new("L", (w, h), 0)
    for cx, cy, rx, ry, blur in (
            (0.485, 0.515, 0.028, 0.060, 6),  # nose blaze
            (0.485, 0.565, 0.050, 0.032, 7),  # muzzle / mouth
            (0.470, 0.72, 0.130, 0.110, 16)):  # belly / ventral
        m = _ellipse_mask((w, h), cx, cy, rx, ry, blur=blur)
        keep = Image.composite(Image.new("L", (w, h), 255), keep, m)
    # Exclusion zones: laptop (right-lower), desk (bottom),
    # headset cups - neutral props must not take the fur colour.
    excl = Image.new("L", (w, h), 0)
    ed = ImageDraw.Draw(excl)
    ed.rectangle([0.54 * w, 0.63 * h, w, 0.92 * h], fill=255)
    ed.rectangle([0.47 * w, 0.80 * h, w, 0.92 * h], fill=255)
    ed.rectangle([0.16 * w, 0.845 * h, w, h], fill=255)
    ed.ellipse([0.02 * w, 0.33 * h, 0.20 * w, 0.58 * h], fill=255)
    ed.ellipse([0.605 * w, 0.33 * h, 0.70 * w, 0.58 * h], fill=255)
    ed.rectangle([0.06 * w, 0.22 * h, 0.68 * w, 0.33 * h], fill=255)  # headset band
    excl = excl.filter(ImageFilter.GaussianBlur(8))
    src = img.convert("RGBA")
    if base is None:
        return src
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
            amt = _fur_amount(r, g, b) \
                * (1.0 - kp[x, y] / 255.0 * 0.95) \
                * (1.0 - ep[x, y] / 255.0)
            if amt <= 0.01:
                op[x, y] = (r, g, b, a)
                continue
            # scale target by luminance relative to mid-grey fur
            scale = 0.30 + _lum(r, g, b) / 150.0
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
    char.thumbnail((384, 384), Image.LANCZOS)
    os.makedirs(out_dir, exist_ok=True)
    for key, base_col in FUR_VARIANTS.items():
        tinted = recolor(char, base_col)
        alpha, box = paw_alpha(char)
        paw = paw_sprite(tinted, alpha, box)
        files = [(f"rabbit_{key}.png", tinted),
                 (f"rabbit_paw_{key}.png", paw),
                 (f"rabbit_paw_r_{key}.png",
                  paw.transpose(Image.FLIP_LEFT_RIGHT))]
        if key == "gw":
            files += [("rabbit.png", tinted),
                      ("rabbit_paw.png", paw),
                      ("rabbit_paw_r.png",
                       paw.transpose(Image.FLIP_LEFT_RIGHT))]
        for name, img in files:
            path = os.path.join(out_dir, name)
            img.save(path, optimize=True)
            print("wrote", path, img.size)


if __name__ == "__main__":
    main()
