"""Share image of tinab.tech (1200x630), drawn with the logo, fonts and colours of the site.

Usage: python3 bin/make-og.py src/cercle/static/brand/og.png
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

STATIC = Path(__file__).resolve().parent.parent / "src" / "cercle" / "static"
S = 2  # supersampling
W, H = 1200 * S, 630 * S
BG, INK, INK2, LINE = (20, 23, 27), (236, 232, 224), (179, 186, 194), (43, 49, 58)


def inter(size, weight):
    f = ImageFont.truetype(str(STATIC / "fonts" / "inter-var.woff2"), int(size * S))
    axes = [a["default"] for a in f.get_variation_axes()]
    for i, a in enumerate(f.get_variation_axes()):
        if a["maximum"] > 200:
            axes[i] = weight
    f.set_variation_by_axes(axes)
    return f


def centred(d, y, text, f, fill):
    d.text(((W - f.getlength(text)) / 2, y * S), text, font=f, fill=fill)


def main(out):
    img = Image.new("RGBA", (W, H), BG + (255,))
    logo = Image.open(STATIC / "brand" / "tinab-hires.png").convert("RGBA")
    width = 620 * S
    logo = logo.resize((width, round(logo.height * width / logo.width)), Image.LANCZOS)
    img.alpha_composite(logo, ((W - width) // 2, 92 * S))
    d = ImageDraw.Draw(img)
    serif = ImageFont.truetype(str(STATIC / "fonts" / "instrument-serif-400.woff2"), 104 * S)
    centred(d, 292, "Reach quorum", serif, INK)
    centred(d, 430, "A consensus without a third-party authority.", inter(30, 400), INK2)
    d.line((72 * S, 520 * S, 1128 * S, 520 * S), fill=LINE, width=2 * S)
    centred(d, 546, "tinab.tech", inter(26, 600), INK)
    img.convert("RGB").resize((1200, 630), Image.LANCZOS).save(out, "PNG", optimize=True)


if __name__ == "__main__":
    main(sys.argv[1])
