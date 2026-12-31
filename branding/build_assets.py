"""Builds every KeyManager branding derivative from the master logo.

Source of truth : branding/keymanager-logo.svg
Master raster   : branding/keymanager-logo-1024.png  (rendered from the SVG)

Run from the repository root:
    python branding/build_assets.py

Outputs:
    branding/keymanager-logo-{512,256,128,64}.png
    branding/nsis/{header,sidebar}.bmp, branding/nsis/installer.ico
    public/{logo.png,logo-compact.png,favicon.png,favicon.ico}
"""

from __future__ import annotations

import shutil
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
BRANDING = ROOT / "branding"
NSIS = BRANDING / "nsis"
PUBLIC = ROOT / "public"
ICONS = ROOT / "src-tauri" / "icons"

MASTER = BRANDING / "keymanager-logo-1024.png"

INK = (10, 12, 15)
INK_2 = (18, 22, 27)
SILVER = (214, 221, 230)
MUTED = (138, 148, 161)
EMERALD = (61, 220, 151)

FONT_SEMIBOLD = r"C:\Windows\Fonts\seguisb.ttf"
FONT_REGULAR = r"C:\Windows\Fonts\segoeui.ttf"
FONT_BOLD = r"C:\Windows\Fonts\segoeuib.ttf"


def font(path: str, size: float) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, int(round(size)))


def vertical_gradient(size: tuple[int, int], top: tuple[int, int, int], bottom: tuple[int, int, int]) -> Image.Image:
    w, h = size
    img = Image.new("RGB", (1, h))
    px = img.load()
    for y in range(h):
        t = y / max(1, h - 1)
        px[0, y] = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3))
    return img.resize((w, h), Image.BILINEAR)


def radial_glow(base: Image.Image, center: tuple[int, int], radius: int, color: tuple[int, int, int], strength: float) -> None:
    glow = Image.new("RGB", base.size, color)
    mask = Image.new("L", base.size, 0)
    d = ImageDraw.Draw(mask)
    cx, cy = center
    steps = 28
    for i in range(steps, 0, -1):
        r = int(radius * i / steps)
        alpha = int(255 * strength * (1 - i / steps) ** 1.6)
        d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=alpha)
    base.paste(glow, (0, 0), mask)


def tracked_text(draw: ImageDraw.ImageDraw, xy: tuple[float, float], text: str, fnt: ImageFont.FreeTypeFont, fill: tuple[int, int, int], tracking: float) -> float:
    x, y = xy
    for ch in text:
        draw.text((x, y), ch, font=fnt, fill=fill)
        x += draw.textlength(ch, font=fnt) + tracking
    return x


def tracked_width(draw: ImageDraw.ImageDraw, text: str, fnt: ImageFont.FreeTypeFont, tracking: float) -> float:
    return sum(draw.textlength(ch, font=fnt) + tracking for ch in text) - tracking


def make_header(master: Image.Image) -> None:
    scale = 3
    w, h = 150 * scale, 57 * scale
    bg = vertical_gradient((w, h), (18, 22, 28), (8, 10, 13))
    radial_glow(bg, (int(w * 0.16), int(h * 0.5)), int(w * 0.5), EMERALD, 0.16)
    draw = ImageDraw.Draw(bg)

    # metallic hairline at the bottom
    for x in range(w):
        t = x / (w - 1)
        c = int(70 + 90 * (1 - abs(t - 0.5) * 2))
        draw.point((x, h - 1), fill=(c, c + 6, c + 14))

    logo_px = int(38 * scale)
    logo = master.resize((logo_px, logo_px), Image.LANCZOS)
    bg.paste(logo, (int(8 * scale), int((h - logo_px) / 2)), logo)

    tx = int(53 * scale)
    draw.text((tx, int(11 * scale)), "KeyManager", font=font(FONT_SEMIBOLD, 14.2 * scale), fill=(244, 246, 249))
    tracked_text(draw, (tx + 1, int(35 * scale)), "DIGITAL VAULT", font(FONT_SEMIBOLD, 5.9 * scale), EMERALD, 1.55 * scale)

    out = bg.resize((150, 57), Image.LANCZOS)
    out.save(NSIS / "header.bmp", "BMP")


def make_sidebar(master: Image.Image) -> None:
    scale = 3
    w, h = 164 * scale, 314 * scale
    bg = vertical_gradient((w, h), (21, 26, 33), (7, 9, 12))
    radial_glow(bg, (w // 2, int(96 * scale)), int(150 * scale), EMERALD, 0.20)
    draw = ImageDraw.Draw(bg)

    # outer metallic frame line
    draw.rectangle((0, 0, w - 1, h - 1), outline=(58, 67, 79), width=max(1, scale))
    draw.line((scale, scale, w - scale, scale), fill=(96, 108, 122), width=scale)

    # emblem
    logo_px = int(92 * scale)
    logo = master.resize((logo_px, logo_px), Image.LANCZOS)
    bg.paste(logo, ((w - logo_px) // 2, int(42 * scale)), logo)

    # wordmark
    title_font = font(FONT_SEMIBOLD, 20 * scale)
    title = "KeyManager"
    tw = draw.textlength(title, font=title_font)
    draw.text(((w - tw) / 2, int(150 * scale)), title, font=title_font, fill=(244, 246, 249))

    # accent rule
    rule_w = int(34 * scale)
    ry = int(186 * scale)
    draw.rounded_rectangle(((w - rule_w) // 2, ry, (w + rule_w) // 2, ry + max(2, int(2.2 * scale))), radius=scale, fill=EMERALD)

    tag_font = font(FONT_SEMIBOLD, 7.2 * scale)
    tag = "OFFLINE PASSWORD VAULT"
    tag_w = tracked_width(draw, tag, tag_font, 1.7 * scale)
    tracked_text(draw, ((w - tag_w) / 2, int(198 * scale)), tag, tag_font, SILVER, 1.7 * scale)

    # footer crypto line
    foot_font = font(FONT_REGULAR, 7.2 * scale)
    for idx, line in enumerate(("Argon2id  ·  AES-256-GCM", "Local encrypted vault")):
        lw = draw.textlength(line, font=foot_font)
        draw.text(((w - lw) / 2, int(280 * scale) + idx * int(11 * scale)), line, font=foot_font, fill=MUTED)

    out = bg.resize((164, 314), Image.LANCZOS)
    out.save(NSIS / "sidebar.bmp", "BMP")


def main() -> None:
    if not MASTER.exists():
        raise SystemExit(f"Master logo not found: {MASTER}")

    NSIS.mkdir(parents=True, exist_ok=True)
    PUBLIC.mkdir(parents=True, exist_ok=True)

    master = Image.open(MASTER).convert("RGBA")
    if master.size != (1024, 1024):
        raise SystemExit("Master logo must be 1024x1024")

    # Branding PNG set
    for size in (512, 256, 128, 64):
        (BRANDING / f"keymanager-logo-{size}.png").write_bytes(b"")
        master.resize((size, size), Image.LANCZOS).save(
            BRANDING / f"keymanager-logo-{size}.png", optimize=True
        )

    # In-app assets
    master.resize((256, 256), Image.LANCZOS).save(PUBLIC / "logo.png", optimize=True)
    master.resize((128, 128), Image.LANCZOS).save(PUBLIC / "logo-compact.png", optimize=True)
    master.resize((64, 64), Image.LANCZOS).save(PUBLIC / "favicon.png", optimize=True)
    master.save(
        PUBLIC / "favicon.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64)],
    )

    # Installer assets
    make_header(master)
    make_sidebar(master)
    shutil.copyfile(ICONS / "icon.ico", NSIS / "installer.ico")
    shutil.copyfile(ICONS / "icon.ico", BRANDING / "keymanager.ico")

    print("Branding assets generated.")


if __name__ == "__main__":
    main()
