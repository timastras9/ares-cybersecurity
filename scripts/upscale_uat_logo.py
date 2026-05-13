#!/usr/bin/env python3
"""Upscale the UAT logo to hero resolution for the dashboard.

The official asset on uat.edu is only 189x240. We can't invent detail, but
LANCZOS resampling + a touch of unsharp masking produces a clean 4x
enlargement that looks crisp on retina displays without obvious artifacts.

Outputs:
  assets/uat-logo-hero.png    — 756x960, sharpened, transparent background
  assets/uat-logo-hero@2x.png — 1512x1920, for very large hero treatments
"""
from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image, ImageFilter

HERE = Path(__file__).resolve().parent.parent
SRC = HERE / "dashboard" / "assets" / "uat-logo.png"
OUT_4X = HERE / "dashboard" / "assets" / "uat-logo-hero.png"
OUT_8X = HERE / "dashboard" / "assets" / "uat-logo-hero@2x.png"


def upscale(src: Image.Image, factor: int) -> Image.Image:
    w, h = src.size
    big = src.resize((w * factor, h * factor), Image.Resampling.LANCZOS)
    # Unsharp mask restores edge crispness lost in interpolation.
    # Conservative radius/percent so we don't introduce halos.
    big = big.filter(ImageFilter.UnsharpMask(radius=1.2, percent=110, threshold=2))
    return big


def main() -> int:
    if not SRC.exists():
        print(f"missing: {SRC}", file=sys.stderr)
        return 1

    img = Image.open(SRC).convert("RGBA")
    print(f"source: {img.size[0]}x{img.size[1]} {img.mode}")

    hero = upscale(img, 4)
    hero.save(OUT_4X, format="PNG", optimize=True)
    print(f"wrote:  {OUT_4X.relative_to(HERE)}  {hero.size[0]}x{hero.size[1]}")

    hero2x = upscale(img, 8)
    hero2x.save(OUT_8X, format="PNG", optimize=True)
    print(f"wrote:  {OUT_8X.relative_to(HERE)}  {hero2x.size[0]}x{hero2x.size[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
