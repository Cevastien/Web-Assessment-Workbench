#!/usr/bin/env python3
"""WCAG contrast gate for the dashboard token set (including translucent chips)."""
import json
import re
import sys
from pathlib import Path

TOKENS = json.loads(Path(__file__).with_name("tokens.json").read_text(encoding="utf-8"))
PAIRS = [
    ("text", "bg", 7), ("text", "surface", 7), ("text", "raised", 7),
    ("text-muted", "bg", 4.5), ("text-muted", "surface", 4.5), ("text-muted", "raised", 4.5),
    ("text-faint", "bg", 4.5), ("text-faint", "surface", 4.5),
    ("placeholder", "surface", 4.5), ("placeholder", "bg", 4.5),
    ("on-accent", "accent", 4.5), ("on-accent-soft", "accent-soft", 4.5),
    ("btn-primary-text", "btn-primary-bg", 4.5),
    ("link", "bg", 4.5), ("link", "surface", 4.5),
    ("disabled-text", "disabled-bg", 4.5),
    ("chip-critical-text", "chip-critical-bg", 4.5), ("chip-high-text", "chip-high-bg", 4.5),
    ("chip-medium-text", "chip-medium-bg", 4.5), ("chip-low-text", "chip-low-bg", 4.5),
    ("chip-info-text", "chip-info-bg", 4.5),
    ("ok", "ok-soft", 4.5), ("warn", "warn-soft", 4.5), ("err", "err-soft", 4.5),
    ("logo-tile-fg", "logo-tile-bg", 7),
    ("focus", "bg", 3), ("focus", "surface", 3),
]


def color(value, backdrop):
    match = re.fullmatch(r"#([0-9a-fA-F]{6})", value)
    if match:
        raw = [int(match.group(1)[i:i + 2], 16) for i in (0, 2, 4)]
        alpha = 1.0
    else:
        match = re.fullmatch(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,?\s*([0-9.]+)?\s*\)", value)
        if not match:
            raise ValueError(f"Unsupported color token: {value}")
        raw = [int(match.group(i)) for i in (1, 2, 3)]
        alpha = float(match.group(4) or 1)
    if alpha < 1:
        back = color(backdrop, "#ffffff")
        raw = [round(fore * alpha + under * 255 * (1 - alpha)) for fore, under in zip(raw, back)]
    return [v / 255 for v in raw]


def luminance(rgb):
    linear = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in rgb]
    return sum(c * v for c, v in zip((0.2126, 0.7152, 0.0722), linear))


def ratio(fg, bg):
    l1, l2 = sorted((luminance(fg), luminance(bg)), reverse=True)
    return (l1 + .05) / (l2 + .05)


failed = 0
for mode, tokens in TOKENS.items():
    for foreground, background, minimum in PAIRS:
        bg = color(tokens[background], tokens["surface"])
        fg = color(tokens[foreground], tokens["surface"])
        value = ratio(fg, bg)
        passed = value >= minimum
        failed += not passed
        print(f"{'PASS' if passed else 'FAIL'} {mode:5} {foreground} on {background}: {value:.2f}:1 (need {minimum}:1)")
print("\nALL PASS" if not failed else f"\n{failed} contrast failure(s)")
sys.exit(1 if failed else 0)
