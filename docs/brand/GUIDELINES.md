# ScanSeal Brand & Logo Guidelines

## The Mark: Scope Seal

An inspection seal read off a radar scope. The tick bezel and seal ring represent the release-gate verdict the app issues. The **S** is drawn from two scan arcs cut parallel to the sweep, and the ping in the ring's gap represents a detected finding. Always keep the gap and the ping together — they are the mark's signature detail.

Updated on **2026-12-02** to align with the **Midnight Blueprint** design system.

## Primary Brand Files

| Use | File |
|---|---|
| Windows app icon source (48 px+) | `packaging/icon.svg` |
| Small cut / favicon / taskbar (16–32 px) | `packaging/icon-small.svg` and `ui/public/favicon.svg` |
| Windows executable & shortcut icon | `packaging/icon.ico` (generated via `python packaging/make_icon.py`) |
| Documentation & badge PNG | `docs/assets/icon.png` |
| GitHub README hero poster | `docs/assets/poster.svg` |
| Symbol variants (bezel, small mark, stamp, black, white) | `docs/brand/symbol/` |
| Wordmark and horizontal/stacked lockups (on dark, on light, black, white) | `docs/brand/lockups/` |
| GitHub avatar and social preview | `docs/brand/github/` |
| Brand board (HTML and slides) | `docs/brand/board/` |

## Midnight Blueprint Colour Palette

All brand colours align directly with `ui/src/index.css`:

| Name | HEX | Use |
|---|---|---|
| **Cerulean Signal** | `#38bdf8` | Primary accent, Scope Seal gradient start, dark-mode interactive ink |
| **Blueprint Cobalt** | `#2563eb` | Scope Seal badge gradient end, Low severity fill |
| **Midnight Ink** | `#080d17` | Primary dark ground, poster backdrop |
| **Drafted Slate** | `#0f172a` | Primary dark workbench surface, icon tile base, light-mode ink |
| **Blueprint Rule** | `#1e2d4a` | Structural 1px borders and drafting grid lines |
| **Chalk Ink** | `#eef3fc` | Primary text on dark surfaces, wordmark on dark |
| **Alabaster Ground** | `#f1f5fa` | Light-mode ground |
| **Deep Cerulean** | `#0369a1` | Primary action fill & ink on light backgrounds |

### Contrast Requirements

- Every foreground ink meets **WCAG 2.2 AA (>= 4.5:1)** on its ground, panel, and selected-row surfaces in both Dark and Light modes.
- **Cerulean Signal (`#38bdf8`)** is for dark backgrounds only (never place it directly on white/light surfaces — use **Deep Cerulean `#0369a1`** on light grounds).

## Clear Space & Minimum Sizes

Keep clear space equal to at least **1/4 of the symbol's width** on every side.

| Artwork | Minimum Size |
|---|---|
| Full Scope Seal (with tick bezel & sweep) | 48 px / 12 mm |
| Small cut (bold ring + ping + S, no ticks) | 16 px / 5 mm |

Below 48 px, ticks blur into noise — always switch to the small cut (`icon-small.svg` / `favicon.svg`).

## Typography

- **Interface & Wordmark:** Public Sans Variable (SIL OFL 1.1), bold/extrabold (`700–800`), tight tracking (`-0.02em`).
- **Telemetry, Paths, IDs & Secondary Labels:** JetBrains Mono Variable (SIL OFL 1.1), tabular numerals enabled everywhere.

## Don'ts

- Don't move, remove, or close the ring gap and ping.
- Don't use the full ticked bezel mark below 48 px; use the small cut there.
- Don't stretch, skew, or enclose the Scope Seal inside a generic shield or padlock.
- Don't place Cerulean Signal (`#38bdf8`) text on light backgrounds; use `#0369a1`.
