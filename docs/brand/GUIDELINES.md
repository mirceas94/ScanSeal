# Security Agent logo guidelines

## The mark: Scope Seal

An inspection seal you read off a radar scope. The tick bezel and seal ring stand for the certificate the
app issues. The S is drawn from two scan arcs, and both of its ends are cut parallel to the sweep. The
ping in the ring's gap is the finding. Keep the gap and the ping together: they are the one detail people remember.

## Files

| Need | File |
|---|---|
| App icon, large tiles (48 px and up) | `symbol/app-icon.svg` |
| Favicon, taskbar, tray (16–32 px) | `symbol/symbol-small.svg` (tile) or `symbol/symbol-small-mark.svg` (no tile) |
| Symbol on dark backgrounds | `symbol/symbol-green.svg` (has the sweep beam) |
| Symbol on light backgrounds | `symbol/symbol-bezel.svg` |
| One colour | `symbol/symbol-black.svg`, `symbol/symbol-white.svg` |
| README header, docs hero (decorative only) | `symbol/stamp.svg` (rubber-stamp ink; uses SVG filters, never for icons) |
| Horizontal lockup | `lockups/horizontal-{on-dark,on-light,black,white}.svg` |
| Stacked lockup | `lockups/stacked-{on-dark,on-light,black,white}.svg` |
| Wordmark only | `lockups/wordmark-{on-dark,on-light,black,white}.svg` |
| Web icons | `web/favicon.ico`, `web/favicon.svg`, `web/favicon-16/32/48.png`, `web/icon-192.png`, `web/icon-512.png`, `web/apple-touch-icon.png`, `web/site.webmanifest`, `web/head-snippet.html` |
| Presentation | `board/board.html`, `board/slides/slide-0*.png` |

All text in the lockups is converted to outlines. No font is needed to open them.

## Colour

All colours come from the app's own theme (`ui/src/index.css`) and the poster.

| Name | HEX | RGB | CMYK (approx.) | Pantone (nearest, approx.) | Use |
|---|---|---|---|---|---|
| Signal Green | `#3ddc84` | 61 220 132 | 72 0 40 14 | 7479 C | Symbol on dark |
| Scope Black | `#0f1a14` | 15 26 20 | 42 0 23 90 | Black 3 C | App icon tile, dark backgrounds |
| Bezel Green | `#1f3a2e` | 31 58 46 | 47 0 21 77 | 5535 C | Symbol on light, tile edge |
| Certificate Stock | `#eef2ea` | 238 242 234 | 2 0 3 5 | — | Light backgrounds |
| Ink | `#16241d` | 22 36 29 | 39 0 19 86 | — | Wordmark on light |
| Paper | `#e2eae4` | 226 234 228 | 3 0 3 8 | — | Wordmark on dark |

The CMYK and Pantone values are conversions. Check them against a printed swatch book before you print anything.

**Contrast:**
- Signal Green on Scope Black is 10.0:1.
- Bezel Green on Certificate Stock is 10.9:1.
- Paper on Scope Black is 14.5:1, and Ink on Certificate Stock is 14.2:1.
- All ratios were computed with the WCAG relative-luminance formula.
- Signal Green on white is only 1.8:1. **Never put Signal Green on a light background.** Use Bezel Green there.

## Approved backgrounds

- **Dark backgrounds** (Scope Black, `#101814`, `#0b120e`, dark photos): use the `on-dark` files.
- **Light backgrounds** (Certificate Stock, white, `#f7f9f4`): use the `on-light` files.
- **Busy or mid-tone backgrounds:** use the one-colour black or white file, whichever has more contrast.

## Clear space

Keep empty space around the mark on all sides, at least **1/4 of the symbol's width**:
- 64 px for a 256 px symbol;
- the symbol's width × 0.25 for a lockup.

Nothing may enter that space: no text, no edges, no other marks.

## Minimum sizes

| Artwork | Minimum |
|---|---|
| Full symbol (with ticks) | 48 px / 12 mm |
| Small cut | 16 px / 5 mm |
| Horizontal lockup | 160 px / 35 mm wide |
| Stacked lockup | 96 px / 25 mm wide |

Below 48 px, the ticks blur into a grey ring, so switch to the small cut.

## Typography

- **Wordmark:** Public Sans, weight 800, tracking −0.015 em, converted to outlines. Public Sans is under the SIL Open Font License 1.1, which allows logo use.
- **Secondary labels**, in the certificate style: JetBrains Mono 700, uppercase, wide tracking, as on the poster. It is also under the OFL 1.1.
- Use no more than these two families with the logo.

## Lockup proportions

- **Horizontal:** the wordmark's cap height is 1/3 of the symbol's height, with the caps centred on the symbol's centre. The gap from the symbol's ink to the wordmark is 40/256 of the symbol's height.
- **Stacked:** the wordmark's cap height is 56/256 of the symbol's height, 44/256 below the symbol's ink, centred.

Never rebuild these by hand. Use the files.

## Don'ts

- Don't recolour the mark outside the palette, and don't add gradients, glows or shadows.
- Don't put Signal Green on a light background.
- Don't move, remove or recolour the ping, and don't close the gap in the ring.
- Don't use the full symbol below 48 px; use the small cut there.
- Don't stretch, rotate or skew the mark. The only exception is the stamp variant, which is tilted on purpose.
- Don't use the stamp variant as an icon or favicon.
- Don't retype the wordmark in a live font. Use the outlined files.
- Don't put the mark inside a shield or padlock.

## Open items

- The marks are wired into `packaging/icon.svg`, `packaging/icon-small.svg`, `packaging/icon.ico`, `ui/public/favicon.svg`, the installer wizard images (`packaging/wizard_*.svg` and `.bmp`) and `docs/assets/poster.svg`. The built exe and installer pick them up only after a rebuild.
- No trademark search has been done. Run one, using trademark databases and a reverse image search, before any public release.
- The board's mockups use a placeholder URL and handle (`securityagent.com`, `@securityagent`). They are not real accounts.
- The source scripts that generated this kit (`gen2.py` and `gen_kit.py`) are in `docs/assets/logo-concepts/`. `gen_kit.py` needs `fonttools` and `brotli`, reads Public Sans from `ui/node_modules`, and has the repo path hard-coded.
- The Windows `packaging/icon.ico` should hold 16–256 px: the small cut for 16–32 px and the full app icon for 48 px and up. `render_png.py --ico` takes only one source, so this needs a merge step.
