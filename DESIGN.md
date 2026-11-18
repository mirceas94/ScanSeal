# Design: Inspection Certificate

Source of truth for the UI look. Tokens live in `ui/src/index.css`. The "Inspection Certificate" direction was chosen on 2026-11-14.

## Idea

Every scan ends as a test certificate: a verdict, the defects by grade, and what was not tested. It avoids the category default of a dark dashboard with count cards, a donut and an undifferentiated table.

## Colour

- Light is the certificate's own world: ground `#eef2ea`, sheet `#f7f9f4`, input well `#ffffff`, rules `#c3cfc0`, ink `#16241d`, muted `#4d5e54`.
- Dark is a deliberate deep-green stock (`#101814`), not an inversion.
- The rail is dark green (`#1f3a2e`) in both themes.
- **Grade colours mean grades only:** danger = Critical, warn = High, caution = Medium, notice = Low, info = Info. `safe` green means ok or FIXED. Each has a fill (dots, bars, stamps), a `-fg` (text on the fill) and an `-ink` (text on ground, sheet or selected row).
- **Status is never a grade colour.** `Tag` `warn` is reversed ink (`bg-paper text-ground`), `caution` is outlined ink, `safe` is green. `SignalBand` is an ink-on-sheet ruled box. Progress fills use `primary`.
- `--order` is reserved for the fix-order numbers.
- Contrast (checked 2026-11-17): every ink reaches 4.5:1 on ground, sheet and selected row in both themes (lowest: light caution ink 4.73, light danger 5.16); fills carry white text at 5.0:1 or more; rail text 5.7:1 or more; input borders `--field` 3:1.

## Type

Public Sans for the interface, JetBrains Mono for paths, code and ids, both bundled locally (no CDN). Four sizes (12, 14, 18, 24 px; the shadcn size names are folded onto them). Tabular figures everywhere.

## Shapes and classes

- Nearly square corners (2 to 4 px), 1px rules, no shadows, no gradients, no thick one-sided accent borders.
- `.sheet` near-white box with a rule. `.caps` small-caps field label. `.ruled` table. `.stamp` / `.stamp-sm` rotated rubber stamp (`Stamp` in `Tag.tsx`) for the verdict and FIXED.
- Screens are built from `.sheet` boxes with `.caps` headings; New scan is numbered "Part 1" to "Part 4".

## Verdict rule

NOT READY on any Critical or High defect or a failed tool. A missing tool or a cancelled scan reads INCOMPLETE and never READY. Code: `certificateOf` in `ui/src/lib/results.ts`, tested in `ui/tests/results.test.ts`.

## Behaviour

- Focus ring: 2px `--focus` blue on every control, shown for keyboard use.
- Finding drawer: grade band and close button stay pinned, suppress choices are 44px rows, Escape returns focus to the row.
- Reduced motion: animations drop to near zero; indeterminate bars become a still hatch.
- The certificate prints without the rail.

## Known gaps

- No 380px detail panel beside the list; the drawer stays.
- Live Scan and the History compare view were not looked at after the restyle.
