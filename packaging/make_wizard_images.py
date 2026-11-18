"""Builds the installer's wizard images (packaging/wizard_side.bmp and wizard_small.bmp) from the two SVGs.

Run by hand after changing an SVG; the .bmp files are committed. Needs Pillow and Microsoft Edge (draws the SVG).
Inno Setup picks the size that fits the screen's DPI from the comma-separated list in installer.iss.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
EDGES = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]
# (svg, output, render size, sizes Inno asks for: 100%, 150%, 200% scaling)
JOBS = [("wizard_side.svg", "wizard_side", (328, 628), [(164, 314), (246, 471), (328, 628)]),
        ("wizard_small.svg", "wizard_small", (110, 110), [(55, 55), (83, 83), (110, 110)])]


def render(edge: str, svg: Path, size: tuple, png: Path) -> Image.Image:
    subprocess.run([edge, "--headless", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                    f"--window-size={size[0]},{size[1]}", f"--screenshot={png}", svg.as_uri() + "#"],
                   check=True, capture_output=True, timeout=60)
    return Image.open(png).convert("RGB")


def main() -> None:
    edge = next((p for p in EDGES if Path(p).is_file()), None)
    if not edge:
        sys.exit("Microsoft Edge not found")
    with tempfile.TemporaryDirectory() as tmp:
        for svg, name, size, outs in JOBS:
            # an SVG shown on its own fills the window, so render it inside a page of exactly the target size
            html = Path(tmp) / f"{name}.html"
            html.write_text(f'<html><body style="margin:0;background:#0f1a14"><img src="{(HERE / svg).as_uri()}" '
                            f'style="display:block;width:{size[0]}px;height:{size[1]}px"></body></html>', encoding="utf-8")
            big = render(edge, html, size, Path(tmp) / f"{name}.png")
            assert big.size == size, big.size
            for w, h in outs:
                img = big if (w, h) == size else big.resize((w, h), Image.LANCZOS)
                img.save(HERE / f"{name}_{w}.bmp")
                print("wrote", f"{name}_{w}.bmp")


if __name__ == "__main__":
    main()
