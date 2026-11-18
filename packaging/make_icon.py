"""Builds packaging/icon.ico from packaging/icon.svg (run by hand after changing the SVG; the .ico is committed).

Needs Pillow (`python -m pip install pillow`, not a runtime dependency) and Microsoft Edge, which draws the SVG.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
SIZES = [16, 24, 32, 48, 64, 128, 256]
EDGES = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]


def main() -> None:
    edge = next((p for p in EDGES if Path(p).is_file()), None)
    if not edge:
        sys.exit("Microsoft Edge not found")
    with tempfile.TemporaryDirectory() as tmp:
        png = Path(tmp) / "icon.png"
        subprocess.run([edge, "--headless", "--disable-gpu", "--hide-scrollbars", "--default-background-color=00000000",
                        "--window-size=256,256", f"--screenshot={png}", (HERE / "icon.svg").as_uri()],
                       check=True, capture_output=True, timeout=60)
        big = Image.open(png).convert("RGBA")
        assert big.size == (256, 256) and big.getpixel((0, 0))[3] == 0, "icon render is wrong: size or corner not transparent"
        big.save(HERE / "icon.ico", sizes=[(s, s) for s in SIZES])
        big.save(HERE.parent / "docs" / "assets" / "icon.png")
    print("wrote", HERE / "icon.ico", "and docs/assets/icon.png")


if __name__ == "__main__":
    main()
