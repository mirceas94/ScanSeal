"""Builds packaging/icon.ico from packaging/icon.svg (run by hand after changing the SVG; the .ico is committed).

Needs Pillow (`python -m pip install pillow`, not a runtime dependency) and Microsoft Edge, which draws the SVG.
"""
import io
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
SIZES = [16, 24, 32, 48, 64, 128, 256]
SMALL_MAX = 32  # sizes up to this use icon-small.svg
EDGES = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"]


def write_ico(path: Path, frames: list[tuple[int, bytes]]) -> None:
    """ICO with one PNG-compressed frame per size (Pillow's save() scales a single image, so frames are written by hand)."""
    head = struct.pack("<HHH", 0, 1, len(frames))
    offset = 6 + 16 * len(frames)
    entries, blobs = b"", b""
    for size, data in frames:
        entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset + len(blobs))
        blobs += data
    path.write_bytes(head + entries + blobs)


def main() -> None:
    edge = next((p for p in EDGES if Path(p).is_file()), None)
    if not edge:
        sys.exit("Microsoft Edge not found")
    with tempfile.TemporaryDirectory() as tmp:
        def render(svg: str) -> Image.Image:
            png = Path(tmp) / (svg + ".png")
            subprocess.run([edge, "--headless", "--disable-gpu", "--hide-scrollbars", "--default-background-color=00000000",
                            "--window-size=256,256", f"--screenshot={png}", (HERE / svg).as_uri()],
                           check=True, capture_output=True, timeout=60)
            img = Image.open(png).convert("RGBA")
            assert img.size == (256, 256) and img.getpixel((0, 0))[3] == 0, f"{svg} render is wrong: size or corner not transparent"
            return img

        big, small = render("icon.svg"), render("icon-small.svg")
        # small sizes use the simplified cut (no tick bezel), large sizes the full mark
        frames = []
        for s in SIZES:
            src = small if s <= SMALL_MAX else big
            buf = io.BytesIO()
            (src if s == 256 else src.resize((s, s), Image.LANCZOS)).save(buf, "PNG")
            frames.append((s, buf.getvalue()))
        write_ico(HERE / "icon.ico", frames)
        big.save(HERE.parent / "docs" / "assets" / "icon.png")
    print("wrote", HERE / "icon.ico", "and docs/assets/icon.png")


if __name__ == "__main__":
    main()
