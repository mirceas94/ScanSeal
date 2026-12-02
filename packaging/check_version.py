"""Verify version parity across backend/__init__.py, ui/package.json, packaging/installer.iss, and optional git tag."""
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend import APP_VERSION  # noqa: E402


def main() -> int:
    ui_ver = json.loads((ROOT / "ui" / "package.json").read_text(encoding="utf-8"))["version"]
    iss_text = (ROOT / "packaging" / "installer.iss").read_text(encoding="utf-8")
    m = re.search(r'#define\s+AppVersion\s+"([^"]+)"', iss_text)
    if not m:
        raise SystemExit("AppVersion macro not found in packaging/installer.iss")
    iss_ver = m.group(1)

    if not (APP_VERSION == ui_ver == iss_ver):
        raise SystemExit(f"Version mismatch: backend={APP_VERSION}, ui={ui_ver}, installer.iss={iss_ver}")

    if os.environ.get("REF_TYPE") == "tag":
        ref_name = os.environ.get("REF_NAME", "")
        tag_ver = ref_name[1:] if ref_name.startswith("v") else ref_name
        if tag_ver != APP_VERSION:
            raise SystemExit(f"Git tag {ref_name!r} does not match app version {APP_VERSION!r}")

    print(f"Version verified: {APP_VERSION}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
