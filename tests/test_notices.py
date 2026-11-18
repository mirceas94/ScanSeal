"""Plan 10.5: every tool the installer can download is in THIRD_PARTY_NOTICES.md with the registry's license, the installer ships
the notices, and the repo has its MIT LICENSE. Regenerate the file with packaging/gen_notices.py (build venv) after a registry change."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tools.registry import TOOLS


def test_notices_list_every_installable_tool():
    text = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    for t in TOOLS:
        if t.winget or t.pip:
            assert f"| {t.title} | {t.license} |" in text, f"{t.name}: run packaging/gen_notices.py"
        elif t.url:
            assert t.url in text, t.name


def test_license_and_installer_ship_notices():
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").startswith("MIT License")
    iss = (ROOT / "packaging" / "installer.iss").read_text(encoding="utf-8")
    assert r'Source: "..\LICENSE"' in iss and r'Source: "..\THIRD_PARTY_NOTICES.md"' in iss


if __name__ == "__main__":
    test_notices_list_every_installable_tool()
    test_license_and_installer_ship_notices()
    print("notices: ok")
