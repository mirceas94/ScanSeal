"""find_java() must return a Java 17 or newer, never just the first `java` on PATH (an old Java 8 often comes first)."""
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tools.registry as reg


def test_java_major():
    assert reg.java_major('java version "1.8.0_391"\nJava(TM) SE Runtime Environment') == 8
    assert reg.java_major('openjdk version "21.0.4" 2024-07-16 LTS') == 21
    assert reg.java_major('java version "27.0.1.0.3" 2026-10-25') == 27
    assert reg.java_major('openjdk version "17-ea" 2021-09-14') == 17
    assert reg.java_major('Picked up JAVA_TOOL_OPTIONS: -Dx=1\nopenjdk version "11.0.2"') == 11
    assert reg.java_major("garbage") == 0
    assert reg.java_major("") == 0


def test_find_java_skips_old_java():
    out = {"old": 'java version "1.8.0_391"', "broken": "", "new": 'openjdk version "21.0.4"'}
    reg.clear_cache()
    try:
        with mock.patch.object(reg, "_java_candidates", return_value=["old", "broken", "new"]), \
                mock.patch.object(reg, "_run", side_effect=lambda p, a: out[p]):
            assert reg.find_java() == "new"
        reg.clear_cache()
        with mock.patch.object(reg, "_java_candidates", return_value=["old"]), \
                mock.patch.object(reg, "_run", side_effect=lambda p, a: out[p]):
            assert reg.find_java() is None
    finally:
        reg.clear_cache()


if __name__ == "__main__":
    test_java_major()
    test_find_java_skips_old_java()
    print("java: ok")
