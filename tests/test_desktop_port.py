"""The window reuses its last local port while it is free (its localStorage belongs to that origin)."""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend import desktop


def test_port_is_reused_while_free_and_replaced_when_busy():
    desktop.PORT_FILE = Path(tempfile.mkdtemp()) / "port"
    first = desktop.bind_socket()
    port = first.getsockname()[1]
    first.close()
    second = desktop.bind_socket()
    assert second.getsockname()[1] == port
    third = desktop.bind_socket()                   # still held by `second`
    assert third.getsockname()[1] != port
    second.close()
    third.close()


def test_garbage_port_file_gives_a_free_port():
    desktop.PORT_FILE = Path(tempfile.mkdtemp()) / "port"
    desktop.PORT_FILE.write_text("nope")
    s = desktop.bind_socket()
    assert s.getsockname()[1] > 0
    s.close()


def test_notification_link_lets_only_a_scan_number_through():
    assert desktop.link_target("scanseal:scans/7") == "scans/7"
    assert desktop.link_target("SCANSEAL://scans/42/") == "scans/42"
    for bad in (None, "", "scanseal:scans/7;alert(1)", "scanseal:settings", "scanseal:scans/../x",
                "scanseal:scans/7'+x+'", "https://evil/scans/7", "scanseal:scans/"):
        assert desktop.link_target(bad) is None, bad


def test_toast_click_opens_the_scan_only_for_a_real_id():
    if os.name != "nt":
        return
    calls, real = [], desktop.Bridge._toast
    desktop.Bridge._toast = staticmethod(lambda t, b, launch="": calls.append(launch))
    try:
        b = desktop.Bridge()
        b._window = type("W", (), {"title": "no-such-window-title"})()
        b.notify_done("ScanSeal", "done", 12)
        b.notify_done("ScanSeal", "done", None)
        b.notify_done("ScanSeal", "done", True)
    finally:
        desktop.Bridge._toast = real
    assert calls == ["scanseal:scans/12", "", ""]


def test_saved_window_is_restored_and_a_bad_or_offscreen_one_is_ignored():
    desktop.WINDOW_FILE = Path(tempfile.mkdtemp()) / "window.json"
    assert desktop.load_window() == {}                      # nothing saved yet
    desktop.WINDOW_FILE.write_text('{"x": 20, "y": 30, "width": 900, "height": 700, "maximized": true}')
    assert desktop.load_window() == {"x": 20, "y": 30, "width": 900, "height": 700, "maximized": True}
    desktop.WINDOW_FILE.write_text('{"x": 99999, "y": 30, "width": 100, "height": 100, "maximized": false}')
    assert desktop.load_window() == {"width": 420, "height": 560, "maximized": False}   # off screen: no position, size kept at the minimum
    desktop.WINDOW_FILE.write_text("garbage")
    assert desktop.load_window() == {}


def test_bring_to_front_preserves_maximized_window():
    """SW_RESTORE must only run when minimized (IsIconic), otherwise it un-maximizes a maximized window."""
    calls = []

    class FakeUser32:
        def __init__(self, iconic: bool):
            self._iconic = iconic

        def IsIconic(self, hwnd):
            return self._iconic

        def ShowWindow(self, hwnd, cmd):
            calls.append(("show", hwnd, cmd))

        def SetForegroundWindow(self, hwnd):
            calls.append(("fg", hwnd))

    desktop._bring_to_front(42, FakeUser32(iconic=False))
    assert calls == [("fg", 42)], calls
    calls.clear()
    desktop._bring_to_front(42, FakeUser32(iconic=True))
    assert calls == [("show", 42, 9), ("fg", 42)], calls


if __name__ == "__main__":
    test_port_is_reused_while_free_and_replaced_when_busy()
    test_garbage_port_file_gives_a_free_port()
    test_notification_link_lets_only_a_scan_number_through()
    test_toast_click_opens_the_scan_only_for_a_real_id()
    test_saved_window_is_restored_and_a_bad_or_offscreen_one_is_ignored()
    test_bring_to_front_preserves_maximized_window()
    print("all ok")
