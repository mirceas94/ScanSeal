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


if __name__ == "__main__":
    test_port_is_reused_while_free_and_replaced_when_busy()
    test_garbage_port_file_gives_a_free_port()
    print("all ok")
