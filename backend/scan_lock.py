"""Cross-process single-scan lock.

Prevents the desktop app, scanseal-cli.exe, and database refreshes from colliding
on shared resources (managed ZAP daemon, Trivy/Grype databases, SQLite history.db).

- Windows: named kernel mutex (`Local\\ScanSeal.ScanLock`) checked via CreateMutexW +
  ERROR_ALREADY_EXISTS, paired with an in-process guard. Kernel object lifetime is
  tied to the open handle (not thread ownership), so background worker threads can
  safely call release() and an unexpected process crash releases the lock automatically.
- Other platforms: non-blocking flock on `~/.scanseal/scan.lock`.
"""

import ctypes
import os
import threading
from pathlib import Path
from typing import Optional

DEFAULT_LOCK_NAME = r"Local\ScanSeal.ScanLock"
DEFAULT_LOCK_FILE = Path.home() / ".scanseal" / "scan.lock"
BUSY_MESSAGE = "ScanSeal is already running a scan or database refresh in another window/process."

_ERROR_ACCESS_DENIED = 5
_ERROR_ALREADY_EXISTS = 183

_guard = threading.Lock()
_held: set = set()


class ScanLockBusy(RuntimeError):
    """Another ScanSeal scan or database refresh currently holds the lock."""


def _win_kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p]
    k32.CreateMutexW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_bool
    return k32


class ScanLock:
    """Non-blocking cross-process lock with context-manager support."""

    def __init__(self, name: Optional[str] = None, lock_file: Optional[Path] = None):
        self.name = name or DEFAULT_LOCK_NAME
        self.lock_file = Path(lock_file) if lock_file else DEFAULT_LOCK_FILE
        self._key = self.name if os.name == "nt" else str(self.lock_file.resolve())
        self._handle: Optional[int] = None
        self._fd: Optional[int] = None
        self._acquired = False

    def acquire(self) -> None:
        with _guard:
            if self._key in _held:
                raise ScanLockBusy(BUSY_MESSAGE)
            if os.name == "nt":
                k32 = _win_kernel32()
                handle = k32.CreateMutexW(None, False, self.name)
                err = ctypes.get_last_error()
                if not handle:
                    if err == _ERROR_ACCESS_DENIED:
                        raise ScanLockBusy(BUSY_MESSAGE)
                    raise OSError(err, f"CreateMutexW failed for {self.name!r}")
                if err == _ERROR_ALREADY_EXISTS:
                    k32.CloseHandle(handle)
                    raise ScanLockBusy(BUSY_MESSAGE)
                self._handle = handle
            else:
                import fcntl
                self.lock_file.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(self.lock_file), os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    os.close(fd)
                    raise ScanLockBusy(BUSY_MESSAGE)
                self._fd = fd
            _held.add(self._key)
            self._acquired = True

    def release(self) -> None:
        with _guard:
            if not self._acquired:
                return
            self._acquired = False
            _held.discard(self._key)
            if self._handle is not None:
                try:
                    _win_kernel32().CloseHandle(self._handle)
                finally:
                    self._handle = None
            if self._fd is not None:
                try:
                    import fcntl
                    try:
                        fcntl.flock(self._fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    os.close(self._fd)
                finally:
                    self._fd = None

    def __enter__(self) -> "ScanLock":
        self.acquire()
        return self

    def __exit__(self, *exc) -> None:
        self.release()
