"""
ScanSeal desktop window: python -m backend.desktop

Starts the local API on a free loopback port, serves the built UI from it, and shows that in a pywebview window.
The token reaches the page through a one-time launch nonce (backend/ui_files.py), never in a URL.
The window adds two native things a browser tab cannot: a folder picker and a Save dialog for reports.
"""

import argparse
import base64
import binascii
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import List, Optional

import uvicorn

# In a PyInstaller build the bundled files sit under sys._MEIPASS with the same relative layout as the repo.
ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
DEFAULT_DIST = ROOT / "ui" / "dist"
STORAGE_DIR = Path.home() / ".scanseal" / "webview"
OUTPUT_DIR = Path.home() / ".scanseal" / "output"   # writable wherever the app is installed (the history DB lives beside it)
MAX_SAVE = 64 * 1024 * 1024     # a report is a few MB at most; refuse anything absurd


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


PORT_FILE = Path.home() / ".scanseal" / "port"


def bind_socket() -> socket.socket:
    """Loopback socket on the port of the last launch when it is free: the window's localStorage (theme, default
    profile, recent targets) belongs to the origin http://127.0.0.1:<port>, so a new port each time forgets it."""
    try:
        last = int(PORT_FILE.read_text().strip())
    except (OSError, ValueError):
        last = 0
    for want in ([last] if 1024 <= last <= 65535 else []) + [0]:
        sock = socket.socket()
        try:
            sock.bind(("127.0.0.1", want))
        except OSError:
            sock.close()
            continue
        try:
            PORT_FILE.parent.mkdir(parents=True, exist_ok=True)
            PORT_FILE.write_text(str(sock.getsockname()[1]))
        except OSError:
            pass
        return sock
    raise OSError("no free loopback port")


def wait_ready(port: int, timeout: float = 20.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


TOAST_AUMID = "ScanSeal.App"     # same id as AppUserModelID of the shortcuts in packaging/installer.iss
TOAST_PS = (
    "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]|Out-Null;"
    "[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]|Out-Null;"
    "$x=New-Object Windows.Data.Xml.Dom.XmlDocument;"
    "$x.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text/><text/></binding></visual></toast>');"
    "$t=$x.GetElementsByTagName('text');$t.Item(0).InnerText=$env:SA_TITLE;$t.Item(1).InnerText=$env:SA_BODY;"
    f"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{TOAST_AUMID}')"
    ".Show((New-Object Windows.UI.Notifications.ToastNotification $x))"
)


class Bridge:
    """Exposed to the page as window.pywebview.api. `_window` (private, so not exposed) is set once the window exists."""

    def __init__(self):
        self._window = None

    def pick_folder(self) -> Optional[str]:
        import webview
        r = self._window.create_file_dialog(webview.FileDialog.FOLDER)
        return r[0] if r else None

    def notify_done(self, title: str = "ScanSeal", body: str = "") -> None:
        """Windows toast (needs the app id the installer gives the Start Menu shortcut; a source run shows none), plus a
        taskbar flash until the window is focused and the system sound. shortcut: Windows only, silent no-op elsewhere."""
        if os.name != "nt":
            return
        self._toast(str(title)[:80], str(body)[:200])
        import ctypes
        from ctypes import wintypes

        class FLASHWINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.UINT), ("hwnd", wintypes.HWND), ("dwFlags", wintypes.DWORD),
                        ("uCount", wintypes.UINT), ("dwTimeout", wintypes.DWORD)]

        hwnd = ctypes.windll.user32.FindWindowW(None, self._window.title)
        if hwnd:
            # FLASHW_ALL | FLASHW_TIMERNOFG: flash caption and taskbar until the window comes to the front
            ctypes.windll.user32.FlashWindowEx(ctypes.byref(FLASHWINFO(ctypes.sizeof(FLASHWINFO), hwnd, 3 | 12, 0, 0)))
        ctypes.windll.user32.MessageBeep(0x40)

    @staticmethod
    def _toast(title: str, body: str) -> None:
        # text goes in through the environment, never into the script, so it cannot be read as PowerShell code
        try:
            subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", TOAST_PS],
                             env={**os.environ, "SA_TITLE": title, "SA_BODY": body}, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except OSError:
            pass

    def save_file(self, name: str, data_b64: str) -> bool:
        """Ask where to save, then write the bytes. False when the user cancels."""
        import webview
        try:
            data = base64.b64decode(data_b64, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("The file data is not valid base64.")
        if len(data) > MAX_SAVE:
            raise ValueError("The file is too large to save.")
        r = self._window.create_file_dialog(webview.FileDialog.SAVE, save_filename=os.path.basename(name) or "report")
        if not r:
            return False
        path = r if isinstance(r, str) else r[0]
        Path(path).write_bytes(data)
        return True


WEBVIEW2_KEYS = ("{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",   # evergreen runtime
                 "{2CD8A007-E189-409D-A2C8-9AF4EF3C72AA}", "{0D50BFEC-CD6A-4F9A-964C-C7416E3ACB10}",
                 "{65C35B14-6C1D-4122-AC46-7148CC9D6497}")   # beta, dev, canary
WEBVIEW2_URL = "https://developer.microsoft.com/microsoft-edge/webview2/"


def webview2_present() -> bool:
    """pywebview falls back to the old Internet Explorer engine without the WebView2 runtime, and the UI renders blank there."""
    if os.name != "nt":
        return True
    import winreg
    for key in WEBVIEW2_KEYS:
        for hive, sub in ((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node"), (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE"),
                          (winreg.HKEY_CURRENT_USER, r"SOFTWARE")):
            try:
                with winreg.OpenKey(hive, rf"{sub}\Microsoft\EdgeUpdate\Clients\{key}") as k:
                    if winreg.QueryValueEx(k, "pv")[0] not in ("", "0.0.0.0"):
                        return True
            except OSError:
                pass
    return False


def stop_scan(jobs, wait: float = 15.0) -> None:
    """Closing the window must not leave a scan (and its ZAP or semgrep child) running: cancel it and wait a moment."""
    job = jobs.running()
    if not job:
        return
    job.cancel.cancel()
    end = time.time() + wait
    while jobs.running() and time.time() < end:
        time.sleep(0.2)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    p.add_argument("--dist", type=Path, default=DEFAULT_DIST, help="built UI folder (default ui/dist)")
    p.add_argument("--debug", action="store_true", help="open the web inspector")
    p.add_argument("--check-java", action="store_true", help="exit 0 if Java 17 or newer is found, else 1 (used by the installer)")
    p.add_argument("--check-webview2", action="store_true", help="exit 0 if the WebView2 runtime is installed, else 1 (used by the installer)")
    p.add_argument("--refresh-databases", action="store_true", help="download the Trivy and Grype databases and exit (used by the installer)")
    p.add_argument("--check-tool", metavar="NAME", help="exit 0 if this scanner is found, else 1 (used by the installer)")
    p.add_argument("--remove-ai-keys", action="store_true", help="delete the API keys saved in Windows Credential Manager and exit (used by the uninstaller)")
    p.add_argument("--remove-packages", nargs="+", metavar="ARG",
                   help="RESULT_FILE ID...: remove these packages (run elevated by the uninstaller); writes id|code lines")
    a = p.parse_args(argv)
    if a.remove_packages:
        from backend.removal import main as remove
        return remove(a.remove_packages[0], a.remove_packages[1:])
    if a.remove_ai_keys:
        from backend.ai import WinCredStore
        WinCredStore().delete_all()
        return 0
    from tools.binpath import refresh_path
    refresh_path()   # started by the installer right after it put tools on the PATH: this process still has the old one
    if a.refresh_databases:
        from backend.databases import refresh_installed
        return 0 if all(ok for _, ok in refresh_installed()) else 1
    if a.check_java:
        from tools.registry import find_java
        return 0 if find_java() else 1
    if a.check_webview2:
        return 0 if webview2_present() else 1
    if a.check_tool is not None:   # the app's own lookup: PATH, known folders and {app}\pytools, not one Python's packages
        from tools.registry import BY_NAME, resolve
        return 0 if a.check_tool in BY_NAME and resolve(BY_NAME[a.check_tool]) else 1
    if sys.stdout is None or sys.stderr is None:   # a windowed build has no console; uvicorn and print need a stream
        sys.stdout = sys.stderr = open(os.devnull, "w")
    if not (a.dist / "index.html").is_file():
        print(f"The UI is not built: {a.dist / 'index.html'} is missing.\nRun: npm --prefix ui install && npm --prefix ui run build")
        return 2
    try:
        import webview
    except ImportError:
        print("pywebview is not installed. Run: pip install pywebview")
        return 2

    if not webview2_present():
        msg = ("ScanSeal needs the Microsoft Edge WebView2 Runtime, which is not installed.\n\n"
               f"Install it from:\n{WEBVIEW2_URL}\n\nthen start ScanSeal again.")
        print(msg)
        try:   # a windowed build has no console, so say it in a dialog
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, msg, "ScanSeal", 0x10)
        except Exception:
            pass
        return 3

    from backend.jobobject import kill_children_on_exit
    kill_children_on_exit()   # before any child starts: if this process is killed, Windows ends ZAP/Java and the scanners too

    from backend.jobs import JobManager
    from backend.server import create_app
    from scanners.repo import sweep
    sweep()     # clones of repository scans that a crash or a kill left behind
    token = os.environ.get("SA_API_TOKEN") or secrets.token_urlsafe(24)   # a fixed token lets a test drive the API
    # bind here and hand uvicorn the socket: a port picked, closed and bound again could be taken in between
    sock = bind_socket()
    nonce, port = secrets.token_urlsafe(16), sock.getsockname()[1]
    jobs = JobManager(output_dir=OUTPUT_DIR)
    app = create_app(token, jobs=jobs, ui_dir=a.dist, launch_nonce=nonce)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True).start()
    if not wait_ready(port):
        print("The local API did not start.")
        return 1

    if os.name == "nt":
        try:   # the window and the installer's shortcuts share one app id: one taskbar button, toasts under ScanSeal
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(TOAST_AUMID)
        except Exception:
            pass
    bridge = Bridge()
    webview.settings["ALLOW_DOWNLOADS"] = True      # fallback for any plain download link; reports use the bridge
    bridge._window = webview.create_window("ScanSeal", f"http://127.0.0.1:{port}/?launch={nonce}", js_api=bridge,
                                          width=1280, height=820, min_size=(420, 560))
    # keep localStorage (theme, last target) between launches (same port, see bind_socket); the token lives only in sessionStorage
    webview.start(debug=a.debug, private_mode=False, storage_path=str(STORAGE_DIR))
    stop_scan(jobs)
    server.should_exit = True
    return 0


if __name__ == "__main__":
    sys.exit(main())
