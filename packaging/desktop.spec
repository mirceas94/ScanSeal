# -*- mode: python ; coding: utf-8 -*-
# ScanSeal desktop build (plan 5.1). From the repo root:
#   npm --prefix ui run build
#   python -m PyInstaller packaging/desktop.spec --noconfirm
# Output: dist/ScanSeal/ScanSeal.exe (a folder build: starts faster, and the data files stay readable).
# The external scanners (ZAP, Semgrep, Nmap...) are NOT bundled; the Tools screen detects them and shows install commands.
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

hidden = (
    collect_submodules("backend") + collect_submodules("scanners") + collect_submodules("tools")
    + collect_submodules("uvicorn") + collect_submodules("webview")
    + ["websockets", "requests", "h11", "anyio", "clr_loader", "pythonnet"]
)
hidden_cli = (
    collect_submodules("scanners") + collect_submodules("tools")
    + ["backend", "backend.cli", "backend.enrich", "backend.scan_lock", "backend.tls", "requests"]
)
datas = [
    ("../ui/dist", "ui/dist"),                                     # the built UI, served by the backend
    ("../configs", "configs"),                                     # semgrep rules
    ("../tools/wordlists", "tools/wordlists"),
    ("../scanners/default-wordlist.txt", "scanners"),
] + collect_data_files("webview")                                  # pywebview's JS and its .NET DLLs

a = Analysis(
    ["../backend/desktop.py"],
    pathex=[".."],
    binaries=[],
    datas=datas,
    hiddenimports=hidden,
    excludes=["tkinter", "pytest", "matplotlib", "numpy", "pandas"],
    noarchive=False,
)
a_cli = Analysis(
    ["../packaging/cli_entry.py"],
    pathex=[".."],
    binaries=[],
    datas=[],
    hiddenimports=hidden_cli,
    excludes=["tkinter", "pytest", "matplotlib", "numpy", "pandas",
              "webview", "uvicorn", "fastapi", "starlette", "pydantic", "websockets", "clr_loader", "pythonnet"],
    noarchive=False,
)
MERGE((a, "ScanSeal", "ScanSeal"), (a_cli, "scanseal-cli", "scanseal-cli"))
pyz = PYZ(a.pure)
pyz_cli = PYZ(a_cli.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="ScanSeal",
    icon="icon.ico",        # packaging/icon.ico, made by make_icon.py from icon.svg
    console=False,          # a window app; set True to see the log while debugging a build
    upx=False,
)
exe_cli = EXE(
    pyz_cli, a_cli.scripts, [],
    exclude_binaries=True,
    name="scanseal-cli",
    icon="icon.ico",
    console=True,           # console subsystem so stdout/stderr and exit codes work in CI & shells
    upx=False,
)
coll = COLLECT(exe, exe_cli, a.binaries, a_cli.binaries, a.datas, a_cli.datas, name="ScanSeal", upx=False)
