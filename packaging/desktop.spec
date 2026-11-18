# -*- mode: python ; coding: utf-8 -*-
# Security Agent desktop build (plan 5.1). From the repo root:
#   npm --prefix ui run build
#   python -m PyInstaller packaging/desktop.spec --noconfirm
# Output: dist/SecurityAgent/SecurityAgent.exe (a folder build: starts faster, and the data files stay readable).
# The external scanners (ZAP, Semgrep, Nmap...) are NOT bundled; the Tools screen detects them and shows install commands.
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

hidden = (
    collect_submodules("backend") + collect_submodules("scanners") + collect_submodules("tools")
    + collect_submodules("uvicorn") + collect_submodules("webview")
    + ["websockets", "requests", "h11", "anyio", "clr_loader", "pythonnet"]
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
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name="SecurityAgent",
    icon="icon.ico",        # packaging/icon.ico, made by make_icon.py from icon.svg
    console=False,          # a window app; set True to see the log while debugging a build
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="SecurityAgent", upx=False)
