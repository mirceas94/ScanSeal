"""
SBOM export: generate CycloneDX SBOM using Syft.
"""

import json
import os
import subprocess

from scanners.events import run_cmd
from tools.binpath import which


class SbomError(RuntimeError):
    """The SBOM could not be produced (message is safe to show the user)."""


def write_sbom(source_path: str, out_path: str, ctx=None, timeout: float = 600) -> None:
    """Generate a CycloneDX SBOM for source_path and write to out_path."""

    exe = which("syft")
    if not exe:
        raise SbomError("Syft is not installed. Install it with: winget install Anchore.Syft")

    source_path = os.path.abspath(source_path)
    if not os.path.isdir(source_path):
        raise SbomError(f"Source folder not found: {source_path}")

    cmd = [exe, f"dir:{source_path}", "-o", f"cyclonedx-json={out_path}", "-q"]
    try:
        result = run_cmd(cmd, ctx, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise SbomError(f"Syft did not finish within {timeout:g} s.")

    if result.returncode != 0:
        raise SbomError(f"Syft failed: {str((result.stderr or result.stdout).strip())[:300]}")

    if not os.path.isfile(out_path) or os.path.getsize(out_path) < 20:
        raise SbomError("Syft produced no SBOM.")

    try:
        with open(out_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX" or "specVersion" not in data:
            raise SbomError("Syft output is not a CycloneDX document.")
    except json.JSONDecodeError:
        raise SbomError("Syft output is not a CycloneDX document.")
