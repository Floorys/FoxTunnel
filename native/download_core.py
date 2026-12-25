"""Download a pinned Windows sing-box-lx build and verify its SHA-256.

Hashes come from the GitHub release assets' digests and SHA256SUMS. No
auto-update and no download at extension startup. This helper is also runnable
by itself.
"""
import hashlib
import io
import os
from pathlib import Path
import platform
import urllib.request
import zipfile

REPOSITORY = "Leadaxe/sing-box-lx"
VERSION = "1.14.11-lx.61"
HASHES = {
    "amd64": "eff58b39882f308be12e67ea882657d3ba2e63f998cbefc645fd047c10bedb9d",
    "arm64": "7d6c631288ad0def2ee6f6a30850a3956d7481261b9c86154f737dc1c7683542",
}


def download():
    machine = os.environ.get("PROCESSOR_ARCHITEW6432") or platform.machine()
    arch = "arm64" if machine.lower() in {"arm64", "aarch64"} else "amd64"
    filename = f"sing-box-{VERSION}-windows-{arch}.zip"
    url = f"https://github.com/{REPOSITORY}/releases/download/v{VERSION}/{filename}"
    print(f"Downloading sing-box-lx {VERSION} ({arch})...")
    req = urllib.request.Request(url, headers={"User-Agent": "FoxTunnel-Installer/0.1"})
    with urllib.request.urlopen(req, timeout=90) as response:
        data = response.read(100 * 1024 * 1024 + 1)
    if len(data) > 100 * 1024 * 1024:
        raise ValueError("Archive too large")
    if hashlib.sha256(data).hexdigest() != HASHES[arch]:
        raise ValueError("SHA-256 mismatch. Installation aborted.")
    target = Path(__file__).resolve().parent / "bin"
    target.mkdir(exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        # Read only known files; never extract arbitrary paths from an archive.
        prefix = f"sing-box-{VERSION}-windows-{arch}/"
        # libcronet.dll is required next to sing-box.exe by the naive outbound.
        files = {name: archive.read(prefix + name) for name in ("sing-box.exe", "libcronet.dll", "LICENSE")}
        for name, content in files.items():
            temp = target / (name + ".download")
            temp.write_bytes(content)
            temp.replace(target / name)
    print(f"SHA-256 verified. Installed: {target / 'sing-box.exe'}")


if __name__ == "__main__":
    download()
