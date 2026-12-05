#!/usr/bin/env python3
"""Select the version for this compile and write it into the source tree.

Prints the version on stdout.

When git has no tag v<current>, the Cargo.toml version is released unchanged.
When that tag already exists, the patch number is incremented and the version
files are updated to match.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "windows-privacy-guard"
VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def write_text(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


def cargo_version(text: str) -> str:
    match = re.search(r'(?m)^version = "(\d+\.\d+\.\d+)"\s*$', text)
    if match is None:
        raise SystemExit("Cargo.toml has no package version")
    return match.group(1)


def lock_version(text: str) -> str:
    match = re.search(
        rf'name = "{PACKAGE}"\r?\nversion = "(\d+\.\d+\.\d+)"',
        text,
    )
    if match is None:
        raise SystemExit(f"Cargo.lock has no {PACKAGE} version")
    return match.group(1)


def manifest_version(text: str) -> str:
    match = re.search(
        r'<assemblyIdentity\s+version="(\d+\.\d+\.\d+)\.0"\s+'
        r'processorArchitecture="\*"\s+'
        r'name="Vassbrekke\.WindowsPrivacyGuard"',
        text,
    )
    if match is None:
        raise SystemExit("app.manifest identity version was not found")
    return match.group(1)


def rc_version(text: str) -> str:
    file_ver = re.search(r'(?m)^FILEVERSION\s+(\d+),(\d+),(\d+),0\s*$', text)
    product = re.search(
        r'(?m)^\s*VALUE "ProductVersion", "(\d+\.\d+\.\d+)\\0"\s*$',
        text,
    )
    if file_ver is None or product is None:
        raise SystemExit("app.rc version fields were not found")
    from_file = f"{file_ver.group(1)}.{file_ver.group(2)}.{file_ver.group(3)}"
    if from_file != product.group(1):
        raise SystemExit("app.rc FILEVERSION and ProductVersion disagree")
    return product.group(1)


def current_version(root: Path = ROOT) -> str:
    cargo = cargo_version(read_text(root / "Cargo.toml"))
    lock = lock_version(read_text(root / "Cargo.lock"))
    manifest = manifest_version(read_text(root / "app.manifest"))
    rc = rc_version(read_text(root / "app.rc"))
    found = {"Cargo.toml": cargo, "Cargo.lock": lock, "app.manifest": manifest, "app.rc": rc}
    if len(set(found.values())) != 1:
        detail = ", ".join(f"{name}={value}" for name, value in found.items())
        raise SystemExit(f"version files disagree: {detail}")
    return cargo


def bump_patch(version: str) -> str:
    match = VERSION_RE.fullmatch(version)
    if match is None:
        raise SystemExit(f"version must be major.minor.patch, got {version}")
    major, minor, patch = (int(part) for part in match.groups())
    return f"{major}.{minor}.{patch + 1}"


def apply_version(version: str, root: Path = ROOT) -> None:
    if VERSION_RE.fullmatch(version) is None:
        raise SystemExit(f"refusing to write invalid version {version}")
    quad = f"{version}.0"
    comma = version.replace(".", ",") + ",0"

    cargo_path = root / "Cargo.toml"
    cargo = read_text(cargo_path)
    cargo, count = re.subn(
        r'(?m)^version = "\d+\.\d+\.\d+"\s*$',
        f'version = "{version}"',
        cargo,
        count=1,
    )
    if count != 1:
        raise SystemExit("failed to update Cargo.toml")
    write_text(cargo_path, cargo)

    lock_path = root / "Cargo.lock"
    lock = read_text(lock_path)
    lock, count = re.subn(
        rf'(name = "{PACKAGE}"\r?\n)version = "\d+\.\d+\.\d+"',
        rf'\1version = "{version}"',
        lock,
        count=1,
    )
    if count != 1:
        raise SystemExit("failed to update Cargo.lock")
    write_text(lock_path, lock)

    manifest_path = root / "app.manifest"
    manifest = read_text(manifest_path)
    manifest, count = re.subn(
        r'(<assemblyIdentity\s+version=")\d+\.\d+\.\d+\.\d+("\s+'
        r'processorArchitecture="\*"\s+'
        r'name="Vassbrekke\.WindowsPrivacyGuard")',
        rf"\g<1>{quad}\g<2>",
        manifest,
        count=1,
    )
    if count != 1:
        raise SystemExit("failed to update app.manifest")
    write_text(manifest_path, manifest)

    rc_path = root / "app.rc"
    rc = read_text(rc_path)
    replacements = (
        (r"(?m)^FILEVERSION\s+\d+,\d+,\d+,\d+\s*$", f"FILEVERSION {comma}"),
        (r"(?m)^PRODUCTVERSION\s+\d+,\d+,\d+,\d+\s*$", f"PRODUCTVERSION {comma}"),
        (r'(?m)^(\s*VALUE "FileVersion", ")[^"]*("\s*)$', rf"\g<1>{quad}\\0\g<2>"),
        (r'(?m)^(\s*VALUE "ProductVersion", ")[^"]*("\s*)$', rf"\g<1>{version}\\0\g<2>"),
    )
    for pattern, repl in replacements:
        rc, count = re.subn(pattern, repl, rc, count=1)
        if count != 1:
            raise SystemExit(f"failed to update app.rc with {pattern}")
    write_text(rc_path, rc)


def tag_exists(version: str, root: Path = ROOT) -> bool:
    result = subprocess.run(
        ["git", "rev-parse", "-q", "--verify", f"refs/tags/v{version}"],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


def prepare(root: Path = ROOT) -> str:
    version = current_version(root)
    if tag_exists(version, root):
        version = bump_patch(version)
        apply_version(version, root)
        if current_version(root) != version:
            raise SystemExit("version files did not update cleanly")
    return version


def self_test() -> None:
    import tempfile

    sample_cargo = '[package]\nname = "windows-privacy-guard"\nversion = "2.1.9"\n'
    sample_lock = 'version = 4\n\n[[package]]\nname = "windows-privacy-guard"\nversion = "2.1.9"\n'
    sample_manifest = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="2.1.9.0"
    processorArchitecture="*"
    name="Vassbrekke.WindowsPrivacyGuard"
    type="win32"
  />
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
</assembly>
"""
    sample_rc = r"""1 VERSIONINFO
FILEVERSION 2,1,9,0
PRODUCTVERSION 2,1,9,0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "FileVersion", "2.1.9.0\0"
      VALUE "ProductVersion", "2.1.9\0"
    END
  END
END
"""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write_text(root / "Cargo.toml", sample_cargo)
        write_text(root / "Cargo.lock", sample_lock)
        write_text(root / "app.manifest", sample_manifest)
        write_text(root / "app.rc", sample_rc)
        assert current_version(root) == "2.1.9"
        apply_version("2.1.10", root)
        assert current_version(root) == "2.1.10"
        manifest = read_text(root / "app.manifest")
        assert 'version="6.0.0.0"' in manifest
        assert 'version="2.1.10.0"' in manifest
        rc = read_text(root / "app.rc")
        assert "FILEVERSION 2,1,10,0" in rc
        assert 'VALUE "ProductVersion", "2.1.10\\0"' in rc
    assert bump_patch("2.1.9") == "2.1.10"
    print("prepare_release self-test ok", file=sys.stderr)


def main() -> None:
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        self_test()
        return
    if len(sys.argv) != 1:
        raise SystemExit("usage: prepare_release.py [--self-test]")
    print(prepare())


if __name__ == "__main__":
    main()
