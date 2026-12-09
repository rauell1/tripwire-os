"""Write the Windows version resource that PyInstaller embeds in the exe.

Windows reads it for the file's Properties > Details tab, the name shown in
Task Manager, and the description used by the taskbar and Start menu.

Usage: python scripts/make_version_info.py v1.5.0 build/version_info.txt
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

PRODUCT = "TripWire OS"
DESCRIPTION = "TripWire OS"
COMPANY = "TripWire OS"
INTERNAL_NAME = "TripWireOS"


def version_tuple(tag: str) -> tuple[int, int, int, int]:
    """Turn a tag such as ``v1.5.0`` into the four numbers Windows expects."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", tag.strip())
    if not match:
        raise ValueError(f"not a release version: {tag!r}")
    major, minor, patch, build = match.groups()
    return int(major), int(minor), int(patch), int(build or 0)


def render(tag: str, exe_name: str) -> str:
    numbers = version_tuple(tag)
    dotted = ".".join(str(part) for part in numbers[:3])
    strings = {
        "CompanyName": COMPANY,
        "FileDescription": DESCRIPTION,
        "FileVersion": dotted,
        "InternalName": INTERNAL_NAME,
        "LegalCopyright": "MIT License",
        "OriginalFilename": exe_name,
        "ProductName": PRODUCT,
        "ProductVersion": dotted,
    }
    entries = ",\n".join(
        f"          StringStruct({key!r}, {value!r})" for key, value in strings.items()
    )
    return f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={numbers},
    prodvers={numbers},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '040904B0',
        [
{entries}
        ])
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    tag, output = argv[1], Path(argv[2])
    exe_name = f"TripWireOS-v{'.'.join(str(n) for n in version_tuple(tag)[:3])}-windows-x64.exe"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(tag, exe_name), encoding="utf-8")
    print(f"Wrote {output} for {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
