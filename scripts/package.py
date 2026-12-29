#!/usr/bin/env python3
"""Collect the files of a release: package.py PLATFORM BUILD_FOLDER OUTPUT_FOLDER

PLATFORM is win-x64, win-x86, win-arm64, linux-x64 or linux-arm64.
"""

import re
import shutil
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    platform, build, output = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    # No tomllib: Ubuntu 22.04 has Python 3.10.
    version = re.search(r'^version = "(.+)"', (ROOT / "Cargo.toml").read_text("utf-8-sig"), re.M)[1]
    output.mkdir(parents=True, exist_ok=True)

    if platform.startswith("win-"):
        installers = list((build / "bundle/nsis").glob(f"*_{version}_*-setup.exe"))
        if len(installers) != 1:
            sys.exit(f"expected one installer, found {installers}")
        shutil.copyfile(installers[0], output / f"Omerta-{version}-{platform}-setup.exe")
        shutil.copyfile(build / "omerta-desktop.exe", output / f"Omerta-{version}-{platform}-portable.exe")
        shutil.copyfile(build / "omerta.exe", output / f"omerta-cli-{version}-{platform}.exe")
        return

    name = f"omerta-{version}-{platform}"

    def clean(info):
        info.uid = info.gid = 0
        info.uname = info.gname = "root"
        return info

    with tarfile.open(output / f"{name}.tar.gz", "w:gz") as archive:
        for file in (build / "omerta", build / "omerta-desktop", ROOT / "LICENSE", ROOT / "THIRD-PARTY-NOTICES.txt"):
            archive.add(file, f"{name}/{file.name}", filter=clean)


if __name__ == "__main__":
    main()
