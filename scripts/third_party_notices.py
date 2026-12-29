#!/usr/bin/env python3
"""Generate THIRD-PARTY-NOTICES.txt, embedded in the CLI and the desktop app.

Run it from anywhere after changing dependencies. It needs `cargo` and the
frontend dependencies (`npm ci` in crates/omerta-desktop).
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "THIRD-PARTY-NOTICES.txt"
TARGETS = [
    "x86_64-pc-windows-msvc",
    "i686-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
]
LICENSE_FILE = re.compile(r"^(licen[cs]e|copying|notice|unlicense|copyright)", re.I)
RULE = "=" * 78
# The Windows app links this library statically; its crate has no license file.
WEBVIEW2_LICENSE = """\
Copyright (C) Microsoft Corporation. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * The name of Microsoft Corporation, or the names of its contributors
may not be used to endorse or promote products derived from this
software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE."""


def cargo_packages():
    """Packages linked into the binaries, for every published target."""
    found = {}
    for target in TARGETS:
        raw = subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target],
            cwd=ROOT, check=True, capture_output=True,
        ).stdout
        data = json.loads(raw)
        packages = {p["id"]: p for p in data["packages"]}
        nodes = {n["id"]: n for n in data["resolve"]["nodes"]}
        pending = [i for i, p in packages.items() if p["name"] in ("omerta-cli", "omerta-desktop")]
        seen = set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            for dep in nodes[current]["deps"]:
                if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                    pending.append(dep["pkg"])
        for i in seen:
            if packages[i]["source"]:
                found[i] = packages[i]
    for p in found.values():
        yield {
            "name": p["name"], "version": p["version"], "license": p["license"] or "see text",
            "authors": p["authors"], "url": p["repository"] or f"https://crates.io/crates/{p['name']}",
            "dir": Path(p["manifest_path"]).parent,
        }


def npm_packages():
    """Runtime packages bundled in the frontend."""
    base = ROOT / "crates/omerta-desktop"
    for name in json.loads((base / "package.json").read_text("utf-8"))["dependencies"]:
        folder = base / "node_modules" / name
        p = json.loads((folder / "package.json").read_text("utf-8"))
        yield {
            "name": name, "version": p["version"], "license": p.get("license", "see text"),
            "authors": [], "url": f"https://www.npmjs.com/package/{name}", "dir": folder,
        }


def texts(folder):
    files = [f for f in folder.iterdir() if f.is_file() and LICENSE_FILE.match(f.name)]
    files += [f for d in folder.iterdir() if d.is_dir() and d.name.lower() in ("licenses", "license")
              for f in d.iterdir() if f.is_file()]
    for f in sorted(files):
        if f.suffix.lower() in (".rs", ".py", ".json"):
            continue
        text = f.read_text("utf-8", errors="replace").replace("\r\n", "\n").strip("\n\f ")
        if text:
            yield "\n".join(line.rstrip() for line in text.split("\n"))


def main():
    packages = sorted(
        {(p["name"], p["version"]): p for p in [*cargo_packages(), *npm_packages()]}.values(),
        key=lambda p: (p["name"].lower(), p["version"]),
    )
    out = [
        "THIRD-PARTY NOTICES",
        "",
        "Omertà is distributed under the MIT license. It includes the components listed",
        "below, which keep their own licenses. Where a component offers several licenses,",
        "Omertà uses it under MIT, Apache-2.0 or another permissive option, never under",
        "the GPL or LGPL.",
        "",
        "Components under MPL-2.0 are used without changes. Their source code is available",
        "at the address listed next to each one and at https://crates.io.",
        "",
        "The Rust standard library is included under MIT or Apache-2.0",
        "(https://github.com/rust-lang/rust). The Windows installers are made with NSIS,",
        "under the zlib/libpng license (https://nsis.sourceforge.io/License).",
        "",
        RULE, "COMPONENTS", RULE, "",
    ]
    grouped, missing = {}, []
    for p in packages:
        label = f"{p['name']} {p['version']}"
        out.append(f"{label} - {p['license']}\n  {p['url']}")
        own = list(texts(p["dir"]))
        for text in own:
            grouped.setdefault(text, []).append(label)
        if not own:
            missing.append(p)
    if missing:
        out += ["", RULE, "COMPONENTS WHOSE PACKAGE HAS NO LICENSE FILE", RULE, "",
                "They are used under the license declared by their authors. The standard text",
                "of each license is included below.", ""]
        for p in missing:
            authors = [re.sub(r"\s*<[^>]*>", "", a) for a in p["authors"]]
            by = f", by {', '.join(authors)}" if authors else ""
            out.append(f"{p['name']} {p['version']} - {p['license']}{by}")
    grouped[WEBVIEW2_LICENSE] = ["Microsoft WebView2 Loader (webview2-com-sys, Windows only)"]
    out += ["", RULE, "LICENSE TEXTS", RULE]
    for text, users in grouped.items():
        out += ["", RULE, "Used by: " + ", ".join(users), "-" * 78, "", text]
    OUTPUT.write_text("\n".join(out) + "\n", "utf-8", newline="\n")
    print(f"{len(packages)} components, {len(grouped)} texts, {len(missing)} without file", file=sys.stderr)
    for p in missing:
        print("  no file:", p["name"], p["license"], file=sys.stderr)


if __name__ == "__main__":
    main()
